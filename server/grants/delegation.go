package grants

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/dexidp/dex/server/assertion"
	"github.com/dexidp/dex/server/audit"
	"github.com/dexidp/dex/server/delegation"
	"github.com/dexidp/dex/server/lifecycle"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/rar"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

// delegated reports a token-exchange request with an actor.
func delegated(req *Request) bool {
	return req.ActorToken != "" || req.ActorTokenType != ""
}

// delegate serves the local delegation profile: a resource exchange of the
// user's Dex access token (subject_token) with an agent's Workload
// Authorization Grant (actor_token), requested by the client the user's
// token was issued to. It issues an access token whose sub is the user,
// whose client_id is the client and whose act is the agent, only if a
// stored delegation binds exactly that user, client, agent and resource.
//
// The shared phases and exchangeResource have authenticated the client,
// authorized its token-exchange grant for the resource and scopes, and
// verified the subject token, including its exchange source ceiling and,
// for a delegated subject token, its delegations. Here:
//
//  1. the subject token must have been issued to the requesting client;
//  2. the actor token is a WAG of a trusted issuer (verifyWorkload);
//  3. the actor chain stays finite and acyclic, and an onward delegation
//     needs the current actor's delegation to permit it;
//  4. the delegation for (client, user, agent, resource) exists and is
//     valid; the requested scopes lie within it and within the WAG's scope;
//  5. controls on the user, the client, the delegation references and the
//     agent are checked, then the WAG is consumed, last.
//
// The token never outlives the subject token or the delegation. Every
// refusal is invalid_request (RFC 8693 §2.2.2) or invalid_scope, except
// authorization controls (invalid_grant).
func (g *tokenExchange) delegate(ctx context.Context, req *Request, client storage.Client, subject *exchangeSubject) (Responder, error) {
	target := req.Target
	attrs := []any{"client_id", client.ID, "resource", target.Resource.ID}
	refuse := func(reason, desc string) (Responder, error) {
		g.logger.InfoContext(ctx, "delegated token exchange refused", append(attrs, "reason", reason)...)
		return nil, exchangeInvalid(desc)
	}
	if g.assertions == nil {
		return refuse("disabled", "Delegated token exchange is not enabled: no workload issuer is trusted.")
	}
	switch {
	case req.ActorToken == "":
		return refuse("missing_actor_token", "Missing actor_token")
	case req.ActorTokenType != oauth2.TokenTypeJWT:
		return refuse("unsupported_actor_token_type", "actor_token_type must be urn:ietf:params:oauth:token-type:jwt (a workload authorization grant).")
	case subject.clientID != client.ID:
		// The client acts for the user with the user's own token for it,
		// never with a token another client obtained.
		return refuse("subject_client_mismatch", "The subject token was issued to another client.")
	case subject.connectorID == "":
		// A client_credentials token describes the client itself: there is
		// no user who could have delegated to the agent.
		return refuse("subject_not_user", "The subject token does not describe a user.")
	}

	v, reason, oerr := verifyWorkload(ctx, g.logger, g.assertions, g.issuer.URL(), req.ActorToken)
	if oerr != nil {
		if oerr.Status >= http.StatusInternalServerError {
			// A server error or an outage of the agent issuer's keys: the
			// actor token was not judged.
			return nil, oerr
		}
		return refuse("actor_"+reason, "The actor token is invalid: "+oerr.Description)
	}
	p := v.Principal
	current := tokens.Actor{Issuer: p.Issuer, Tenant: p.Tenant, Subject: p.Subject}
	audit.RecordDelegation(ctx, p.Subject, "")
	// The agent's issuer binds the WAG to the client that presents it, so a
	// WAG given to a client for one delegated exchange is no grant of the
	// agent's own authority (WAG redemption refuses a client_id claim).
	if bound, _ := v.Claims["client_id"].(string); bound != client.ID {
		return refuse("actor_client_mismatch", "The actor token is not bound to this client (client_id).")
	}
	if _, present := v.Claims["aud_tenant"]; present {
		// The user's token, not the agent, determines the account.
		return refuse("actor_aud_tenant", "The actor token carries aud_tenant, which has no meaning for delegation.")
	}

	prior := subject.actor
	if prior.Depth() >= tokens.MaxDelegationDepth {
		return refuse("chain_too_deep", "The subject token's delegation chain is too deep for another actor.")
	}
	for _, a := range prior.Chain() {
		if a.Same(current) {
			return refuse("actor_cycle", "The actor already acts in the subject token's delegation chain.")
		}
	}
	if prior != nil {
		pd, err := g.storage.GetDelegation(ctx, subject.delegations[0])
		switch {
		case errors.Is(err, storage.ErrNotFound):
			return refuse("prior_delegation_missing", "The subject token is no longer active.")
		case err != nil:
			g.logger.ErrorContext(ctx, "failed to get delegation", "err", err)
			return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
		case !pd.Onward:
			return refuse("onward_not_permitted", "The current actor's delegation does not permit onward delegation.")
		}
	}

	id := storage.DelegationID(client.ID, subject.connectorID, subject.userID, delegation.StorageActor(current), target.Resource.ID)
	audit.RecordDelegation(ctx, p.Subject, id)
	d, err := g.storage.GetDelegation(ctx, id)
	switch {
	case errors.Is(err, storage.ErrNotFound):
		return refuse("no_delegation", "No delegation entitles this agent to act for the user through this client at the resource.")
	case err != nil:
		g.logger.ErrorContext(ctx, "failed to get delegation", "err", err)
		return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
	now := g.now()
	if now.Before(d.CreatedAt) || !now.Before(d.Expiry) {
		return refuse("delegation_expired", "The delegation is not valid at this time.")
	}

	ceiling, signed := v.Claims["scope"].(string)
	for _, s := range target.Scopes {
		switch {
		case !slices.Contains(d.Scopes, s):
			g.logger.InfoContext(ctx, "delegated token exchange refused: scope exceeds the delegation", append(attrs, "scope", s)...)
			return nil, oauth2.Errorf(oauth2.InvalidScope, http.StatusBadRequest, "Scope %q exceeds the delegation.", s)
		case signed && !slices.Contains(strings.Fields(ceiling), s):
			g.logger.InfoContext(ctx, "delegated token exchange refused: scope exceeds the actor token", append(attrs, "scope", s)...)
			return nil, oauth2.Errorf(oauth2.InvalidScope, http.StatusBadRequest, "Scope %q exceeds the actor token.", s)
		}
	}

	// Authorization details narrow a scope; the delegation and the actor
	// token must permit that scope. Delegations cannot be changed, only
	// deleted, so this holds for the token's lifetime.
	for _, s := range rar.NarrowedScopes(target.Resource, target.Details) {
		if !slices.Contains(d.Scopes, s) || (signed && !slices.Contains(strings.Fields(ceiling), s)) {
			g.logger.InfoContext(ctx, "delegated token exchange refused: authorization details exceed the delegation", append(attrs, "scope", s)...)
			return nil, rar.Invalid("The authorization details exceed the delegation.")
		}
	}

	delegations := append([]string{id}, subject.delegations...)
	audit.RecordDelegation(ctx, p.Subject, strings.Join(delegations, " "))
	issuer, tenant := subject.partition()
	if err := g.lifecycle.Authorize(ctx, lifecycle.Subject{Issuer: issuer, Tenant: tenant, ConnectorID: subject.connectorID, UserID: subject.userID, ClientID: client.ID, Delegations: delegations}); err != nil {
		g.logger.InfoContext(ctx, "delegated token exchange refused by authorization control", append(attrs, "err", err)...)
		return nil, lifecycle.GrantError(err)
	}
	// The agent's own controls, as for its WAG redemption.
	if err := g.lifecycle.Active(ctx, delegation.ActorSubject(current), v.IssuedAt); err != nil {
		g.logger.InfoContext(ctx, "delegated token exchange refused: agent disabled", append(attrs, "err", err)...)
		return nil, lifecycle.GrantError(err)
	}

	// Bounded like the agent's own tokens (MaxWorkloadTokenLifetime): the
	// revocation bound for resource servers that validate locally after the
	// agent is disabled or the delegation is canceled.
	lifetime := min(target.Lifetime(), subject.notAfter.Sub(now), d.Expiry.Sub(now), MaxWorkloadTokenLifetime).Truncate(time.Second)
	if lifetime < time.Second {
		return refuse("expired", "The subject token or the delegation has expired.")
	}
	// Last before issuance: a refused request leaves the WAG unconsumed.
	if oerr := assertion.ConsumeError(g.replay.Consume(ctx, v.Replay)); oerr != nil {
		if oerr.Type == oauth2.ServerError {
			return nil, oerr
		}
		g.logger.InfoContext(ctx, "delegated token exchange refused: actor token replayed", attrs...)
		return nil, exchangeInvalid("The actor token was already used.")
	}

	act := current
	act.Actor = prior
	resp, err := issueAPIAccessToken(ctx, g.issuer, tokens.APIAuthorization{
		ClientID:      client.ID,
		Subject:       subject.subject,
		Resource:      target.Resource.ID,
		Scopes:        target.Scopes,
		Lifetime:      lifetime,
		AuthTime:      subject.authTime,
		ACR:           subject.acr,
		AMR:           subject.amr,
		ExchangedFrom: subject.provenance,
		Assertion:     subject.assertion,
		Actor:         &act,
		Delegations:   delegations,
		DPoPJKT:       proofJKT(req),

		AuthorizationDetails: target.Details,
	}, audit.Principal{Subject: subject.userID, Connector: subject.connectorID})
	if err != nil {
		g.logger.ErrorContext(ctx, "failed to issue delegated access token", "err", err)
		return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
	tr := resp.(tokens.Response)
	tr.IssuedTokenType = oauth2.TokenTypeAccess
	g.logger.InfoContext(ctx, "delegated token exchange successful", append(attrs, "delegation", id, "depth", act.Depth(), "scopes", target.Scopes)...)
	return tr, nil
}
