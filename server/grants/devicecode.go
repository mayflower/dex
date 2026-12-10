package grants

import (
	"context"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/dexidp/dex/server/clientlookup"
	"github.com/dexidp/dex/server/connectors"
	"github.com/dexidp/dex/server/consent"
	"github.com/dexidp/dex/server/lifecycle"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/resources"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

// deviceCode serves the RFC 8628 device_code grant. The device polls with
// its device code and its client authentication (RFC 8628 §3.4): until the
// user decides it answers authorization_pending or slow_down; once the user
// approved, the poll of the client the code was issued to redeems the
// authorization code the approval produced and the tokens are minted then,
// under the authorization that is current at that moment.
type deviceCode struct {
	issuer     *tokens.Issuer
	storage    storage.Storage
	connectors *connectors.Cache
	lifecycle  *lifecycle.Checker
	now        func() time.Time
	logger     *slog.Logger
}

func (g *deviceCode) GrantType() string {
	return oauth2.GrantTypeDeviceCode
}

// ClientAuth requires a confidential client to authenticate and a public
// client to identify itself (RFC 8628 §3.4, RFC 6749 §3.2.1): only the client
// the device code was issued to may poll it.
func (g *deviceCode) ClientAuth() ClientAuthPolicy {
	return ClientAuthPublicAllowed
}

// Scopes are checked against the device code's (see Authorize).
func (g *deviceCode) ScopePolicy() ScopePolicy {
	return ScopePolicy{}
}

// ResourceMode lets a poll repeat the resource the device code was requested
// for; the device code fixes it.
func (g *deviceCode) ResourceMode(*Request) ResourceMode {
	return ResourceSelected
}

func (g *deviceCode) ConnectorID(ctx context.Context, req *Request, client storage.Client) (string, *oauth2.Error) {
	return "", nil
}

func (g *deviceCode) deps() codeDeps {
	return codeDeps{issuer: g.issuer, storage: g.storage, connectors: g.connectors, logger: g.logger, lifecycle: g.lifecycle}
}

func (g *deviceCode) Authorize(ctx context.Context, req *Request, client storage.Client, conn connectors.Connector) (Responder, error) {
	if req.DeviceCode == "" {
		return nil, &oauth2.Error{Type: oauth2.InvalidRequest, Description: "No device code received", Status: http.StatusBadRequest}
	}
	invalidCode := &oauth2.Error{Type: oauth2.InvalidGrant, Description: "Invalid device code.", Status: http.StatusBadRequest}
	serverError := &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}

	now := g.now()
	deviceToken, err := g.storage.GetDeviceToken(ctx, req.DeviceCode)
	if err != nil {
		if err != storage.ErrNotFound {
			g.logger.ErrorContext(ctx, "failed to get device code", "err", err)
			return nil, serverError
		}
		return nil, invalidCode
	}
	binding := deviceToken.Binding
	if binding == nil {
		// Written before device codes were bound to their client: its
		// tokens are never released. The device starts over.
		g.logger.InfoContext(ctx, "device code without a client binding refused", "client_id", client.ID)
		return nil, &oauth2.Error{Type: oauth2.DeviceTokenExpired, Description: "The device code must be requested again.", Status: http.StatusBadRequest}
	}
	// Only the client the code was issued to, resolved from the same source
	// and authenticated the same way, polls it; another client learns
	// nothing about its state, not even whether it expired, and changes
	// nothing.
	if binding.ClientID != client.ID || binding.ClientSource != req.ClientAuth.Binding() {
		g.logger.InfoContext(ctx, "device code polled by another client", "client_id", client.ID)
		return nil, invalidCode
	}
	if now.After(deviceToken.Expiry) {
		return nil, &oauth2.Error{Type: oauth2.DeviceTokenExpired, Status: http.StatusBadRequest}
	}
	// A poll may repeat what the device asked for, never change it.
	if len(req.Resource) > 0 && req.Resource[0] != binding.Resource {
		return nil, resources.InvalidTarget("The requested resource was not requested for this device code.")
	}
	if len(req.Scopes) > 0 && !sameScopes(req.Scopes, binding.Scopes) {
		return nil, &oauth2.Error{Type: oauth2.InvalidScope, Description: "The requested scope differs from the device code's.", Status: http.StatusBadRequest}
	}

	switch deviceToken.Status {
	case oauth2.DeviceTokenPending:
		// Rate limiting (RFC 8628 §3.5): increase the poll interval until
		// the device waits long enough. Decided inside the atomic update,
		// against the last poll as stored, so concurrent polls cannot all
		// pass; the previous poll may have been timed by another replica's
		// clock, so a poll up to pollSkew early is still in time.
		slowDown := false
		updater := func(old storage.DeviceToken) (storage.DeviceToken, error) {
			slowDown = false
			if old.Status != oauth2.DeviceTokenPending {
				// Decided since it was read: the next poll sees it.
				return old, nil
			}
			interval := time.Duration(old.PollIntervalSeconds) * time.Second
			if interval > 0 && now.Before(old.LastRequestTime.Add(interval-pollSkew)) {
				slowDown = true
				old.PollIntervalSeconds += 5
			} else {
				old.PollIntervalSeconds = 5
			}
			old.LastRequestTime = now
			return old, nil
		}
		if err := updateDeviceToken(ctx, g.storage, req.DeviceCode, updater); err != nil {
			g.logger.ErrorContext(ctx, "failed to update device token", "err", err)
			return nil, serverError
		}
		if slowDown {
			return nil, &oauth2.Error{Type: oauth2.DeviceTokenSlowDown, Status: http.StatusBadRequest}
		}
		return nil, &oauth2.Error{Type: oauth2.DeviceTokenPending, Status: http.StatusBadRequest}

	case oauth2.DeviceTokenApproved:
		return g.release(ctx, req, client, deviceToken)

	case oauth2.DeviceTokenDenied:
		return nil, &oauth2.Error{Type: oauth2.AccessDenied, Description: "The authorization was refused.", Status: http.StatusBadRequest}

	default:
		// Complete: the tokens were released to an earlier poll.
		return nil, invalidCode
	}
}

// release redeems the approved device code's authorization code for the
// polling client. The authorization is checked as it is now: the client was
// authenticated by this request, the resource policy and authorization
// controls are applied by the code redemption, and consent the approval
// relied on must still be recorded. Concurrent polls race on the
// authorization code's single-use deletion; one of them gets the tokens.
func (g *deviceCode) release(ctx context.Context, req *Request, client storage.Client, deviceToken storage.DeviceToken) (Responder, error) {
	binding := deviceToken.Binding
	if oerr := verifyPKCE(req.CodeVerifier, deviceToken.PKCE); oerr != nil {
		return nil, oerr
	}
	authCode, err := g.storage.GetAuthCode(ctx, binding.ApprovalCode)
	if err != nil {
		if err != storage.ErrNotFound {
			g.logger.ErrorContext(ctx, "failed to get device approval code", "err", err)
			return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
		}
		// Redeemed by a concurrent poll.
		return nil, &oauth2.Error{Type: oauth2.InvalidGrant, Description: "Invalid device code.", Status: http.StatusBadRequest}
	}
	if g.now().After(authCode.Expiry) {
		return nil, &oauth2.Error{Type: oauth2.DeviceTokenExpired, Status: http.StatusBadRequest}
	}
	// The device callback recorded only a code that matches the binding;
	// checked again so a mismatch can never release tokens.
	if authCode.ClientID != client.ID || authCode.Resource != binding.Resource || verifyPKCE(binding.ApprovalVerifier, authCode.PKCE) != nil {
		g.logger.ErrorContext(ctx, "device approval code does not match its device code", "client_id", client.ID)
		return nil, &oauth2.Error{Type: oauth2.InvalidGrant, Description: "Invalid device code.", Status: http.StatusBadRequest}
	}

	if binding.ConsentRecorded {
		ui, err := g.storage.GetUserIdentity(ctx, authCode.Claims.UserID, authCode.ConnectorID)
		if err != nil && err != storage.ErrNotFound {
			g.logger.ErrorContext(ctx, "failed to get user identity", "err", err)
			return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
		}
		current := clientlookup.Client{Client: client, Provenance: req.ClientAuth.Provenance}
		if err != nil || !consent.Held(ui, current, binding.Resource, authCode.Scopes) {
			g.logger.InfoContext(ctx, "device approval withdrawn before release", "client_id", client.ID)
			return nil, &oauth2.Error{Type: oauth2.AccessDenied, Description: "The consent was withdrawn.", Status: http.StatusBadRequest}
		}
	}

	resp, err := redeemCode(ctx, g.deps(), g.GrantType(), req, client, authCode)
	if err != nil {
		return nil, err
	}
	complete := func(old storage.DeviceToken) (storage.DeviceToken, error) {
		if old.Status == oauth2.DeviceTokenApproved {
			old.Status = oauth2.DeviceTokenComplete
			old.Binding.ApprovalCode = ""
		}
		return old, nil
	}
	if err := updateDeviceToken(ctx, g.storage, req.DeviceCode, complete); err != nil {
		// The code is spent, so later polls fail anyway.
		g.logger.ErrorContext(ctx, "failed to complete device token", "err", err)
	}
	return resp, nil
}

// pollSkew is how much earlier than its interval a device poll may arrive
// and still not be told to slow down: the clocks of replicas differ a little.
const pollSkew = 2 * time.Second

// updateDeviceToken updates a device token, retrying a few times: a poll and
// the user's approval may update one device token concurrently, and backends
// with optimistic concurrency (etcd, Kubernetes, serializable SQL) then fail
// one of them instead of waiting. The updater sees the current token each
// time.
func updateDeviceToken(ctx context.Context, s storage.Storage, deviceCode string, updater func(storage.DeviceToken) (storage.DeviceToken, error)) error {
	var err error
	for range 3 {
		if err = s.UpdateDeviceToken(ctx, deviceCode, updater); err == nil || err == storage.ErrNotFound {
			return err
		}
	}
	return err
}

// sameScopes reports whether a and b hold the same scopes, in any order.
func sameScopes(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(slices.Compact(a), slices.Compact(b))
}
