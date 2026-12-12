package apiserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/dexidp/dex/api/v2"
	"github.com/dexidp/dex/server/lifecycle"
	"github.com/dexidp/dex/storage"
)

func (d dexAPI) GetClient(ctx context.Context, req *api.GetClientReq) (*api.GetClientResp, error) {
	c, err := d.s.GetClient(ctx, req.Id)
	if err != nil {
		return nil, err
	}

	return &api.GetClientResp{
		Client: &api.Client{
			Id:                     c.ID,
			Name:                   c.Name,
			Secret:                 c.Secret,
			RedirectUris:           c.RedirectURIs,
			TrustedPeers:           c.TrustedPeers,
			Public:                 c.Public,
			LogoUrl:                c.LogoURL,
			AllowedConnectors:      c.AllowedConnectors,
			SsoSharedWith:          c.SSOSharedWith,
			BackchannelLogoutUri:   c.BackchannelLogoutURI,
			PostLogoutRedirectUris: c.PostLogoutRedirectURIs,
			RefreshTokenLifetime:   c.RefreshTokenLifetime,
			Authorization:          toAPIAuthorization(c.Authorization),
			Authentication:         toAPIAuthentication(c.Authentication),
		},
	}, nil
}

func (d dexAPI) CreateClient(ctx context.Context, req *api.CreateClientReq) (*api.CreateClientResp, error) {
	if req.Client == nil {
		return nil, errors.New("no client supplied")
	}

	if req.Client.Id == "" {
		req.Client.Id = storage.NewID()
	}
	authentication := fromAPIAuthentication(req.Client.Authentication)
	// A secret is generated only for a client that may use one: a client
	// restricted to private_key_jwt gets none.
	if req.Client.Secret == "" && !req.Client.Public && (storage.Client{Authentication: authentication}).NeedsSecret() {
		req.Client.Secret = storage.NewID() + storage.NewID()
	}

	if err := storage.ValidateRefreshTokenLifetime(req.Client.RefreshTokenLifetime); err != nil {
		return nil, err
	}
	authorization := fromAPIAuthorization(req.Client.Authorization)
	if err := authorization.Validate(); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}

	c := storage.Client{
		ID:                     req.Client.Id,
		Secret:                 req.Client.Secret,
		RedirectURIs:           req.Client.RedirectUris,
		TrustedPeers:           req.Client.TrustedPeers,
		Public:                 req.Client.Public,
		Name:                   req.Client.Name,
		LogoURL:                req.Client.LogoUrl,
		AllowedConnectors:      req.Client.AllowedConnectors,
		SSOSharedWith:          req.Client.SsoSharedWith,
		BackchannelLogoutURI:   req.Client.BackchannelLogoutUri,
		PostLogoutRedirectURIs: req.Client.PostLogoutRedirectUris,
		RefreshTokenLifetime:   req.Client.RefreshTokenLifetime,
		Authorization:          authorization,
		Authentication:         authentication,
	}
	if err := c.ValidateAuthentication(); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if err := d.s.CreateClient(ctx, c); err != nil {
		if err == storage.ErrAlreadyExists {
			return &api.CreateClientResp{AlreadyExists: true}, nil
		}
		d.logger.ErrorContext(ctx, "failed to create client", "err", err)
		return nil, fmt.Errorf("create client: %v", err)
	}

	return &api.CreateClientResp{
		Client: req.Client,
	}, nil
}

func (d dexAPI) UpdateClient(ctx context.Context, req *api.UpdateClientReq) (*api.UpdateClientResp, error) {
	if req.Id == "" {
		return nil, errors.New("update client: no client ID supplied")
	}
	if err := storage.ValidateRefreshTokenLifetime(req.GetRefreshTokenLifetime()); err != nil {
		return nil, err
	}
	if req.Authorization != nil && req.ClearAuthorization {
		return nil, status.Error(codes.InvalidArgument, "update client: authorization and clear_authorization are mutually exclusive")
	}
	if req.Authentication != nil && req.ClearAuthentication {
		return nil, status.Error(codes.InvalidArgument, "update client: authentication and clear_authentication are mutually exclusive")
	}
	authentication := fromAPIAuthentication(req.Authentication)
	authorization := fromAPIAuthorization(req.Authorization)
	if err := authorization.Validate(); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}

	err := d.s.UpdateClient(ctx, req.Id, func(old storage.Client) (storage.Client, error) {
		if req.RedirectUris != nil {
			old.RedirectURIs = req.RedirectUris
		}
		if req.TrustedPeers != nil {
			old.TrustedPeers = req.TrustedPeers
		}
		if req.Name != "" {
			old.Name = req.Name
		}
		if req.LogoUrl != "" {
			old.LogoURL = req.LogoUrl
		}
		if req.AllowedConnectors != nil {
			old.AllowedConnectors = req.AllowedConnectors
		}
		if req.SsoSharedWith != nil {
			old.SSOSharedWith = req.SsoSharedWith
		}
		// Explicit presence, so that sending an empty string clears the URI rather
		// than being indistinguishable from not mentioning it.
		if req.BackchannelLogoutUri != nil {
			old.BackchannelLogoutURI = req.GetBackchannelLogoutUri()
		}
		if req.PostLogoutRedirectUris != nil {
			old.PostLogoutRedirectURIs = req.PostLogoutRedirectUris
		}
		if req.RefreshTokenLifetime != nil {
			old.RefreshTokenLifetime = req.GetRefreshTokenLifetime()
		}
		if req.Authorization != nil {
			old.Authorization = authorization
		}
		if req.ClearAuthorization {
			old.Authorization = nil
		}
		if req.Authentication != nil {
			old.Authentication = authentication
		}
		if req.ClearAuthentication {
			old.Authentication = nil
		}
		// Checked against the updated client: a policy can be invalidated
		// by another field (a secret method needs a secret).
		if err := old.ValidateAuthentication(); err != nil {
			return old, errInvalidAuthentication{err}
		}
		return old, nil
	})
	if err != nil {
		if err == storage.ErrNotFound {
			return &api.UpdateClientResp{NotFound: true}, nil
		}
		var invalid errInvalidAuthentication
		if errors.As(err, &invalid) {
			return nil, status.Error(codes.InvalidArgument, invalid.err.Error())
		}
		d.logger.ErrorContext(ctx, "failed to update the client", "err", err)
		return nil, fmt.Errorf("update client: %v", err)
	}
	return &api.UpdateClientResp{}, nil
}

func (d dexAPI) DeleteClient(ctx context.Context, req *api.DeleteClientReq) (*api.DeleteClientResp, error) {
	// Everything issued to the client is retired: a client created later
	// with the same ID must not inherit its codes, refresh tokens or access
	// tokens. Revoked before the deletion, so a failure leaves the client in
	// place, and again after it (with the settle window), so tokens issued
	// in between or by requests still in flight are retired too.
	target := storage.AuthorizationTarget{Scope: storage.ControlClient, ClientID: req.Id}
	// A client from the configuration file cannot be deleted: refuse before
	// anything is revoked, or the failed call would end all its grants.
	if storage.IsStaticClient(d.s, req.Id) {
		return nil, status.Errorf(codes.FailedPrecondition, "client %q is defined in the configuration file and cannot be deleted", req.Id)
	}
	revoke := func(lc *lifecycle.Checker) error {
		if _, err := lc.Apply(ctx, target, lifecycle.Revoke, "client deleted"); err != nil {
			d.logger.ErrorContext(ctx, "failed to revoke the deleted client's authorizations", "err", err)
			return fmt.Errorf("delete client: %v", err)
		}
		return nil
	}
	_, err := d.s.GetClient(ctx, req.Id)
	switch {
	case err == nil:
		immediate := d.lifecycle()
		immediate.Settle = 0
		if err := revoke(immediate); err != nil {
			return nil, err
		}
	case !errors.Is(err, storage.ErrNotFound):
		d.logger.ErrorContext(ctx, "failed to get client", "err", err)
		return nil, fmt.Errorf("delete client: %v", err)
	}

	if err := d.s.DeleteClient(ctx, req.Id); err != nil {
		if !errors.Is(err, storage.ErrNotFound) {
			d.logger.ErrorContext(ctx, "failed to delete client", "err", err)
			return nil, fmt.Errorf("delete client: %v", err)
		}
		// A retry after a revocation that failed post-deletion completes it.
		if _, cerr := d.s.GetAuthorizationControl(ctx, target.ID()); cerr == nil {
			if err := revoke(d.lifecycle()); err != nil {
				return nil, err
			}
		}
		return &api.DeleteClientResp{NotFound: true}, nil
	}
	if err := revoke(d.lifecycle()); err != nil {
		return nil, err
	}
	return &api.DeleteClientResp{}, nil
}

func (d dexAPI) ListClients(ctx context.Context, req *api.ListClientReq) (*api.ListClientResp, error) {
	clientList, err := d.s.ListClients(ctx)
	if err != nil {
		d.logger.ErrorContext(ctx, "failed to list clients", "err", err)
		return nil, fmt.Errorf("list clients: %v", err)
	}

	clients := make([]*api.ClientInfo, 0, len(clientList))
	for _, client := range clientList {
		c := api.ClientInfo{
			Id:                     client.ID,
			Name:                   client.Name,
			RedirectUris:           client.RedirectURIs,
			TrustedPeers:           client.TrustedPeers,
			Public:                 client.Public,
			LogoUrl:                client.LogoURL,
			AllowedConnectors:      client.AllowedConnectors,
			SsoSharedWith:          client.SSOSharedWith,
			BackchannelLogoutUri:   client.BackchannelLogoutURI,
			PostLogoutRedirectUris: client.PostLogoutRedirectURIs,
			RefreshTokenLifetime:   client.RefreshTokenLifetime,
			Authorization:          toAPIAuthorization(client.Authorization),
			Authentication:         toAPIAuthentication(client.Authentication),
		}
		clients = append(clients, &c)
	}

	return &api.ListClientResp{
		Clients: clients,
	}, nil
}

func toAPIAuthorization(a *storage.ClientAuthorization) *api.ClientAuthorization {
	if a == nil {
		return nil
	}
	out := &api.ClientAuthorization{}
	if p := a.Introspection; p != nil {
		out.Introspection = &api.IntrospectionPolicy{
			Enabled:              p.Enabled,
			AccessTokenClients:   p.AccessTokenClients,
			RefreshTokenClients:  p.RefreshTokenClients,
			AccessTokenResources: p.AccessTokenResources,
		}
	}
	if p := a.IDJAG; p != nil {
		out.IdJag = &api.IDJAGPolicy{RefreshTokenSubjects: p.RefreshTokenSubjects}
		for _, t := range p.Targets {
			at := &api.IDJAGTarget{
				Audience: t.Audience, ClientId: t.ClientID, AudienceTenant: t.AudienceTenant,
				Resources: t.Resources, Scopes: t.Scopes, Claims: t.Claims, Dpop: t.DPoP,
			}
			for _, dt := range t.AuthorizationDetailTypes {
				at.AuthorizationDetailTypes = append(at.AuthorizationDetailTypes, &api.IDJAGDetailType{Type: dt.Type, Actions: dt.Actions})
			}
			out.IdJag.Targets = append(out.IdJag.Targets, at)
		}
	}
	if p := a.DPoP; p != nil {
		out.Dpop = &api.DPoPPolicy{Required: p.Required}
	}
	return out
}

func fromAPIAuthorization(a *api.ClientAuthorization) *storage.ClientAuthorization {
	if a == nil {
		return nil
	}
	out := &storage.ClientAuthorization{}
	if p := a.Introspection; p != nil {
		out.Introspection = &storage.IntrospectionPolicy{
			Enabled:              p.Enabled,
			AccessTokenClients:   p.AccessTokenClients,
			RefreshTokenClients:  p.RefreshTokenClients,
			AccessTokenResources: p.AccessTokenResources,
		}
	}
	if p := a.IdJag; p != nil {
		out.IDJAG = &storage.IDJAGPolicy{RefreshTokenSubjects: p.RefreshTokenSubjects}
		for _, t := range p.Targets {
			if t == nil {
				// Validation rejects the resulting empty audience.
				t = &api.IDJAGTarget{}
			}
			st := storage.IDJAGTarget{
				Audience: t.Audience, ClientID: t.ClientId, AudienceTenant: t.AudienceTenant,
				Resources: t.Resources, Scopes: t.Scopes, Claims: t.Claims, DPoP: t.Dpop,
			}
			for _, dt := range t.AuthorizationDetailTypes {
				if dt == nil {
					// Validation rejects the resulting empty type.
					dt = &api.IDJAGDetailType{}
				}
				st.AuthorizationDetailTypes = append(st.AuthorizationDetailTypes, storage.IDJAGDetailType{Type: dt.Type, Actions: dt.Actions})
			}
			out.IDJAG.Targets = append(out.IDJAG.Targets, st)
		}
	}
	if p := a.Dpop; p != nil {
		out.DPoP = &storage.DPoPPolicy{Required: p.Required}
	}
	return out
}

// errInvalidAuthentication aborts an update whose result has an invalid
// authentication policy.
type errInvalidAuthentication struct{ err error }

func (e errInvalidAuthentication) Error() string { return e.err.Error() }

func toAPIAuthentication(a *storage.ClientAuthentication) *api.ClientAuthentication {
	if a == nil {
		return nil
	}
	return &api.ClientAuthentication{
		Methods:     a.Methods,
		Jwks:        string(a.JWKS),
		JwksUri:     a.JWKSURI,
		SigningAlgs: a.SigningAlgs,
	}
}

func fromAPIAuthentication(a *api.ClientAuthentication) *storage.ClientAuthentication {
	if a == nil {
		return nil
	}
	out := &storage.ClientAuthentication{
		Methods:     a.Methods,
		JWKSURI:     a.JwksUri,
		SigningAlgs: a.SigningAlgs,
	}
	if a.Jwks != "" {
		out.JWKS = json.RawMessage(a.Jwks)
	}
	return out
}
