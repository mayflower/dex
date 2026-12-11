package apiserver

import (
	"context"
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
	if req.Client.Secret == "" && !req.Client.Public {
		req.Client.Secret = storage.NewID() + storage.NewID()
	}

	if err := storage.ValidateRefreshTokenLifetime(req.Client.RefreshTokenLifetime); err != nil {
		return nil, err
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
	}
	if err := d.s.CreateClient(ctx, c); err != nil {
		if err == storage.ErrAlreadyExists {
			return &api.CreateClientResp{AlreadyExists: true}, nil
		}
		d.logger.Error("failed to create client", "err", err)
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
		return old, nil
	})
	if err != nil {
		if err == storage.ErrNotFound {
			return &api.UpdateClientResp{NotFound: true}, nil
		}
		d.logger.Error("failed to update the client", "err", err)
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
			d.logger.Error("failed to revoke the deleted client's authorizations", "err", err)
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
		d.logger.Error("failed to get client", "err", err)
		return nil, fmt.Errorf("delete client: %v", err)
	}

	if err := d.s.DeleteClient(ctx, req.Id); err != nil {
		if !errors.Is(err, storage.ErrNotFound) {
			d.logger.Error("failed to delete client", "err", err)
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
		d.logger.Error("failed to list clients", "err", err)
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
		}
		clients = append(clients, &c)
	}

	return &api.ListClientResp{
		Clients: clients,
	}, nil
}
