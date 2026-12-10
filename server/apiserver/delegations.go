package apiserver

import (
	"context"
	"errors"
	"slices"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/dexidp/dex/api/v2"
	"github.com/dexidp/dex/server/lifecycle"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

// Delegations are created by the operator or by a consent service holding
// API credentials, after the user agreed. The API is the trusted operator
// boundary; it does not ask the user.

func toAPIDelegation(d storage.Delegation) *api.Delegation {
	sub, _ := tokens.GenSubject(d.UserID, d.ConnectorID)
	return &api.Delegation{
		Id: d.ID, ClientId: d.ClientID, Subject: sub,
		Actor:    &api.DelegationActor{Issuer: d.Actor.Issuer, Tenant: d.Actor.Tenant, Subject: d.Actor.Subject},
		Resource: d.Resource, Scopes: d.Scopes, Onward: d.Onward,
		CreatedAt: d.CreatedAt.Unix(), Expiry: d.Expiry.Unix(),
	}
}

func (d dexAPI) CreateDelegation(ctx context.Context, req *api.CreateDelegationReq) (*api.CreateDelegationResp, error) {
	in := req.GetDelegation()
	if in == nil || in.Actor == nil {
		return nil, status.Error(codes.InvalidArgument, "delegation and actor are required")
	}
	userID, connID, err := tokens.ParseSubject(in.Subject)
	if err != nil || userID == "" || connID == "" {
		return nil, status.Error(codes.InvalidArgument, "subject must be a user's Dex subject")
	}
	now := time.Now().UTC().Truncate(time.Second)
	dl := storage.Delegation{
		ClientID: in.ClientId, ConnectorID: connID, UserID: userID,
		Actor:    storage.DelegationActor{Issuer: in.Actor.Issuer, Tenant: in.Actor.Tenant, Subject: in.Actor.Subject},
		Resource: in.Resource, Scopes: in.Scopes, Onward: in.Onward,
		CreatedAt: now, Expiry: time.Unix(in.Expiry, 0).UTC(),
	}
	dl.ID = storage.DelegationID(dl.ClientID, dl.ConnectorID, dl.UserID, dl.Actor, dl.Resource)
	if err := dl.Validate(); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	// The client must be able to exchange tokens for the resource, and the
	// delegation cannot name scopes the resource does not define.
	r, err := d.s.GetResource(ctx, dl.Resource)
	switch {
	case errors.Is(err, storage.ErrNotFound):
		return nil, status.Error(codes.InvalidArgument, "resource is unknown")
	case err != nil:
		d.logger.ErrorContext(ctx, "api: failed to get resource", "err", err)
		return nil, status.Error(codes.Internal, "get resource failed")
	}
	if _, ok := r.Grant(dl.ClientID, storage.TokenExchangeGrantType); !ok {
		return nil, status.Error(codes.InvalidArgument, "the client has no token-exchange grant for the resource")
	}
	for _, s := range dl.Scopes {
		if !slices.Contains(r.Scopes, s) {
			return nil, status.Errorf(codes.InvalidArgument, "the resource does not define scope %q", s)
		}
	}
	if err := d.s.CreateDelegation(ctx, dl); err != nil {
		if errors.Is(err, storage.ErrAlreadyExists) {
			return &api.CreateDelegationResp{AlreadyExists: true}, nil
		}
		d.logger.ErrorContext(ctx, "api: failed to create delegation", "err", err)
		return nil, status.Error(codes.Internal, "create delegation failed")
	}
	d.logger.InfoContext(ctx, "api: delegation created", "id", dl.ID, "client_id", dl.ClientID, "resource", dl.Resource)
	return &api.CreateDelegationResp{Delegation: toAPIDelegation(dl)}, nil
}

func (d dexAPI) GetDelegation(ctx context.Context, req *api.GetDelegationReq) (*api.GetDelegationResp, error) {
	dl, err := d.s.GetDelegation(ctx, req.Id)
	switch {
	case errors.Is(err, storage.ErrNotFound):
		return &api.GetDelegationResp{NotFound: true}, nil
	case err != nil:
		d.logger.ErrorContext(ctx, "api: failed to get delegation", "err", err)
		return nil, status.Error(codes.Internal, "get delegation failed")
	}
	return &api.GetDelegationResp{Delegation: toAPIDelegation(dl)}, nil
}

func (d dexAPI) ListDelegations(ctx context.Context, _ *api.ListDelegationsReq) (*api.ListDelegationsResp, error) {
	delegations, err := d.s.ListDelegations(ctx)
	if err != nil {
		d.logger.ErrorContext(ctx, "api: failed to list delegations", "err", err)
		return nil, status.Error(codes.Internal, "list delegations failed")
	}
	out := &api.ListDelegationsResp{}
	for _, dl := range delegations {
		out.Delegations = append(out.Delegations, toAPIDelegation(dl))
	}
	return out, nil
}

func (d dexAPI) DeleteDelegation(ctx context.Context, req *api.DeleteDelegationReq) (*api.DeleteDelegationResp, error) {
	if _, err := d.s.GetDelegation(ctx, req.Id); err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return &api.DeleteDelegationResp{NotFound: true}, nil
		}
		d.logger.ErrorContext(ctx, "api: failed to get delegation", "err", err)
		return nil, status.Error(codes.Internal, "delete delegation failed")
	}
	// Revoke the reference first: tokens issued under this delegation stay
	// retired even if a delegation with the same binding (and so the same
	// ID) is created again, as DeleteClient does for clients.
	if _, err := d.lifecycle().Apply(ctx, storage.AuthorizationTarget{Scope: storage.ControlDelegation, Delegation: req.Id}, lifecycle.Revoke, "delegation deleted"); err != nil {
		d.logger.ErrorContext(ctx, "api: failed to revoke delegation", "err", err)
		return nil, status.Error(codes.Internal, "delete delegation failed")
	}
	if err := d.s.DeleteDelegation(ctx, req.Id); err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return &api.DeleteDelegationResp{NotFound: true}, nil
		}
		d.logger.ErrorContext(ctx, "api: failed to delete delegation", "err", err)
		return nil, status.Error(codes.Internal, "delete delegation failed")
	}
	d.logger.InfoContext(ctx, "api: delegation deleted", "id", req.Id)
	return &api.DeleteDelegationResp{}, nil
}
