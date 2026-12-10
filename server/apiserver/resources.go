package apiserver

import (
	"context"
	"errors"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/dexidp/dex/api/v2"
	"github.com/dexidp/dex/storage"
)

func toAPIResource(r storage.Resource) *api.Resource {
	out := &api.Resource{
		Id:                         r.ID,
		Name:                       r.Name,
		Scopes:                     r.Scopes,
		AccessTokenLifetimeSeconds: int64(r.AccessTokenLifetime / time.Second),
		RequireDpop:                r.RequireDPoP,
	}
	for _, g := range r.Grants {
		ag := &api.ResourceGrant{ClientId: g.ClientID, GrantTypes: g.GrantTypes, Scopes: g.Scopes}
		for _, src := range g.TokenExchange {
			as := &api.TokenExchangeSource{Resource: src.Resource, ConnectorId: src.ConnectorID, Audiences: src.Audiences, Scopes: src.Scopes}
			for _, m := range src.ScopeMappings {
				as.ScopeMappings = append(as.ScopeMappings, &api.TokenExchangeScopeMapping{Source: m.Source, Target: m.Target})
			}
			ag.TokenExchange = append(ag.TokenExchange, as)
		}
		for _, src := range g.IDJAG {
			ag.IdJag = append(ag.IdJag, &api.IDJAGSource{Issuer: src.Issuer, Tenant: src.Tenant, Scopes: src.Scopes, BindingAuthenticatesClient: src.BindingAuthenticatesClient, AuthorizationDetailTypes: src.AuthorizationDetailTypes})
		}
		out.Grants = append(out.Grants, ag)
	}
	for _, w := range r.Workloads {
		aw := &api.WorkloadGrant{Issuer: w.Issuer, Tenant: w.Tenant, AudienceTenant: w.AudienceTenant, Subjects: w.Subjects, Scopes: w.Scopes, DefaultScopes: w.DefaultScopes}
		for _, c := range w.Claims {
			aw.Claims = append(aw.Claims, &api.WorkloadClaim{Name: c.Name, Values: c.Values})
		}
		out.Workloads = append(out.Workloads, aw)
	}
	for _, t := range r.AuthorizationDetailTypes {
		out.AuthorizationDetailTypes = append(out.AuthorizationDetailTypes, &api.AuthorizationDetailType{Type: t.Type, Description: t.Description, Scope: t.Scope, Actions: t.Actions})
	}
	return out
}

// fromAPIResource converts and validates a resource. A malformed resource is
// an InvalidArgument error and never reaches storage.
func fromAPIResource(r *api.Resource) (storage.Resource, error) {
	if r == nil {
		return storage.Resource{}, status.Error(codes.InvalidArgument, "no resource supplied")
	}
	out := storage.Resource{
		ID:                  r.Id,
		Name:                r.Name,
		Scopes:              r.Scopes,
		AccessTokenLifetime: time.Duration(r.AccessTokenLifetimeSeconds) * time.Second,
		RequireDPoP:         r.RequireDpop,
	}
	for _, g := range r.Grants {
		if g == nil {
			return storage.Resource{}, status.Error(codes.InvalidArgument, "empty resource grant")
		}
		sg := storage.ResourceGrant{ClientID: g.ClientId, GrantTypes: g.GrantTypes, Scopes: g.Scopes}
		for _, src := range g.TokenExchange {
			if src == nil {
				return storage.Resource{}, status.Error(codes.InvalidArgument, "empty token exchange source")
			}
			ss := storage.TokenExchangeSource{Resource: src.Resource, ConnectorID: src.ConnectorId, Audiences: src.Audiences, Scopes: src.Scopes}
			for _, m := range src.ScopeMappings {
				if m == nil {
					return storage.Resource{}, status.Error(codes.InvalidArgument, "empty token exchange scope mapping")
				}
				ss.ScopeMappings = append(ss.ScopeMappings, storage.TokenExchangeScopeMapping{Source: m.Source, Target: m.Target})
			}
			sg.TokenExchange = append(sg.TokenExchange, ss)
		}
		for _, src := range g.IdJag {
			if src == nil {
				return storage.Resource{}, status.Error(codes.InvalidArgument, "empty ID-JAG source")
			}
			sg.IDJAG = append(sg.IDJAG, storage.IDJAGSource{Issuer: src.Issuer, Tenant: src.Tenant, Scopes: src.Scopes, BindingAuthenticatesClient: src.BindingAuthenticatesClient, AuthorizationDetailTypes: src.AuthorizationDetailTypes})
		}
		out.Grants = append(out.Grants, sg)
	}
	for _, w := range r.Workloads {
		if w == nil {
			return storage.Resource{}, status.Error(codes.InvalidArgument, "empty workload grant")
		}
		sw := storage.WorkloadGrant{Issuer: w.Issuer, Tenant: w.Tenant, AudienceTenant: w.AudienceTenant, Subjects: w.Subjects, Scopes: w.Scopes, DefaultScopes: w.DefaultScopes}
		for _, c := range w.Claims {
			if c == nil {
				return storage.Resource{}, status.Error(codes.InvalidArgument, "empty workload claim condition")
			}
			sw.Claims = append(sw.Claims, storage.WorkloadClaim{Name: c.Name, Values: c.Values})
		}
		out.Workloads = append(out.Workloads, sw)
	}
	for _, t := range r.AuthorizationDetailTypes {
		if t == nil {
			return storage.Resource{}, status.Error(codes.InvalidArgument, "empty authorization details type")
		}
		out.AuthorizationDetailTypes = append(out.AuthorizationDetailTypes, storage.AuthorizationDetailType{Type: t.Type, Description: t.Description, Scope: t.Scope, Actions: t.Actions})
	}
	if r.AccessTokenLifetimeSeconds < 0 {
		return storage.Resource{}, status.Error(codes.InvalidArgument, "access_token_lifetime_seconds must not be negative")
	}
	if err := out.Validate(); err != nil {
		return storage.Resource{}, status.Error(codes.InvalidArgument, err.Error())
	}
	return out, nil
}

func (d dexAPI) CreateResource(ctx context.Context, req *api.CreateResourceReq) (*api.CreateResourceResp, error) {
	r, err := fromAPIResource(req.Resource)
	if err != nil {
		return nil, err
	}
	if err := d.s.CreateResource(ctx, r); err != nil {
		if errors.Is(err, storage.ErrAlreadyExists) {
			return &api.CreateResourceResp{AlreadyExists: true}, nil
		}
		d.logger.ErrorContext(ctx, "api: failed to create resource", "err", err)
		return nil, status.Errorf(codes.Internal, "create resource: %v", err)
	}
	return &api.CreateResourceResp{}, nil
}

func (d dexAPI) GetResource(ctx context.Context, req *api.GetResourceReq) (*api.GetResourceResp, error) {
	r, err := d.s.GetResource(ctx, req.Id)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return &api.GetResourceResp{NotFound: true}, nil
		}
		d.logger.ErrorContext(ctx, "api: failed to get resource", "err", err)
		return nil, status.Errorf(codes.Internal, "get resource: %v", err)
	}
	return &api.GetResourceResp{Resource: toAPIResource(r)}, nil
}

func (d dexAPI) UpdateResource(ctx context.Context, req *api.UpdateResourceReq) (*api.UpdateResourceResp, error) {
	r, err := fromAPIResource(req.Resource)
	if err != nil {
		return nil, err
	}
	err = d.s.UpdateResource(ctx, r.ID, func(storage.Resource) (storage.Resource, error) { return r, nil })
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return &api.UpdateResourceResp{NotFound: true}, nil
		}
		d.logger.ErrorContext(ctx, "api: failed to update resource", "err", err)
		return nil, status.Errorf(codes.Internal, "update resource: %v", err)
	}
	return &api.UpdateResourceResp{}, nil
}

func (d dexAPI) DeleteResource(ctx context.Context, req *api.DeleteResourceReq) (*api.DeleteResourceResp, error) {
	if err := d.s.DeleteResource(ctx, req.Id); err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return &api.DeleteResourceResp{NotFound: true}, nil
		}
		d.logger.ErrorContext(ctx, "api: failed to delete resource", "err", err)
		return nil, status.Errorf(codes.Internal, "delete resource: %v", err)
	}
	return &api.DeleteResourceResp{}, nil
}

func (d dexAPI) ListResources(ctx context.Context, _ *api.ListResourceReq) (*api.ListResourceResp, error) {
	resources, err := d.s.ListResources(ctx)
	if err != nil {
		d.logger.ErrorContext(ctx, "api: failed to list resources", "err", err)
		return nil, status.Errorf(codes.Internal, "list resources: %v", err)
	}
	out := &api.ListResourceResp{}
	for _, r := range resources {
		out.Resources = append(out.Resources, toAPIResource(r))
	}
	return out, nil
}
