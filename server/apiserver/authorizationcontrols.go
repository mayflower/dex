package apiserver

import (
	"context"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/dexidp/dex/api/v2"
	"github.com/dexidp/dex/server/assertion"
	"github.com/dexidp/dex/server/lifecycle"
	"github.com/dexidp/dex/storage"
)

// The gRPC API is the trusted operator boundary: a caller that may use it may
// change any authorization control. Applications never get these credentials;
// a self-service path needs its own scoped authorization check.

func (d dexAPI) lifecycle() *lifecycle.Checker {
	return &lifecycle.Checker{Storage: d.s, Logger: d.logger, Settle: lifecycle.DefaultSettle}
}

func fromAPITarget(t *api.AuthorizationTarget, trust *assertion.Store) (storage.AuthorizationTarget, error) {
	if t == nil {
		return storage.AuthorizationTarget{}, status.Error(codes.InvalidArgument, "target is required")
	}
	target := storage.AuthorizationTarget{
		Scope: t.Scope, Issuer: t.Issuer, Tenant: t.Tenant, ConnectorID: t.ConnectorId,
		Subject: t.Subject, ClientID: t.ClientId, Delegation: t.Delegation,
	}
	if t.PrincipalKind != "" {
		if target.Scope != storage.ControlPrincipal && target.Scope != storage.ControlUserClient {
			return storage.AuthorizationTarget{}, status.Error(codes.InvalidArgument, "principal_kind applies to principal and user_client targets only")
		}
		kind := assertion.PrincipalKind(t.PrincipalKind)
		if kind != assertion.KindHuman && kind != assertion.KindWorkload {
			return storage.AuthorizationTarget{}, status.Errorf(codes.InvalidArgument, "unknown principal_kind %q", t.PrincipalKind)
		}
		if target.Issuer == "" || target.ConnectorID != "" {
			return storage.AuthorizationTarget{}, status.Error(codes.InvalidArgument, "principal_kind requires issuer (and optionally tenant) instead of connector_id")
		}
		// A workload acts without a client of its own: it redeems its
		// workload grant without client authentication, and as a delegated
		// actor it is checked as a principal. A control for a workload and a
		// client would never match, so it is refused instead of accepted and
		// silently ignored.
		if kind == assertion.KindWorkload && target.Scope == storage.ControlUserClient {
			return storage.AuthorizationTarget{}, status.Error(codes.InvalidArgument, "a workload principal has no client: use a principal target")
		}
		// A trust entry that binds human principals to a connector resolves
		// them to that connector's users, so a control in the synthetic
		// namespace would never match: refuse it instead of accepting it.
		if kind == assertion.KindHuman {
			if conn, ok := trust.BoundConnector(target.Issuer, target.Tenant); ok {
				return storage.AuthorizationTarget{}, status.Errorf(codes.InvalidArgument, "issuer %q binds human principals to connector %q: use connector_id %q with the bound subject instead of principal_kind", target.Issuer, conn, conn)
			}
		}
		// The trust context names the principal's namespace; the stored
		// target is the principal tuple every issuance path checks.
		target.ConnectorID = assertion.PrincipalNamespace(kind, target.Issuer, target.Tenant)
		target.Issuer, target.Tenant = "", ""
	}
	if err := target.Validate(); err != nil {
		return storage.AuthorizationTarget{}, status.Error(codes.InvalidArgument, err.Error())
	}
	return target, nil
}

func toAPIControl(c storage.AuthorizationControl) *api.AuthorizationControl {
	return &api.AuthorizationControl{
		Target: &api.AuthorizationTarget{
			Scope: c.Target.Scope, Issuer: c.Target.Issuer, Tenant: c.Target.Tenant, ConnectorId: c.Target.ConnectorID,
			Subject: c.Target.Subject, ClientId: c.Target.ClientID, Delegation: c.Target.Delegation,
		},
		Disabled:      c.Disabled,
		RevokedBefore: c.RevokedBefore.Unix(),
		Reason:        c.Reason,
		UpdatedAt:     c.UpdatedAt.Unix(),
	}
}

func (d dexAPI) UpdateAuthorizationControl(ctx context.Context, req *api.UpdateAuthorizationControlReq) (*api.UpdateAuthorizationControlResp, error) {
	target, err := fromAPITarget(req.Target, d.assertions)
	if err != nil {
		return nil, err
	}
	var action lifecycle.Action
	switch req.Action {
	case api.AuthorizationAction_AUTHORIZATION_ACTION_DISABLE:
		action = lifecycle.Disable
	case api.AuthorizationAction_AUTHORIZATION_ACTION_ENABLE:
		action = lifecycle.Enable
	case api.AuthorizationAction_AUTHORIZATION_ACTION_REVOKE:
		action = lifecycle.Revoke
	case api.AuthorizationAction_AUTHORIZATION_ACTION_UNSPECIFIED:
		return nil, status.Error(codes.InvalidArgument, "action is required")
	default:
		return nil, status.Error(codes.InvalidArgument, "action is required")
	}
	if len(req.Reason) > 1024 {
		return nil, status.Error(codes.InvalidArgument, "reason is too long")
	}
	ctl, err := d.lifecycle().Apply(ctx, target, action, req.Reason)
	if err != nil {
		d.logger.ErrorContext(ctx, "failed to update authorization control", "err", err)
		return nil, status.Error(codes.Internal, "update authorization control failed")
	}
	d.logger.InfoContext(ctx, "authorization control updated", "scope", target.Scope, "action", req.Action.String(), "disabled", ctl.Disabled)
	return &api.UpdateAuthorizationControlResp{Control: toAPIControl(ctl)}, nil
}

func (d dexAPI) ListAuthorizationControls(ctx context.Context, req *api.ListAuthorizationControlsReq) (*api.ListAuthorizationControlsResp, error) {
	controls, err := d.s.ListAuthorizationControls(ctx)
	if err != nil {
		d.logger.ErrorContext(ctx, "failed to list authorization controls", "err", err)
		return nil, status.Error(codes.Internal, "list authorization controls failed")
	}
	out := make([]*api.AuthorizationControl, 0, len(controls))
	for _, c := range controls {
		out = append(out, toAPIControl(c))
	}
	return &api.ListAuthorizationControlsResp{Controls: out}, nil
}
