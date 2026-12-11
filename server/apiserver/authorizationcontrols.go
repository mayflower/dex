package apiserver

import (
	"context"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/dexidp/dex/api/v2"
	"github.com/dexidp/dex/server/lifecycle"
	"github.com/dexidp/dex/storage"
)

// The gRPC API is the trusted operator boundary: a caller that may use it may
// change any authorization control. Applications never get these credentials;
// a self-service path needs its own scoped authorization check.

func (d dexAPI) lifecycle() *lifecycle.Checker {
	return &lifecycle.Checker{Storage: d.s, Logger: d.logger, Settle: lifecycle.DefaultSettle}
}

func fromAPITarget(t *api.AuthorizationTarget) (storage.AuthorizationTarget, error) {
	if t == nil {
		return storage.AuthorizationTarget{}, status.Error(codes.InvalidArgument, "target is required")
	}
	target := storage.AuthorizationTarget{
		Scope: t.Scope, ConnectorID: t.ConnectorId, Subject: t.Subject, ClientID: t.ClientId,
	}
	if err := target.Validate(); err != nil {
		return storage.AuthorizationTarget{}, status.Error(codes.InvalidArgument, err.Error())
	}
	return target, nil
}

func toAPIControl(c storage.AuthorizationControl) *api.AuthorizationControl {
	return &api.AuthorizationControl{
		Target: &api.AuthorizationTarget{
			Scope: c.Target.Scope, ConnectorId: c.Target.ConnectorID, Subject: c.Target.Subject, ClientId: c.Target.ClientID,
		},
		Disabled:      c.Disabled,
		RevokedBefore: c.RevokedBefore.Unix(),
		Reason:        c.Reason,
		UpdatedAt:     c.UpdatedAt.Unix(),
	}
}

func (d dexAPI) UpdateAuthorizationControl(ctx context.Context, req *api.UpdateAuthorizationControlReq) (*api.UpdateAuthorizationControlResp, error) {
	target, err := fromAPITarget(req.Target)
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
		d.logger.Error("failed to update authorization control", "err", err)
		return nil, status.Error(codes.Internal, "update authorization control failed")
	}
	d.logger.Info("authorization control updated", "scope", target.Scope, "action", req.Action.String(), "disabled", ctl.Disabled)
	return &api.UpdateAuthorizationControlResp{Control: toAPIControl(ctl)}, nil
}

func (d dexAPI) ListAuthorizationControls(ctx context.Context, req *api.ListAuthorizationControlsReq) (*api.ListAuthorizationControlsResp, error) {
	controls, err := d.s.ListAuthorizationControls(ctx)
	if err != nil {
		d.logger.Error("failed to list authorization controls", "err", err)
		return nil, status.Error(codes.Internal, "list authorization controls failed")
	}
	out := make([]*api.AuthorizationControl, 0, len(controls))
	for _, c := range controls {
		out = append(out, toAPIControl(c))
	}
	return &api.ListAuthorizationControlsResp{Controls: out}, nil
}
