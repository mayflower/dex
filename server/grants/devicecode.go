package grants

import (
	"context"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/dexidp/dex/server/connectors"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/resources"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

// deviceCode serves the RFC 8628 device_code grant. The device polls with its
// device code and its client authentication (RFC 8628 §3.4): until the user
// decides it answers authorization_pending or slow_down; once the user
// approved, the poll of the client the code was issued to redeems the
// authorization code the approval produced and the tokens are minted then
// (RFC 8628 §3.5); once the user refused, it answers access_denied.
type deviceCode struct {
	issuer     *tokens.Issuer
	storage    storage.Storage
	connectors *connectors.Cache
	now        func() time.Time
	logger     *slog.Logger
}

func (g *deviceCode) GrantType() string {
	return oauth2.GrantTypeDeviceCode
}

// RequiresClientAuth is true: a confidential client authenticates and a public
// client identifies itself with its client_id (RFC 8628 §3.4, RFC 6749
// §3.2.1). Only the client the device code was issued to may poll it.
func (g *deviceCode) RequiresClientAuth() bool {
	return true
}

// A resource device code's scopes are checked against the poll (see
// Authorize).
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
	return codeDeps{issuer: g.issuer, storage: g.storage, connectors: g.connectors, logger: g.logger}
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
	// Only the client the code was issued to polls it; another client
	// learns nothing about its state, not even whether it expired, and
	// changes nothing.
	if binding.ClientID != client.ID {
		g.logger.InfoContext(ctx, "device code polled by another client", "client_id", client.ID)
		return nil, invalidCode
	}
	if now.After(deviceToken.Expiry) {
		return nil, &oauth2.Error{Type: oauth2.DeviceTokenExpired, Status: http.StatusBadRequest}
	}
	// A poll may repeat the resource the device asked for, never change it,
	// and for a resource it may not change the scopes either.
	if len(req.Resource) > 0 && req.Resource[0] != binding.Resource {
		return nil, resources.InvalidTarget("The requested resource was not requested for this device code.")
	}
	if binding.Resource != "" && len(req.Scopes) > 0 && !sameScopes(req.Scopes, binding.Scopes) {
		return nil, &oauth2.Error{Type: oauth2.InvalidScope, Description: "The requested scope differs from the device code's.", Status: http.StatusBadRequest}
	}

	switch deviceToken.Status {
	case oauth2.DeviceTokenPending:
		// Rate limiting: increase the poll interval until the device waits
		// long enough.
		slowDown := false
		pollInterval := deviceToken.PollIntervalSeconds
		if now.Before(deviceToken.LastRequestTime.Add(time.Second * time.Duration(pollInterval))) {
			slowDown = true
			pollInterval += 5
		} else {
			pollInterval = 5
		}
		updater := func(old storage.DeviceToken) (storage.DeviceToken, error) {
			old.PollIntervalSeconds = pollInterval
			old.LastRequestTime = now
			return old, nil
		}
		if err := UpdateDeviceToken(ctx, g.storage, req.DeviceCode, updater); err != nil {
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
		return nil, &oauth2.Error{Type: oauth2.AccessDenied, Description: "The authorization request was denied.", Status: http.StatusBadRequest}

	default:
		// Complete: the tokens were released to an earlier poll.
		return nil, invalidCode
	}
}

// release redeems the approved device code's authorization code for the
// polling client and mints the tokens. The client was authenticated by this
// request; the resource policy of a resource device code is applied by the
// code redemption as it is now. Concurrent polls race on the authorization
// code's single-use deletion in ExchangeAuthCode; one of them gets the
// tokens.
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
	if err := UpdateDeviceToken(ctx, g.storage, req.DeviceCode, complete); err != nil {
		// The code is spent, so later polls fail anyway.
		g.logger.ErrorContext(ctx, "failed to complete device token", "err", err)
	}
	return resp, nil
}

// UpdateDeviceToken updates a device token, retrying a few times: a poll and
// the user's decision may update one device token concurrently, and backends
// with optimistic concurrency (etcd, Kubernetes, serializable SQL) then fail
// one of them instead of waiting. The updater sees the current token each
// time; an error it returns is not retried.
func UpdateDeviceToken(ctx context.Context, s storage.Storage, deviceCode string, updater func(storage.DeviceToken) (storage.DeviceToken, error)) error {
	var updaterErr error
	wrapped := func(old storage.DeviceToken) (storage.DeviceToken, error) {
		t, err := updater(old)
		updaterErr = err
		return t, err
	}
	var err error
	for range 3 {
		updaterErr = nil
		if err = s.UpdateDeviceToken(ctx, deviceCode, wrapped); err == nil || err == storage.ErrNotFound || updaterErr != nil {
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
