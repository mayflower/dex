// Package lifecycle decides whether an authorization is still current: the
// common check every issuance path and introspection run against the
// operator-managed authorization controls (storage.AuthorizationControl).
//
// A control applies to an issuer partition, a principal, a client, a
// principal's relationship with a client, or a delegation reference. It has
// two effects:
//
//   - Disabled stops new authority: no code is redeemed, no token issued or
//     refreshed, and no assertion accepted for a subject the control covers.
//   - RevokedBefore retires existing credentials issued before it. Every
//     change moves it forward, so re-enabling a target or signing in again
//     never revives a credential retired earlier.
//
// Checks read storage on every call; there is no cache, so a committed
// change is observed by the next check on every replica sharing the storage.
// A storage failure fails the check closed.
package lifecycle

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/dexidp/dex/server/assertion"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/storage"
)

// Subject is everything an authorization is attributed to. Empty fields are
// not checked.
type Subject struct {
	// Issuer and Tenant are the verified trust context of an assertion
	// principal (#4); empty for interactive users and clients.
	Issuer string
	Tenant string
	// ConnectorID and UserID identify the principal: a connector user, an
	// assertion principal (bound connector or synthetic namespace), or for
	// client_credentials the client itself under the empty connector.
	ConnectorID string
	UserID      string
	// ClientID is the OAuth client the authorization was issued to.
	ClientID string
	// Delegations are delegation references the authorization rests on.
	Delegations []string
}

// FromPrincipal is the subject of a verified assertion principal (ID-JAG,
// WAG, delegated exchanges) presented by clientID. Its principal tuple is the
// stable identity #4 resolves, so a control set on that tuple applies however
// many fresh assertions the issuer signs.
func FromPrincipal(p assertion.Principal, clientID string) Subject {
	return Subject{Issuer: p.Issuer, Tenant: p.Tenant, ConnectorID: p.ConnectorID, UserID: p.Subject, ClientID: clientID}
}

// targets lists the controls that cover s.
func (s Subject) targets() []storage.AuthorizationTarget {
	var out []storage.AuthorizationTarget
	if s.Issuer != "" {
		out = append(out, storage.AuthorizationTarget{Scope: storage.ControlIssuer, Issuer: s.Issuer})
		if s.Tenant != "" {
			out = append(out, storage.AuthorizationTarget{Scope: storage.ControlIssuer, Issuer: s.Issuer, Tenant: s.Tenant})
		}
	}
	// The client_credentials principal has an empty connector; it is still a
	// principal (the client acting for itself).
	if s.UserID != "" {
		out = append(out, storage.AuthorizationTarget{Scope: storage.ControlPrincipal, ConnectorID: principalConnector(s.ConnectorID), Subject: s.UserID})
		if s.ClientID != "" {
			out = append(out, storage.AuthorizationTarget{Scope: storage.ControlUserClient, ConnectorID: principalConnector(s.ConnectorID), Subject: s.UserID, ClientID: s.ClientID})
		}
	}
	if s.ClientID != "" {
		out = append(out, storage.AuthorizationTarget{Scope: storage.ControlClient, ClientID: s.ClientID})
	}
	for _, d := range s.Delegations {
		if d != "" {
			out = append(out, storage.AuthorizationTarget{Scope: storage.ControlDelegation, Delegation: d})
		}
	}
	return out
}

// ClientConnector names the empty connector of client_credentials principals
// in controls, where an empty field means "unset".
const ClientConnector = "client_credentials"

func principalConnector(id string) string {
	if id == "" {
		return ClientConnector
	}
	return id
}

// Errors of a check.
var (
	// ErrDisabled: a control covering the subject is disabled.
	ErrDisabled = errors.New("authorization disabled")
	// ErrRevoked: the credential was issued before a control's RevokedBefore.
	ErrRevoked = errors.New("authorization revoked")
	// ErrUnavailable: the controls could not be read; the check fails closed.
	ErrUnavailable = errors.New("authorization state unavailable")
)

// Denial carries the control that denied a check.
type Denial struct {
	Err     error
	Control storage.AuthorizationControl
}

func (d *Denial) Error() string { return d.Err.Error() + " (" + d.Control.Target.Scope + ")" }
func (d *Denial) Unwrap() error { return d.Err }

// Checker evaluates authorization controls.
type Checker struct {
	Storage storage.Storage
	Logger  *slog.Logger
	Now     func() time.Time
	// Settle is how long Apply waits on Revoke before it moves RevokedBefore
	// again, to retire credentials of requests that were in flight when the
	// revocation was committed. Zero disables the second step.
	Settle time.Duration
}

func (c *Checker) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// Authorize checks that new authority may be granted to s: no covering
// control is disabled. A nil checker allows everything.
func (c *Checker) Authorize(ctx context.Context, s Subject) error {
	return c.check(ctx, s, time.Time{}, false)
}

// Active checks that a credential for s issued at issuedAt is still current:
// no covering control is disabled, and none retired it. For a refresh token,
// issuedAt is the time of the original grant, kept across rotation.
func (c *Checker) Active(ctx context.Context, s Subject, issuedAt time.Time) error {
	return c.check(ctx, s, issuedAt, true)
}

func (c *Checker) check(ctx context.Context, s Subject, issuedAt time.Time, existing bool) error {
	if c == nil || c.Storage == nil {
		return nil
	}
	for _, t := range s.targets() {
		ctl, err := c.Storage.GetAuthorizationControl(ctx, t.ID())
		if errors.Is(err, storage.ErrNotFound) {
			continue
		}
		if err != nil {
			if c.Logger != nil {
				c.Logger.ErrorContext(ctx, "failed to read authorization control", "scope", t.Scope, "err", err)
			}
			return ErrUnavailable
		}
		if ctl.Target != t {
			// A digest collision or a corrupt record: fail closed.
			return ErrUnavailable
		}
		if ctl.Disabled {
			return &Denial{Err: ErrDisabled, Control: ctl}
		}
		if existing && issuedAt.Before(ctl.RevokedBefore) {
			return &Denial{Err: ErrRevoked, Control: ctl}
		}
	}
	return nil
}

// GrantError maps a check failure at the token endpoint: a disabled client is
// unauthorized_client, any other denial (including a client's revoked
// grants) invalid_grant, an unavailable state server_error. It returns nil
// for nil.
func GrantError(err error) *oauth2.Error {
	var d *Denial
	switch {
	case err == nil:
		return nil
	case errors.As(err, &d) && d.Control.Target.Scope == storage.ControlClient && errors.Is(err, ErrDisabled):
		return &oauth2.Error{Type: oauth2.UnauthorizedClient, Description: "The client is disabled.", Status: http.StatusBadRequest}
	case errors.As(err, &d):
		return &oauth2.Error{Type: oauth2.InvalidGrant, Description: "The authorization is no longer valid.", Status: http.StatusBadRequest}
	default:
		return &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
}

// Action is an administrative change of a control.
type Action int

const (
	// Disable stops new authority and retires existing credentials.
	Disable Action = iota + 1
	// Enable allows new authority again. Credentials issued before it stay
	// retired, including any issued concurrently with the disablement.
	// Enabling a target that is not disabled changes nothing.
	Enable
	// Revoke retires existing credentials without disabling the target.
	Revoke
)

// DefaultSettle is how long Apply waits before it moves RevokedBefore a
// second time on Revoke; see Checker.Settle.
const DefaultSettle = time.Second

// ReservedConnectorID reports connector IDs that would alias a principal
// namespace of authorization controls: the client_credentials namespace and
// the synthetic namespaces of assertion principals.
func ReservedConnectorID(id string) bool {
	return id == ClientConnector ||
		strings.HasPrefix(id, string(assertion.KindHuman)+":") ||
		strings.HasPrefix(id, string(assertion.KindWorkload)+":")
}

// Apply records action on target and returns the resulting control.
// RevokedBefore only ever moves forward: Disable and Revoke move it to now,
// Enable of a disabled target too (retiring what was issued while the
// disablement was being written).
//
// A request whose check ran just before a revocation was committed may still
// issue a credential afterwards. Disable covers it through the disabled flag;
// for Revoke, Apply waits Settle and moves RevokedBefore again, so such
// in-flight credentials are retired too. Settle bounds how long an in-flight
// request may take between its check and the issuance.
func (c *Checker) Apply(ctx context.Context, target storage.AuthorizationTarget, action Action, reason string) (storage.AuthorizationControl, error) {
	if err := target.Validate(); err != nil {
		return storage.AuthorizationControl{}, err
	}
	if action != Disable && action != Enable && action != Revoke {
		return storage.AuthorizationControl{}, errors.New("unknown action")
	}
	ctl, err := c.write(ctx, target, func(ctl storage.AuthorizationControl, now time.Time) storage.AuthorizationControl {
		advance := true
		switch action {
		case Disable:
			ctl.Disabled = true
		case Enable:
			advance = ctl.Disabled
			ctl.Disabled = false
		case Revoke:
		}
		if advance && now.After(ctl.RevokedBefore) {
			ctl.RevokedBefore = now
		}
		if reason != "" || action != Enable {
			ctl.Reason = reason
		}
		ctl.UpdatedAt = now
		return ctl
	})
	if err != nil || action != Revoke || c.Settle <= 0 {
		return ctl, err
	}
	select {
	case <-ctx.Done():
		return storage.AuthorizationControl{}, ctx.Err()
	case <-time.After(c.Settle):
	}
	return c.write(ctx, target, func(ctl storage.AuthorizationControl, now time.Time) storage.AuthorizationControl {
		if now.After(ctl.RevokedBefore) {
			ctl.RevokedBefore = now
		}
		ctl.UpdatedAt = now
		return ctl
	})
}

// write creates or updates target's control with update.
func (c *Checker) write(ctx context.Context, target storage.AuthorizationTarget, update func(storage.AuthorizationControl, time.Time) storage.AuthorizationControl) (storage.AuthorizationControl, error) {
	id := target.ID()
	for range 3 {
		var result storage.AuthorizationControl
		err := c.Storage.UpdateAuthorizationControl(ctx, id, func(old storage.AuthorizationControl) (storage.AuthorizationControl, error) {
			result = update(old, c.now().UTC())
			return result, nil
		})
		if err == nil {
			return result, nil
		}
		if !errors.Is(err, storage.ErrNotFound) {
			return storage.AuthorizationControl{}, err
		}
		result = update(storage.AuthorizationControl{ID: id, Target: target}, c.now().UTC())
		err = c.Storage.CreateAuthorizationControl(ctx, result)
		if err == nil {
			return result, nil
		}
		if !errors.Is(err, storage.ErrAlreadyExists) {
			return storage.AuthorizationControl{}, err
		}
		// Created concurrently: update it.
	}
	return storage.AuthorizationControl{}, errors.New("authorization control update conflict")
}

// ReasonIssued is the reason of an inert control that records that a client
// was issued grants (see RecordIssued).
const ReasonIssued = "grants issued"

// RecordIssued makes sure a control exists for target, so that a later
// decision can tell whether anything was issued to it. A new control is
// inert: not disabled, no revocation. An existing control is left as it is.
func RecordIssued(ctx context.Context, st storage.Storage, target storage.AuthorizationTarget, now time.Time) error {
	if _, err := st.GetAuthorizationControl(ctx, target.ID()); err == nil || !errors.Is(err, storage.ErrNotFound) {
		return err
	}
	err := st.CreateAuthorizationControl(ctx, storage.AuthorizationControl{ID: target.ID(), Target: target, Reason: ReasonIssued, UpdatedAt: now.UTC()})
	if errors.Is(err, storage.ErrAlreadyExists) {
		return nil
	}
	return err
}
