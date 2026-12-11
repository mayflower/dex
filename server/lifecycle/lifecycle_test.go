package lifecycle

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/memory"
)

var t0 = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *clock) Add(d time.Duration) { c.mu.Lock(); defer c.mu.Unlock(); c.now = c.now.Add(d) }

func newChecker(t *testing.T) (*Checker, *clock) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	c := &clock{now: t0}
	return &Checker{Storage: memory.New(logger), Logger: logger, Now: c.Now}, c
}

func principal(conn, sub string) storage.AuthorizationTarget {
	return storage.AuthorizationTarget{Scope: storage.ControlPrincipal, ConnectorID: conn, Subject: sub}
}

func denial(t *testing.T, err error) *Denial {
	t.Helper()
	var d *Denial
	require.ErrorAs(t, err, &d)
	return d
}

func TestDisableBlocksNewAndExistingAuthority(t *testing.T) {
	ctx := t.Context()
	lc, clk := newChecker(t)
	alice := Subject{ConnectorID: "ldap", UserID: "alice", ClientID: "app"}
	bob := Subject{ConnectorID: "ldap", UserID: "bob", ClientID: "app"}

	require.NoError(t, lc.Authorize(ctx, alice))
	issued := clk.Now()
	clk.Add(time.Minute)

	_, err := lc.Apply(ctx, principal("ldap", "alice"), Disable, "left the company")
	require.NoError(t, err)
	require.ErrorIs(t, lc.Authorize(ctx, alice), ErrDisabled)
	require.ErrorIs(t, lc.Active(ctx, alice, issued), ErrDisabled)
	require.Equal(t, storage.ControlPrincipal, denial(t, lc.Authorize(ctx, alice)).Control.Target.Scope)
	require.NoError(t, lc.Authorize(ctx, bob), "another principal is unaffected")
	require.NoError(t, lc.Active(ctx, bob, issued))

	// Re-enabling allows new authority but does not revive what was
	// retired, including credentials issued in the same second as the
	// disablement.
	clk.Add(time.Minute)
	_, err = lc.Apply(ctx, principal("ldap", "alice"), Enable, "")
	require.NoError(t, err)
	require.NoError(t, lc.Authorize(ctx, alice))
	require.ErrorIs(t, lc.Active(ctx, alice, issued), ErrRevoked)
	require.ErrorIs(t, lc.Active(ctx, alice, clk.Now().Add(-time.Second)), ErrRevoked, "issued while disabled")
	require.NoError(t, lc.Active(ctx, alice, clk.Now()), "issued after re-enabling")

	ctl, err := lc.Storage.GetAuthorizationControl(ctx, principal("ldap", "alice").ID())
	require.NoError(t, err)
	require.False(t, ctl.Disabled)
	require.Equal(t, "left the company", ctl.Reason, "an enable without reason keeps the record of why")
}

func TestRevokeRetiresWithoutDisabling(t *testing.T) {
	ctx := t.Context()
	lc, clk := newChecker(t)
	s := Subject{ConnectorID: "ldap", UserID: "alice", ClientID: "app"}
	issued := clk.Now()
	clk.Add(time.Second)
	_, err := lc.Apply(ctx, storage.AuthorizationTarget{Scope: storage.ControlUserClient, ConnectorID: "ldap", Subject: "alice", ClientID: "app"}, Revoke, "consent withdrawn")
	require.NoError(t, err)
	require.NoError(t, lc.Authorize(ctx, s), "the user may sign in again")
	require.ErrorIs(t, lc.Active(ctx, s, issued), ErrRevoked)
	require.NoError(t, lc.Active(ctx, s, clk.Now()), "a new sign-in is current")
	require.NoError(t, lc.Active(ctx, Subject{ConnectorID: "ldap", UserID: "alice", ClientID: "other"}, issued), "only that client relationship")
}

func TestRevokedBeforeNeverMovesBack(t *testing.T) {
	ctx := t.Context()
	lc, clk := newChecker(t)
	target := storage.AuthorizationTarget{Scope: storage.ControlClient, ClientID: "app"}
	first, err := lc.Apply(ctx, target, Revoke, "")
	require.NoError(t, err)
	clk.Add(-time.Hour) // a replica with a slow clock
	second, err := lc.Apply(ctx, target, Enable, "")
	require.NoError(t, err)
	require.Equal(t, first.RevokedBefore, second.RevokedBefore)
}

func TestScopes(t *testing.T) {
	ctx := t.Context()
	issued := t0.Add(-time.Minute)
	for name, tc := range map[string]struct {
		target   storage.AuthorizationTarget
		affected []Subject
		spared   []Subject
	}{
		"client": {
			target:   storage.AuthorizationTarget{Scope: storage.ControlClient, ClientID: "app"},
			affected: []Subject{{ConnectorID: "ldap", UserID: "alice", ClientID: "app"}, {UserID: "app", ClientID: "app"}},
			spared:   []Subject{{ConnectorID: "ldap", UserID: "alice", ClientID: "other"}},
		},
		"client_credentials principal": {
			target:   principal("", "svc"),
			affected: []Subject{{UserID: "svc", ClientID: "svc"}},
			// A connector named like the grant is an ordinary connector.
			spared: []Subject{{ConnectorID: "ldap", UserID: "svc", ClientID: "app"}, {ConnectorID: "client_credentials", UserID: "svc", ClientID: "app"}},
		},
		"connector named client_credentials": {
			target:   principal("client_credentials", "svc"),
			affected: []Subject{{ConnectorID: "client_credentials", UserID: "svc", ClientID: "app"}},
			spared:   []Subject{{UserID: "svc", ClientID: "svc"}},
		},
		"user_client": {
			target:   storage.AuthorizationTarget{Scope: storage.ControlUserClient, ConnectorID: "ldap", Subject: "alice", ClientID: "app"},
			affected: []Subject{{ConnectorID: "ldap", UserID: "alice", ClientID: "app"}},
			spared:   []Subject{{ConnectorID: "ldap", UserID: "alice", ClientID: "other"}, {ConnectorID: "ldap", UserID: "bob", ClientID: "app"}},
		},
		"same subject in another connector": {
			target:   principal("ldap", "alice"),
			affected: []Subject{{ConnectorID: "ldap", UserID: "alice"}},
			spared:   []Subject{{ConnectorID: "github", UserID: "alice"}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			lc, _ := newChecker(t)
			_, err := lc.Apply(ctx, tc.target, Disable, "")
			require.NoError(t, err)
			for _, s := range tc.affected {
				require.ErrorIs(t, lc.Authorize(ctx, s), ErrDisabled, "%+v", s)
			}
			for _, s := range tc.spared {
				require.NoError(t, lc.Authorize(ctx, s), "%+v", s)
				require.NoError(t, lc.Active(ctx, s, issued), "%+v", s)
			}
		})
	}
}

// failingStorage fails every control read.
type failingStorage struct{ storage.Storage }

func (failingStorage) GetAuthorizationControl(context.Context, string) (storage.AuthorizationControl, error) {
	return storage.AuthorizationControl{}, errors.New("database down")
}

func TestStorageFailureFailsClosed(t *testing.T) {
	lc, _ := newChecker(t)
	lc.Storage = failingStorage{lc.Storage}
	s := Subject{ConnectorID: "ldap", UserID: "alice", ClientID: "app"}
	require.ErrorIs(t, lc.Authorize(t.Context(), s), ErrUnavailable)
	require.ErrorIs(t, lc.Active(t.Context(), s, t0), ErrUnavailable)
	require.Equal(t, oauth2.ServerError, GrantError(lc.Authorize(t.Context(), s)).Type)
}

func TestCorruptControlFailsClosed(t *testing.T) {
	lc, _ := newChecker(t)
	// A record stored under alice's ID that names someone else.
	require.NoError(t, lc.Storage.CreateAuthorizationControl(t.Context(), storage.AuthorizationControl{
		ID: principal("ldap", "alice").ID(), Target: principal("ldap", "mallory"),
	}))
	require.ErrorIs(t, lc.Authorize(t.Context(), Subject{ConnectorID: "ldap", UserID: "alice"}), ErrUnavailable)
}

func TestGrantError(t *testing.T) {
	ctx := t.Context()
	lc, _ := newChecker(t)
	require.Nil(t, GrantError(nil))
	_, err := lc.Apply(ctx, storage.AuthorizationTarget{Scope: storage.ControlClient, ClientID: "app"}, Disable, "")
	require.NoError(t, err)
	_, err = lc.Apply(ctx, principal("ldap", "alice"), Disable, "")
	require.NoError(t, err)
	require.Equal(t, oauth2.UnauthorizedClient, GrantError(lc.Authorize(ctx, Subject{ClientID: "app"})).Type)
	require.Equal(t, oauth2.InvalidGrant, GrantError(lc.Authorize(ctx, Subject{ConnectorID: "ldap", UserID: "alice", ClientID: "other"})).Type)
}

func TestNilCheckerAllows(t *testing.T) {
	var lc *Checker
	require.NoError(t, lc.Authorize(t.Context(), Subject{UserID: "x"}))
	require.NoError(t, lc.Active(t.Context(), Subject{UserID: "x"}, time.Time{}))
}

func TestApplyValidates(t *testing.T) {
	lc, _ := newChecker(t)
	_, err := lc.Apply(t.Context(), storage.AuthorizationTarget{Scope: storage.ControlClient}, Disable, "")
	require.Error(t, err)
	_, err = lc.Apply(t.Context(), storage.AuthorizationTarget{Scope: storage.ControlClient, ClientID: "app", Subject: "x"}, Disable, "")
	require.Error(t, err, "fields outside the scope are refused")
	_, err = lc.Apply(t.Context(), storage.AuthorizationTarget{Scope: storage.ControlClient, ClientID: "app"}, Action(42), "")
	require.Error(t, err)
}

// TestConcurrentApply creates one control from many writers: the
// create/update race ends with a single record that reflects the last write.
func TestConcurrentApply(t *testing.T) {
	lc, _ := newChecker(t)
	target := principal("ldap", "alice")
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := lc.Apply(context.Background(), target, Revoke, "")
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	_, err := lc.Apply(t.Context(), target, Disable, "")
	require.NoError(t, err)
	list, err := lc.Storage.ListAuthorizationControls(t.Context())
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.True(t, list[0].Disabled)
}

func TestEnableOfAnEnabledTargetRevokesNothing(t *testing.T) {
	ctx := t.Context()
	lc, clk := newChecker(t)
	s := Subject{ConnectorID: "ldap", UserID: "alice", ClientID: "app"}
	issued := clk.Now()
	clk.Add(time.Minute)
	_, err := lc.Apply(ctx, principal("ldap", "alice"), Enable, "")
	require.NoError(t, err)
	require.NoError(t, lc.Active(ctx, s, issued), "an idempotent enable retires nothing")
	_, err = lc.Apply(ctx, principal("ldap", "alice"), Enable, "")
	require.NoError(t, err)
	require.NoError(t, lc.Active(ctx, s, issued))
}

// TestRevokeSettles: a credential issued by a request that was checked
// before the revocation was committed, but issued after it, is retired by
// the second step.
func TestRevokeSettles(t *testing.T) {
	ctx := t.Context()
	lc, clk := newChecker(t)
	lc.Settle = 200 * time.Millisecond
	s := Subject{ConnectorID: "ldap", UserID: "alice", ClientID: "app"}
	inFlight := make(chan time.Time, 1)
	go func() {
		// Issued while Apply waits: after the first write.
		time.Sleep(50 * time.Millisecond)
		clk.Add(time.Second)
		inFlight <- clk.Now()
		clk.Add(time.Second)
	}()
	ctl, err := lc.Apply(ctx, storage.AuthorizationTarget{Scope: storage.ControlUserClient, ConnectorID: "ldap", Subject: "alice", ClientID: "app"}, Revoke, "")
	require.NoError(t, err)
	issued := <-inFlight
	require.True(t, issued.Before(ctl.RevokedBefore))
	require.ErrorIs(t, lc.Active(ctx, s, issued), ErrRevoked)
	require.NoError(t, lc.Active(ctx, s, clk.Now()))
}
