package consent

import (
	"io"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/memory"
)

func TestScopesCoveredByConsent(t *testing.T) {
	tests := []struct {
		name      string
		approved  []string
		requested []string
		want      bool
	}{
		{
			name:      "All scopes covered",
			approved:  []string{"email", "profile"},
			requested: []string{"openid", "email", "profile"},
			want:      true,
		},
		{
			name:      "Missing scope",
			approved:  []string{"email"},
			requested: []string{"openid", "email", "groups"},
			want:      false,
		},
		{
			name:      "Only openid scope skipped",
			approved:  []string{},
			requested: []string{"openid"},
			want:      true,
		},
		{
			name:      "offline_access requires consent",
			approved:  []string{},
			requested: []string{"openid", "offline_access"},
			want:      false,
		},
		{
			name:      "offline_access covered by consent",
			approved:  []string{"offline_access"},
			requested: []string{"openid", "offline_access"},
			want:      true,
		},
		{
			name:      "Nil approved",
			approved:  nil,
			requested: []string{"email"},
			want:      false,
		},
		{
			name:      "Empty requested",
			approved:  []string{"email"},
			requested: []string{},
			want:      true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := scopesCoveredByConsent(tc.approved, tc.requested)
			require.Equal(t, tc.want, got)
		})
	}
}

// TestConsentIsolatedBetweenClients verifies that consent given for
// client-A does not satisfy scope check for client-B.
func TestConsentIsolatedBetweenClients(t *testing.T) {
	approvedForA := map[string][]string{"client-a": {"openid", "email"}}

	// client-b should not have consent.
	require.False(t, scopesCoveredByConsent(approvedForA["client-b"], []string{"openid", "email"}),
		"consent for client-a should not cover client-b")

	// client-a should have consent.
	require.True(t, scopesCoveredByConsent(approvedForA["client-a"], []string{"openid", "email"}),
		"consent for client-a should cover client-a's requested scopes")
}

// TestSatisfiedResourceNotSkipped: skipApprovalScreen does not skip the
// approval of an API resource; the user approves it once.
func TestSatisfiedResourceNotSkipped(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	store := memory.New(logger)
	ctx := t.Context()
	require.NoError(t, store.CreateUserIdentity(ctx, storage.UserIdentity{UserID: "u", ConnectorID: "c", Consents: map[string][]string{}}))
	req := &storage.AuthRequest{ClientID: "app", RedirectURI: "https://app.example.com/cb", Scopes: []string{"crm.write"}, Resource: "https://crm.example.com/api", Claims: storage.Claims{UserID: "u"}, ConnectorID: "c"}
	require.False(t, Satisfied(ctx, store, true, req))
	plain := *req
	plain.Resource = ""
	require.True(t, Satisfied(ctx, store, true, &plain), "an OIDC request keeps the server-wide skip")

	// Remembered consent for the resource skips the page.
	require.NoError(t, store.UpdateUserIdentity(ctx, "u", "c", func(u storage.UserIdentity) (storage.UserIdentity, error) {
		u.ResourceConsents = map[string]map[string][]string{"app": {"https://crm.example.com/api": {"crm.write"}}}
		return u, nil
	}))
	require.True(t, Satisfied(ctx, store, true, req))
	require.True(t, Satisfied(ctx, store, false, req))
	other := *req
	other.Resource = "https://billing.example.com/api"
	require.False(t, Satisfied(ctx, store, false, &other), "consent for one resource does not cover another")
}
