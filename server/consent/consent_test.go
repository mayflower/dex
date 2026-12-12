package consent

import (
	"io"
	"log/slog"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/server/clientlookup"
	"github.com/dexidp/dex/server/oauth2"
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

// TestSatisfiedNeverForDevice: a device authorization always asks (RFC 8628
// §5.4), whether approval is skipped server-wide or consent was recorded.
func TestSatisfiedNeverForDevice(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	store := memory.New(logger)
	ctx := t.Context()
	require.NoError(t, store.CreateUserIdentity(ctx, storage.UserIdentity{
		UserID: "u", ConnectorID: "c", Consents: map[string][]string{"tv": {"openid", "profile"}},
	}))
	client := clientlookup.Client{Client: storage.Client{ID: "tv"}}
	issuer := oauth2.IssuerURL{URL: url.URL{Scheme: "https", Host: "dex.example.com", Path: "/dex"}}
	for _, redirect := range []string{"/device/callback", "/dex/device/callback"} {
		req := &storage.AuthRequest{ClientID: "tv", RedirectURI: redirect, Scopes: []string{"openid", "profile"}, Claims: storage.Claims{UserID: "u"}, ConnectorID: "c"}
		require.False(t, Satisfied(ctx, store, issuer, true, req, client), redirect)
		require.False(t, Satisfied(ctx, store, issuer, false, req, client), redirect)
	}
	// The same request of the code flow is satisfied, also to a client
	// callback whose path merely ends like the device callback.
	for _, redirect := range []string{"https://app.example.com/callback", "https://app.example.com/oauth/device/callback"} {
		req := &storage.AuthRequest{ClientID: "tv", RedirectURI: redirect, Scopes: []string{"openid", "profile"}, Claims: storage.Claims{UserID: "u"}, ConnectorID: "c"}
		require.True(t, Satisfied(ctx, store, issuer, true, req, client), redirect)
		require.True(t, Satisfied(ctx, store, issuer, false, req, client), redirect)
	}
}

// TestSatisfiedResourceNotSkipped: skipApprovalScreen does not skip the
// approval of an API resource; the user approves it once.
func TestSatisfiedResourceNotSkipped(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	store := memory.New(logger)
	ctx := t.Context()
	require.NoError(t, store.CreateUserIdentity(ctx, storage.UserIdentity{UserID: "u", ConnectorID: "c", Consents: map[string][]string{}}))
	client := clientlookup.Client{Client: storage.Client{ID: "app"}}
	issuer := oauth2.IssuerURL{URL: url.URL{Scheme: "https", Host: "dex.example.com"}}
	req := &storage.AuthRequest{ClientID: "app", RedirectURI: "https://app.example.com/cb", Scopes: []string{"crm.write"}, Resource: "https://crm.example.com/api", Claims: storage.Claims{UserID: "u"}, ConnectorID: "c"}
	require.False(t, Satisfied(ctx, store, issuer, true, req, client))
	plain := *req
	plain.Resource = ""
	require.True(t, Satisfied(ctx, store, issuer, true, &plain, client), "an OIDC request keeps the server-wide skip")
}
