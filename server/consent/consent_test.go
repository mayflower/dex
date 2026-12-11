package consent

import (
	"io"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/server/clientlookup"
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

// TestMetadataClientConsent: consent for a metadata client is keyed by its
// document version, is never skipped server-wide, needs a recorded decision
// even for openid alone, and is asked every time for a non-https callback.
func TestMetadataClientConsent(t *testing.T) {
	const id = "https://agent.example.com/client.json"
	metadata := clientlookup.Client{
		Client:     storage.Client{ID: id, Public: true},
		Provenance: clientlookup.Provenance{Source: clientlookup.SourceMetadataDocument, ConsentDigest: "v1"},
	}
	registered := clientlookup.Client{Client: storage.Client{ID: "app"}}
	require.Equal(t, id+"#v1", Key(metadata))
	require.Equal(t, "app", Key(registered))

	require.True(t, KeyBelongsTo(id, id))
	require.True(t, KeyBelongsTo(id+"#v1", id))
	require.False(t, KeyBelongsTo(id+"x#v1", id))
	require.False(t, KeyBelongsTo("app#v1", "app"), "only metadata client IDs carry versions")

	store := memory.New(slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx := t.Context()
	require.NoError(t, store.CreateUserIdentity(ctx, storage.UserIdentity{UserID: "u", ConnectorID: "c", Consents: map[string][]string{}}))
	req := func(redirect string, scopes ...string) *storage.AuthRequest {
		return &storage.AuthRequest{ClientID: id, RedirectURI: redirect, Scopes: scopes, Claims: storage.Claims{UserID: "u"}, ConnectorID: "c"}
	}

	require.False(t, Satisfied(ctx, store, true, req("https://agent.example.com/cb", "openid"), metadata), "skipApprovalScreen does not apply")
	require.True(t, Satisfied(ctx, store, true, req("https://app.example.com/cb", "openid"), registered))

	require.NoError(t, store.UpdateUserIdentity(ctx, "u", "c", func(old storage.UserIdentity) (storage.UserIdentity, error) {
		old.Consents[Key(metadata)] = []string{}
		return old, nil
	}))
	require.True(t, Satisfied(ctx, store, false, req("https://agent.example.com/cb", "openid"), metadata), "the recorded version is reused")
	require.False(t, Satisfied(ctx, store, false, req("http://127.0.0.1:4000/cb", "openid"), metadata), "a loopback callback is asked every time")
	changed := metadata
	changed.Provenance.ConsentDigest = "v2"
	require.False(t, Satisfied(ctx, store, false, req("https://agent.example.com/cb", "openid"), changed), "another version is asked again")
}
