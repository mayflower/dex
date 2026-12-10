package resources

import (
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/memory"
)

func TestParseIndicator(t *testing.T) {
	for _, tc := range []struct {
		name    string
		values  []string
		want    string
		wantErr bool
	}{
		{name: "none"},
		{name: "one", values: []string{"https://api.example.com"}, want: "https://api.example.com"},
		// RFC 6749 §3.1, §3.2: a parameter sent without a value is omitted.
		{name: "empty", values: []string{""}},
		{name: "empty and one", values: []string{"", "https://api.example.com"}, want: "https://api.example.com"},
		{name: "two", values: []string{"https://a.example", "https://b.example"}, wantErr: true},
		{name: "relative", values: []string{"/api"}, wantErr: true},
		{name: "fragment", values: []string{"https://api.example.com#x"}, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			values := append([]string(nil), tc.values...)
			got, oerr := ParseIndicator(values)
			require.Equal(t, tc.values, values, "the caller's values are not modified")
			if tc.wantErr {
				require.NotNil(t, oerr)
				require.Equal(t, oauth2.InvalidTarget, oerr.Type)
				return
			}
			require.Nil(t, oerr)
			require.Equal(t, tc.want, got)
		})
	}
}

// TestAuthorizeDeduplicatesScopes: a repeated scope is granted once, in the
// order of its first occurrence (RFC 6749 §3.3).
func TestAuthorizeDeduplicatesScopes(t *testing.T) {
	ctx := t.Context()
	logger := slog.New(slog.DiscardHandler)
	store := memory.New(logger)
	require.NoError(t, store.CreateResource(ctx, storage.Resource{
		ID: "https://api.example.com", Name: "API", Scopes: []string{"api.read", "api.write"},
		Grants: []storage.ResourceGrant{{ClientID: "app", GrantTypes: []string{"client_credentials"}, Scopes: []string{"api.read", "api.write"}}},
	}))

	target, oerr := Authorize(ctx, store, logger, "https://api.example.com", "app", "client_credentials",
		[]string{"api.write", "api.read", "api.write", "api.read"}, nil)
	require.Nil(t, oerr)
	require.Equal(t, []string{"api.write", "api.read"}, target.Scopes)
}
