package tokens

import (
	"crypto/rand"
	"crypto/rsa"
	"log/slog"
	"net/url"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/server/internal"
	"github.com/dexidp/dex/server/signer"
	"github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/memory"
)

func newTestIssuer(t *testing.T) (*Issuer, storage.Storage) {
	t.Helper()
	logger := slog.New(slog.DiscardHandler)
	store := memory.New(logger)

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	sig, err := signer.NewMockSigner(key)
	require.NoError(t, err)

	issuerURL, err := url.Parse("https://issuer.example.com")
	require.NoError(t, err)

	return NewIssuer(store, sig, *issuerURL, time.Hour, time.Now, logger), store
}

func testAuthorization() Authorization {
	return Authorization{
		Client:        storage.Client{ID: "client-1"},
		Claims:        storage.Claims{UserID: "u1", Username: "alice", Email: "alice@example.com"},
		Scopes:        []string{"openid", "email", "offline_access"},
		ConnectorID:   "mock",
		Nonce:         "n",
		ConnectorData: []byte(`{"conn":"data"}`),
	}
}

func TestIssuerIssue(t *testing.T) {
	ctx := t.Context()
	iss, store := newTestIssuer(t)
	auth := testAuthorization()

	// With refresh requested: access + id + refresh, and the refresh token is persisted.
	ts, err := iss.Issue(ctx, auth, "", true)
	require.NoError(t, err)
	require.NotEmpty(t, ts.AccessToken)
	require.NotEmpty(t, ts.IDToken)
	require.NotEmpty(t, ts.RefreshToken)

	var rt internal.RefreshToken
	require.NoError(t, internal.Unmarshal(ts.RefreshToken, &rt))
	stored, err := store.GetRefresh(ctx, rt.RefreshId)
	require.NoError(t, err)
	require.Equal(t, "client-1", stored.ClientID)
	require.Equal(t, "mock", stored.ConnectorID)
	require.Equal(t, auth.ConnectorData, stored.ConnectorData)

	sess, err := store.GetOfflineSessions(ctx, "u1", "mock")
	require.NoError(t, err)
	require.Contains(t, sess.Refresh, "client-1")

	// Without refresh: access + id only.
	ts2, err := iss.Issue(ctx, auth, "", false)
	require.NoError(t, err)
	require.NotEmpty(t, ts2.AccessToken)
	require.NotEmpty(t, ts2.IDToken)
	require.Empty(t, ts2.RefreshToken)
}

// TestIssuerTokenTypes checks that only a client in TypedAccessTokenClients
// gets typed access tokens, typed dex-access+jwt rather than at+jwt (they are
// no RFC 9068 tokens: no client_id, aud the client), and that ID tokens are
// always typed "JWT", which access tokens never are.
func TestIssuerTokenTypes(t *testing.T) {
	headerType := func(token string) (any, bool) {
		jws, err := jose.ParseSigned(token, []jose.SignatureAlgorithm{jose.RS256})
		require.NoError(t, err)
		typ, ok := jws.Signatures[0].Protected.ExtraHeaders[jose.HeaderType]
		return typ, ok
	}

	iss, _ := newTestIssuer(t)

	ts, err := iss.Issue(t.Context(), testAuthorization(), "", false)
	require.NoError(t, err)
	_, ok := headerType(ts.AccessToken)
	require.False(t, ok, "access token has a typ without TypedAccessTokenClients")
	typ, ok := headerType(ts.IDToken)
	require.True(t, ok, "ID token has no typ")
	require.Equal(t, "JWT", typ)

	iss.TypedAccessTokenClients = map[string]bool{"client-1": true}

	ts, err = iss.Issue(t.Context(), testAuthorization(), "", false)
	require.NoError(t, err)
	typ, ok = headerType(ts.AccessToken)
	require.True(t, ok, "selected client's access token has no typ")
	require.Equal(t, "dex-access+jwt", typ)
	typ, _ = headerType(ts.IDToken)
	require.Equal(t, "JWT", typ, "selected client's ID token")

	other := testAuthorization()
	other.Client = storage.Client{ID: "client-2"}
	ts, err = iss.Issue(t.Context(), other, "", false)
	require.NoError(t, err)
	_, ok = headerType(ts.AccessToken)
	require.False(t, ok, "another client's access token has a typ")
}

// TestOwnEndpointsNoLeeway: Dex's own endpoints (token exchange,
// introspection) validate resource tokens with the clock that set exp, so an
// expired token is expired at once; resource servers keep their leeway.
func TestOwnEndpointsNoLeeway(t *testing.T) {
	iss, _ := newTestIssuer(t)
	clock := time.Now()
	iss.now = func() time.Time { return clock }
	raw, _, err := iss.SignAPIAccessToken(t.Context(), APIAuthorization{ClientID: "c", Subject: "s", Resource: "https://api.example.com/", Scopes: []string{"a"}, Lifetime: time.Minute})
	require.NoError(t, err)

	clock = clock.Add(time.Minute + 10*time.Second)
	_, err = iss.ValidateAPIAccessToken(t.Context(), raw)
	require.ErrorContains(t, err, "expired")

	v := &APIAccessTokenValidator{Issuer: iss.URL(), Keys: &signer.KeySet{Signer: iss.signer, AcceptAccessTokens: true}, Now: iss.now}
	_, err = v.Validate(t.Context(), raw, "https://api.example.com/")
	require.NoError(t, err, "a resource server keeps the default leeway")
}
