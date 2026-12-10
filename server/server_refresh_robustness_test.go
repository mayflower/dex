package server

// Refresh-token and authorization-code robustness (mayflower/dex#26, group C):
// reuse detection, public-client rotation, issuance ordering, error codes and
// the introspection of refresh tokens.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/dexidp/dex/server/internal"
	"github.com/dexidp/dex/server/signer"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/memory"
)

// postTokenForm posts a token request straight to the server's handler.
func postTokenForm(t *testing.T, s *Server, form url.Values, clientID, secret string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, s.issuerURL.JoinPath("token").String(), strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if secret != "" {
		req.SetBasicAuth(clientID, secret)
	}
	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, req)
	var body map[string]any
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body), rr.Body.String())
	return rr.Code, body
}

// introspectAsSelf introspects token as clientID, which may see its own tokens.
func introspectAsSelf(t *testing.T, s *Server, clientID, secret, token string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, s.issuerURL.JoinPath("token", "introspect").String(), strings.NewReader(url.Values{"token": {token}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(clientID, secret)
	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, req)
	var body map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &body)
	return rr.Code, body
}

func marshalRefresh(t *testing.T, id, secret string) string {
	t.Helper()
	raw, err := internal.Marshal(&internal.RefreshToken{RefreshId: id, Token: secret})
	require.NoError(t, err)
	return raw
}

// seedRefresh stores a refresh token for clientID and references it from the
// user's offline session.
func seedRefresh(t *testing.T, s storage.Storage, rt storage.RefreshToken, sessionID string) {
	t.Helper()
	ctx := t.Context()
	if rt.CreatedAt.IsZero() {
		rt.CreatedAt, rt.LastUsed = time.Now(), time.Now()
	}
	require.NoError(t, s.CreateRefresh(ctx, rt))
	ref := &storage.RefreshTokenRef{ID: rt.ID, ClientID: rt.ClientID, SessionID: sessionID}
	err := s.CreateOfflineSessions(ctx, storage.OfflineSessions{
		UserID: rt.Claims.UserID, ConnID: rt.ConnectorID,
		Refresh: map[string]*storage.RefreshTokenRef{rt.ClientID: ref},
	})
	if errors.Is(err, storage.ErrAlreadyExists) {
		err = s.UpdateOfflineSessions(ctx, rt.Claims.UserID, rt.ConnectorID, func(o storage.OfflineSessions) (storage.OfflineSessions, error) {
			o.Refresh[rt.ClientID] = ref
			return o, nil
		})
	}
	require.NoError(t, err)
}

func memoryReplicas(t *testing.T) (storage.Storage, storage.Storage) {
	s := memory.New(newLogger(t))
	return s, s
}

// testRefreshReuseRevokes: an attacker rotates a stolen refresh token first;
// when the legitimate client then presents the replaced token, the grant is
// revoked (RFC 9700 §4.14.2), on whichever replica the requests land.
func testRefreshReuseRevokes(t *testing.T, open func(t *testing.T) (storage.Storage, storage.Storage)) {
	r := newReplicaPair(t, open)
	conf := r.conf("offline_access", "crm.read")
	verifier := oauth2.GenerateVerifier()
	params := authorize(t, browser(r.balancer), conf.AuthCodeURL("st", oauth2.S256ChallengeOption(verifier),
		oauth2.SetAuthURLParam("connector_id", r.connID), oauth2.SetAuthURLParam("resource", r.resource)))
	tok, err := conf.Exchange(r.ctx, params.Get("code"), oauth2.VerifierOption(verifier))
	require.NoError(t, err)
	stolen := tok.RefreshToken

	// The attacker refreshes first, on replica A.
	res := postRefreshTo(t, r.replicas[0], r.issuer, r.clientID, "s", stolen)
	require.Equal(t, http.StatusOK, res.status, res.body)
	attackers := res.str("refresh_token")
	require.NotEqual(t, stolen, attackers)

	// The legitimate client presents the replaced token on replica B.
	res = postRefreshTo(t, r.replicas[1], r.issuer, r.clientID, "s", stolen)
	require.Equal(t, http.StatusBadRequest, res.status, res.body)
	require.Equal(t, "invalid_grant", res.str("error"))

	// The attacker's current token is revoked on both replicas.
	for _, h := range r.replicas {
		res = postRefreshTo(t, h, r.issuer, r.clientID, "s", attackers)
		require.Equal(t, "invalid_grant", res.str("error"), res.body)
	}
	sessions, err := r.storage.GetOfflineSessions(t.Context(), mockUserID, r.connID)
	require.NoError(t, err)
	require.NotContains(t, sessions.Refresh, r.clientID)
}

func TestRefreshReuseRevokesGrant(t *testing.T) {
	testRefreshReuseRevokes(t, memoryReplicas)
}

// TestRefreshReuseOfObsoleteTokenRevokes presents the previous secret after
// the reuse interval: the current token is revoked too.
func TestRefreshReuseOfObsoleteTokenRevokes(t *testing.T) {
	t0 := time.Now()
	httpServer, s := newTestServer(t, func(c *Config) {
		c.RefreshTokenPolicy = tokens.NewRefreshStrategy(true, 0, 0, 0, func() time.Time { return t0 })
	})
	defer httpServer.Close()
	mockRefreshTokenTestStorage(t, s.storage, true) // current "testtest", obsolete "bar"

	status, body := postTokenForm(t, s, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {marshalRefresh(t, "test", "bar")}}, "test", "barfoo")
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, "invalid_grant", body["error"])

	_, err := s.storage.GetRefresh(t.Context(), "test")
	require.ErrorIs(t, err, storage.ErrNotFound, "the active token of the grant is revoked")
	status, body = postTokenForm(t, s, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {marshalRefresh(t, "test", "testtest")}}, "test", "barfoo")
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, "invalid_grant", body["error"])
}

// TestRefreshPublicClientAlwaysRotates: disableRotation does not apply to
// public clients (MCP authorization, RFC 9700 §4.14.2).
func TestRefreshPublicClientAlwaysRotates(t *testing.T) {
	httpServer, s := newTestServer(t, func(c *Config) {
		c.RefreshTokenPolicy = tokens.NewRefreshStrategy(false, 0, 0, 0, nil) // disableRotation: true
	})
	defer httpServer.Close()
	mockRefreshTokenTestStorage(t, s.storage, false)
	ctx := t.Context()
	require.NoError(t, s.storage.CreateClient(ctx, storage.Client{ID: "pub", Public: true, RedirectURIs: []string{"https://pub.example.com/cb"}}))
	seedRefresh(t, s.storage, storage.RefreshToken{
		ID: "pub-token", Token: "pub-secret", ClientID: "pub", ConnectorID: "test",
		Scopes: []string{"openid"}, Claims: storage.Claims{UserID: "1"},
	}, "")

	// A confidential client keeps its token.
	confidential := marshalRefresh(t, "test", "bar")
	status, body := postTokenForm(t, s, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {confidential}}, "test", "barfoo")
	require.Equal(t, http.StatusOK, status, body)
	require.Equal(t, confidential, body["refresh_token"])

	// A public client's token rotates.
	public := marshalRefresh(t, "pub-token", "pub-secret")
	status, body = postTokenForm(t, s, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {public}, "client_id": {"pub"}}, "", "")
	require.Equal(t, http.StatusOK, status, body)
	require.NotEqual(t, public, body["refresh_token"], "a public client's refresh token rotates")
	stored, err := s.storage.GetRefresh(ctx, "pub-token")
	require.NoError(t, err)
	require.NotEqual(t, "pub-secret", stored.Token)
}

// TestRefreshUnreferencedTokenIsInvalidGrant: a token its offline session no
// longer references (left behind by a concurrent issuance to the same client)
// is refused with invalid_grant, not a server error, and deleted.
func TestRefreshUnreferencedTokenIsInvalidGrant(t *testing.T) {
	httpServer, s := newTestServer(t, nil)
	defer httpServer.Close()
	mockRefreshTokenTestStorage(t, s.storage, false)
	ctx := t.Context()
	require.NoError(t, s.storage.UpdateOfflineSessions(ctx, "1", "test", func(o storage.OfflineSessions) (storage.OfflineSessions, error) {
		o.Refresh["test"] = &storage.RefreshTokenRef{ID: "newer", ClientID: "test"}
		return o, nil
	}))

	status, body := postTokenForm(t, s, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {marshalRefresh(t, "test", "bar")}}, "test", "barfoo")
	require.Equal(t, http.StatusBadRequest, status, body)
	require.Equal(t, "invalid_grant", body["error"])
	_, err := s.storage.GetRefresh(ctx, "test")
	require.ErrorIs(t, err, storage.ErrNotFound)
}

// TestRefreshWideningScopeIsInvalidScope: RFC 6749 §5.2.
func TestRefreshWideningScopeIsInvalidScope(t *testing.T) {
	httpServer, s := newTestServer(t, nil)
	defer httpServer.Close()
	mockRefreshTokenTestStorage(t, s.storage, false)
	status, body := postTokenForm(t, s, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {marshalRefresh(t, "test", "bar")}, "scope": {"openid groups"}}, "test", "barfoo")
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, "invalid_scope", body["error"])
}

// switchSigner fails every signature while fail is set.
type switchSigner struct {
	signer.Signer
	fail atomic.Bool
}

func (s *switchSigner) Sign(ctx context.Context, payload []byte) (string, error) {
	if s.fail.Load() {
		return "", errors.New("signer unavailable")
	}
	return s.Signer.Sign(ctx, payload)
}

func (s *switchSigner) SignWithType(ctx context.Context, payload []byte, typ string) (string, error) {
	if s.fail.Load() {
		return "", errors.New("signer unavailable")
	}
	return s.Signer.SignWithType(ctx, payload, typ)
}

const codeRedirect = "https://auth.example.com"

// seedTestCode stores an authorization code for the "test" client.
func seedTestCode(t *testing.T, s storage.Storage, code storage.AuthCode) {
	t.Helper()
	code.ClientID = "test"
	code.RedirectURI = codeRedirect
	code.Claims = storage.Claims{UserID: "1", Email: "jane.doe@example.com"}
	code.Expiry = time.Now().Add(tokens.AuthCodeLifetime)
	if code.ConnectorID == "" {
		code.ConnectorID = "mock"
	}
	require.NoError(t, s.CreateAuthCode(t.Context(), code))
}

func redeem(t *testing.T, s *Server, code, redirectURI string) (int, map[string]any) {
	t.Helper()
	return postTokenForm(t, s, url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectURI}}, "test", "barfoo")
}

// TestAuthCodeRedemptionFailuresKeepCode: a failure that has no side effects
// (an unknown connector, a signer outage) is answered before the code is
// consumed, so the code stays redeemable.
func TestAuthCodeRedemptionFailuresKeepCode(t *testing.T) {
	sig, err := signer.NewMockSigner(testKey)
	require.NoError(t, err)
	sw := &switchSigner{Signer: sig}
	httpServer, s := newTestServer(t, func(c *Config) { c.Signer = sw })
	defer httpServer.Close()
	mockRefreshTokenTestStorage(t, s.storage, false)
	ctx := t.Context()

	t.Run("connector removed", func(t *testing.T) {
		seedTestCode(t, s.storage, storage.AuthCode{ID: "code-gone", ConnectorID: "gone", Scopes: []string{"openid"}})
		status, _ := redeem(t, s, "code-gone", codeRedirect)
		require.Equal(t, http.StatusInternalServerError, status)
		_, err := s.storage.GetAuthCode(ctx, "code-gone")
		require.NoError(t, err, "the code is not consumed")
	})

	t.Run("signer unavailable", func(t *testing.T) {
		seedTestCode(t, s.storage, storage.AuthCode{ID: "code-sign", Scopes: []string{"openid", "offline_access"}})
		sw.fail.Store(true)
		status, _ := redeem(t, s, "code-sign", codeRedirect)
		sw.fail.Store(false)
		require.Equal(t, http.StatusInternalServerError, status)
		_, err := s.storage.GetAuthCode(ctx, "code-sign")
		require.NoError(t, err, "the code is not consumed")
		_, err = s.storage.GetRefresh(ctx, "test")
		require.NoError(t, err, "the previous refresh token is kept")

		status, body := redeem(t, s, "code-sign", codeRedirect)
		require.Equal(t, http.StatusOK, status, body)
		require.NotEmpty(t, body["refresh_token"])
	})

	t.Run("redirect_uri mismatch is invalid_grant", func(t *testing.T) {
		seedTestCode(t, s.storage, storage.AuthCode{ID: "code-redirect", Scopes: []string{"openid"}})
		status, body := redeem(t, s, "code-redirect", "foo://bar.com/")
		require.Equal(t, http.StatusBadRequest, status)
		require.Equal(t, "invalid_grant", body["error"], "RFC 6749 §5.2")
	})
}

// TestResourceCodeSigningFailureKeepsRefreshToken: redeeming a resource code
// signs before it persists, so a signer outage neither replaces the client's
// refresh token nor consumes the code.
func TestResourceCodeSigningFailureKeepsRefreshToken(t *testing.T) {
	sig, err := signer.NewMockSigner(testKey)
	require.NoError(t, err)
	sw := &switchSigner{Signer: sig}
	httpServer, s := newTestServer(t, func(c *Config) { c.Signer = sw })
	defer httpServer.Close()
	mockRefreshTokenTestStorage(t, s.storage, false)
	ctx := t.Context()
	require.NoError(t, s.storage.CreateResource(ctx, storage.Resource{
		ID: crmResource, Name: "CRM", Scopes: []string{"crm.read"},
		Grants: []storage.ResourceGrant{{ClientID: "test", GrantTypes: []string{"authorization_code"}, Scopes: []string{"crm.read"}}},
	}))
	// The user's earlier refresh token for the client lives on the same
	// offline session as the new one will.
	seedRefresh(t, s.storage, storage.RefreshToken{
		ID: "earlier", Token: "earlier-secret", ClientID: "test", ConnectorID: "mock",
		Scopes: []string{"openid"}, Claims: storage.Claims{UserID: "1"},
	}, "")
	seedTestCode(t, s.storage, storage.AuthCode{ID: "code-res", Resource: crmResource, Scopes: []string{"crm.read", "offline_access"}})

	sw.fail.Store(true)
	status, _ := redeem(t, s, "code-res", codeRedirect)
	sw.fail.Store(false)
	require.Equal(t, http.StatusInternalServerError, status)
	_, err = s.storage.GetRefresh(ctx, "earlier")
	require.NoError(t, err, "the client keeps its refresh token")
	_, err = s.storage.GetAuthCode(ctx, "code-res")
	require.NoError(t, err, "the code is not consumed")

	status, body := redeem(t, s, "code-res", codeRedirect)
	require.Equal(t, http.StatusOK, status, body)
	require.NotEmpty(t, body["refresh_token"])
	_, err = s.storage.GetRefresh(ctx, "earlier")
	require.ErrorIs(t, err, storage.ErrNotFound, "replaced by the new refresh token")
}

// TestAuthCodeReplayRevokesRefreshToken: RFC 6749 §4.1.2. A replay within the
// code's lifetime revokes the refresh token issued from it; one after it, or
// by another client, does not.
func TestAuthCodeReplayRevokesRefreshToken(t *testing.T) {
	now := time.Now()
	clock := func() time.Time { return now }
	httpServer, s := newTestServer(t, func(c *Config) { c.Now = clock })
	defer httpServer.Close()
	mockRefreshTokenTestStorage(t, s.storage, false)
	ctx := t.Context()

	redeemFresh := func(id string) string {
		seedTestCode(t, s.storage, storage.AuthCode{ID: id, Scopes: []string{"openid", "offline_access"}})
		status, body := redeem(t, s, id, codeRedirect)
		require.Equal(t, http.StatusOK, status, body)
		_, err := s.storage.GetRefresh(ctx, tokens.RefreshIDForCode(id))
		require.NoError(t, err, "the refresh token's ID derives from the code")
		return body["refresh_token"].(string)
	}

	redeemFresh("code-1")
	status, body := redeem(t, s, "code-1", codeRedirect)
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, "invalid_grant", body["error"])
	_, err := s.storage.GetRefresh(ctx, tokens.RefreshIDForCode("code-1"))
	require.ErrorIs(t, err, storage.ErrNotFound, "the replay revoked the refresh token")

	redeemFresh("code-2")
	now = now.Add(tokens.AuthCodeLifetime + time.Second)
	status, _ = redeem(t, s, "code-2", codeRedirect)
	require.Equal(t, http.StatusBadRequest, status)
	_, err = s.storage.GetRefresh(ctx, tokens.RefreshIDForCode("code-2"))
	require.NoError(t, err, "a replay after the code's lifetime revokes nothing")
}

// TestIntrospectRefreshTokenFollowsSession: introspection applies the refresh
// grant's session check to refresh tokens (RFC 7662 §4), and a storage failure
// is a server error, not an inactive token.
func TestIntrospectRefreshTokenFollowsSession(t *testing.T) {
	var failOffline atomic.Bool
	httpServer, s := newTestServerWithSessions(t, func(c *Config) {
		c.Storage = &offlineFailStorage{Storage: c.Storage, fail: &failOffline}
	})
	defer httpServer.Close()
	ctx := t.Context()
	const clientID, userID, connectorID = "bound-client", "test-user", "mock"
	require.NoError(t, s.storage.CreateClient(ctx, storage.Client{
		ID: clientID, Secret: "secret", RedirectURIs: []string{"https://example.com/cb"},
		RefreshTokenLifetime: storage.RefreshTokenLifetimeSession,
		Authorization:        selfIntrospection(clientID),
	}))
	newTestAuthSession(t, s, userID, connectorID, "sess-1")
	seedRefresh(t, s.storage, storage.RefreshToken{
		ID: "rt", Token: "rt-secret", ClientID: clientID, ConnectorID: connectorID,
		Scopes: []string{"openid", "offline_access"}, Claims: storage.Claims{UserID: userID},
	}, "sess-1")
	token := marshalRefresh(t, "rt", "rt-secret")

	status, body := introspectAsSelf(t, s, clientID, "secret", token)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, true, body["active"])

	failOffline.Store(true)
	status, _ = introspectAsSelf(t, s, clientID, "secret", token)
	failOffline.Store(false)
	require.Equal(t, http.StatusInternalServerError, status, "a storage failure is not an inactive token")

	require.NoError(t, s.storage.DeleteAuthSession(ctx, "sess-1"))
	status, body = introspectAsSelf(t, s, clientID, "secret", token)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, false, body["active"], "the session ended, so the refresh grant refuses the token")
}

// offlineFailStorage fails offline-session reads while fail is set.
type offlineFailStorage struct {
	storage.Storage
	fail *atomic.Bool
}

func (s *offlineFailStorage) GetOfflineSessions(ctx context.Context, userID, connID string) (storage.OfflineSessions, error) {
	if s.fail.Load() {
		return storage.OfflineSessions{}, errors.New("storage unavailable")
	}
	return s.Storage.GetOfflineSessions(ctx, userID, connID)
}

// TestIntrospectDPoPBoundRefreshToken: a bound refresh token reports
// token_type DPoP with its cnf.jkt.
func TestIntrospectDPoPBoundRefreshToken(t *testing.T) {
	httpServer, s := newTestServer(t, nil)
	defer httpServer.Close()
	ctx := t.Context()
	require.NoError(t, s.storage.CreateClient(ctx, storage.Client{ID: "app", Secret: "secret", Authorization: selfIntrospection("app")}))
	seedRefresh(t, s.storage, storage.RefreshToken{
		ID: "bound", Token: "bound-secret", ClientID: "app", ConnectorID: "mock",
		Scopes: []string{"openid"}, Claims: storage.Claims{UserID: "u"}, DPoPJKT: "jkt-1",
	}, "")

	status, body := introspectAsSelf(t, s, "app", "secret", marshalRefresh(t, "bound", "bound-secret"))
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, true, body["active"])
	require.Equal(t, "DPoP", body["token_type"])
	require.Equal(t, map[string]any{"jkt": "jkt-1"}, body["cnf"])
}
