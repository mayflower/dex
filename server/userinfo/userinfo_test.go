package userinfo

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/server/dpop"
	"github.com/dexidp/dex/server/replay"
	"github.com/dexidp/dex/server/signer"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/memory"
)

const testIssuer = "https://test.tech/non-root-path"

func testHandler(t *testing.T) *Handler {
	t.Helper()
	sig, err := signer.NewMockSigner(nil)
	require.NoError(t, err)
	return &Handler{Issuer: testIssuer, Signer: sig, Logger: slog.New(slog.DiscardHandler)}
}

// testIssuerFor returns a token issuer that signs with the handler's signer
// and uses now as its clock.
func testIssuerFor(t *testing.T, h *Handler, now func() time.Time) *tokens.Issuer {
	t.Helper()
	issURL, err := url.Parse(testIssuer)
	require.NoError(t, err)
	return tokens.NewIssuer(memory.New(h.Logger), h.Signer, *issURL, time.Hour, now, h.Logger)
}

func signAccessToken(t *testing.T, issuer *tokens.Issuer) string {
	t.Helper()
	token, _, err := issuer.SignAccessToken(context.Background(), tokens.Authorization{
		Client:      storage.Client{ID: "test"},
		Claims:      storage.Claims{UserID: "1", Username: "jane", Email: "jane@example.com"},
		Scopes:      []string{"openid", "email"},
		ConnectorID: "test",
	})
	require.NoError(t, err)
	return token
}

func TestUserInfo(t *testing.T) {
	h := testHandler(t)
	issuer := testIssuerFor(t, h, time.Now)
	expiredIssuer := testIssuerFor(t, h, func() time.Time { return time.Now().Add(-2 * time.Hour) })

	tests := []struct {
		name             string
		authorization    string
		wantStatus       int
		wantError        string
		wantAuthenticate string
	}{
		{
			name:          "valid access token",
			authorization: "Bearer " + signAccessToken(t, issuer),
			wantStatus:    http.StatusOK,
		},
		{
			name:             "no authorization header",
			wantStatus:       http.StatusUnauthorized,
			wantError:        "access_denied",
			wantAuthenticate: "Bearer",
		},
		{
			name:             "malformed token",
			authorization:    "Bearer not-a-jwt",
			wantStatus:       http.StatusUnauthorized,
			wantError:        "invalid_token",
			wantAuthenticate: `Bearer error="invalid_token"`,
		},
		{
			name:             "expired token",
			authorization:    "Bearer " + signAccessToken(t, expiredIssuer),
			wantStatus:       http.StatusUnauthorized,
			wantError:        "invalid_token",
			wantAuthenticate: `Bearer error="invalid_token"`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, testIssuer+"/userinfo", nil)
			if tc.authorization != "" {
				req.Header.Set("Authorization", tc.authorization)
			}
			rr := httptest.NewRecorder()
			h.handle(rr, req)

			require.Equal(t, tc.wantStatus, rr.Code, rr.Body.String())
			require.Equal(t, tc.wantAuthenticate, rr.Header().Get("WWW-Authenticate"))

			var body map[string]any
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
			if tc.wantError != "" {
				require.Equal(t, tc.wantError, body["error"])
				return
			}
			require.Equal(t, "jane@example.com", body["email"])
		})
	}
}

func dpopVerifier() *dpop.Verifier {
	logger := slog.New(slog.DiscardHandler)
	return &dpop.Verifier{Replay: replay.New(memory.New(logger), logger, nil, nil), Algorithms: []jose.SignatureAlgorithm{jose.ES256}}
}

// TestUserInfoDPoPDisabled: without DPoP the DPoP scheme is not offered and
// not accepted.
func TestUserInfoDPoPDisabled(t *testing.T) {
	h := testHandler(t)
	req := httptest.NewRequest(http.MethodGet, testIssuer+"/userinfo", nil)
	req.Header.Set("Authorization", "DPoP "+signAccessToken(t, testIssuerFor(t, h, time.Now)))
	rr := httptest.NewRecorder()
	h.handle(rr, req)
	require.Equal(t, http.StatusUnauthorized, rr.Code)
	require.Equal(t, "Bearer", rr.Header().Get("WWW-Authenticate"))
}

// TestUserInfoChallengeScheme: with DPoP enabled, an invalid token carries
// the error only on the challenge of the scheme it was presented with; the
// other scheme is offered without one (RFC 9449 §7.2, Figure 18).
func TestUserInfoChallengeScheme(t *testing.T) {
	h := testHandler(t)
	h.DPoP = dpopVerifier()

	for _, tc := range []struct {
		authorization    string
		wantAuthenticate string
	}{
		{"", `Bearer, DPoP algs="ES256"`},
		{"Bearer not-a-jwt", `Bearer error="invalid_token", DPoP algs="ES256"`},
		{"DPoP not-a-jwt", `Bearer, DPoP error="invalid_token", algs="ES256"`},
	} {
		req := httptest.NewRequest(http.MethodGet, testIssuer+"/userinfo", nil)
		if tc.authorization != "" {
			req.Header.Set("Authorization", tc.authorization)
		}
		rr := httptest.NewRecorder()
		h.handle(rr, req)
		require.Equal(t, http.StatusUnauthorized, rr.Code, tc.authorization)
		require.Equal(t, tc.wantAuthenticate, rr.Header().Get("WWW-Authenticate"), tc.authorization)
	}
}

// TestUserInfoAmbiguousCredentials: several credentials in one request are
// an invalid request, with the error on both challenges (RFC 9449 §7.2,
// Figure 19), never the first header's token.
func TestUserInfoAmbiguousCredentials(t *testing.T) {
	h := testHandler(t)
	token := signAccessToken(t, testIssuerFor(t, h, time.Now))
	h.DPoP = dpopVerifier()

	for name, headers := range map[string][]string{
		"two bearer headers":     {"Bearer " + token, "Bearer " + token},
		"bearer and dpop":        {"Bearer " + token, "DPoP " + token},
		"folded into one header": {"Bearer " + token + ", DPoP " + token},
	} {
		req := httptest.NewRequest(http.MethodGet, testIssuer+"/userinfo", nil)
		for _, v := range headers {
			req.Header.Add("Authorization", v)
		}
		rr := httptest.NewRecorder()
		h.handle(rr, req)
		require.Equal(t, http.StatusBadRequest, rr.Code, name)
		require.Equal(t, `Bearer error="invalid_request", DPoP error="invalid_request", algs="ES256"`, rr.Header().Get("WWW-Authenticate"), name)
		var body map[string]any
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
		require.Equal(t, "invalid_request", body["error"], name)
	}
}

type proofKey struct{ priv *ecdsa.PrivateKey }

func newProofKey(t *testing.T) proofKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return proofKey{k}
}

func (k proofKey) jkt(t *testing.T) string {
	t.Helper()
	jkt, err := dpop.Thumbprint(&jose.JSONWebKey{Key: &k.priv.PublicKey})
	require.NoError(t, err)
	return jkt
}

func (k proofKey) proof(t *testing.T, method, uri, accessToken string) string {
	t.Helper()
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: k.priv},
		(&jose.SignerOptions{}).WithType(dpop.ProofType).WithHeader("jwk", jose.JSONWebKey{Key: &k.priv.PublicKey}))
	require.NoError(t, err)
	payload, err := json.Marshal(map[string]any{
		"jti": storage.NewID(), "htm": method, "htu": uri, "iat": time.Now().Unix(), "ath": dpop.TokenHash(accessToken),
	})
	require.NoError(t, err)
	jws, err := s.Sign(payload)
	require.NoError(t, err)
	raw, err := jws.CompactSerialize()
	require.NoError(t, err)
	return raw
}

// TestUserInfoDPoPBound: a DPoP-bound access token is accepted only with the
// DPoP scheme and a fresh proof of its key for this request and token.
func TestUserInfoDPoPBound(t *testing.T) {
	h := testHandler(t)
	h.DPoP = dpopVerifier()
	h.URL = testIssuer + "/userinfo"
	key, other := newProofKey(t), newProofKey(t)

	token, _, err := testIssuerFor(t, h, time.Now).SignAccessToken(context.Background(), tokens.Authorization{
		Client:      storage.Client{ID: "test"},
		Claims:      storage.Claims{UserID: "1", Username: "jane", Email: "jane@example.com"},
		Scopes:      []string{"openid", "email"},
		ConnectorID: "test",
		DPoPJKT:     key.jkt(t),
	})
	require.NoError(t, err)

	call := func(scheme string, proofs ...string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, h.URL, nil)
		req.Header.Set("Authorization", scheme+" "+token)
		for _, p := range proofs {
			req.Header.Add(dpop.HeaderName, p)
		}
		rr := httptest.NewRecorder()
		h.handle(rr, req)
		return rr
	}

	proof := key.proof(t, http.MethodGet, h.URL, token)
	rr := call("DPoP", proof)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var body map[string]any
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
	require.Equal(t, "jane@example.com", body["email"])
	require.Equal(t, map[string]any{"jkt": key.jkt(t)}, body["cnf"])

	for name, tc := range map[string]struct {
		rr         *httptest.ResponseRecorder
		wantError  string
		wantScheme string
	}{
		"as a bearer token":       {call("Bearer"), "invalid_token", `Bearer error="invalid_token"`},
		"without a proof":         {call("DPoP"), dpop.ErrInvalidProof, `DPoP error="invalid_dpop_proof"`},
		"with a replayed proof":   {call("DPoP", proof), dpop.ErrInvalidProof, `DPoP error="invalid_dpop_proof"`},
		"with another key":        {call("DPoP", other.proof(t, http.MethodGet, h.URL, token)), dpop.ErrInvalidProof, `DPoP error="invalid_dpop_proof"`},
		"with a proof for a POST": {call("DPoP", key.proof(t, http.MethodPost, h.URL, token)), dpop.ErrInvalidProof, `DPoP error="invalid_dpop_proof"`},
		"with another token hash": {call("DPoP", key.proof(t, http.MethodGet, h.URL, "other")), dpop.ErrInvalidProof, `DPoP error="invalid_dpop_proof"`},
	} {
		require.Equal(t, http.StatusUnauthorized, tc.rr.Code, name)
		require.Contains(t, tc.rr.Header().Get("WWW-Authenticate"), tc.wantScheme, name)
		require.NoError(t, json.Unmarshal(tc.rr.Body.Bytes(), &body), name)
		require.Equal(t, tc.wantError, body["error"], name)
	}

	// A bearer token is never accepted with the DPoP scheme.
	req := httptest.NewRequest(http.MethodGet, h.URL, nil)
	bearer := signAccessToken(t, testIssuerFor(t, h, time.Now))
	req.Header.Set("Authorization", "DPoP "+bearer)
	req.Header.Set(dpop.HeaderName, key.proof(t, http.MethodGet, h.URL, bearer))
	rr = httptest.NewRecorder()
	h.handle(rr, req)
	require.Equal(t, http.StatusUnauthorized, rr.Code)
}
