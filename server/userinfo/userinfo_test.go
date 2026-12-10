package userinfo

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"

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
		// RFC 6750 §3.1: without authentication information, no error code,
		// neither in the challenge nor in the body.
		{
			name:             "no authorization header",
			wantStatus:       http.StatusUnauthorized,
			wantAuthenticate: "Bearer",
		},
		{
			name:             "unsupported scheme",
			authorization:    "DPoP " + signAccessToken(t, issuer),
			wantStatus:       http.StatusUnauthorized,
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
			if tc.wantStatus == http.StatusUnauthorized && tc.wantError == "" {
				require.Empty(t, rr.Body.String())
				return
			}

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

// keysDown is a signer whose validation keys cannot be read.
type keysDown struct{ signer.Signer }

func (keysDown) ValidationKeys(context.Context) ([]*jose.JSONWebKey, error) {
	return nil, errors.New("storage unavailable")
}

// TestUserInfoKeysUnavailable: a signing-key outage is a server error, not
// an invalid token a client would discard.
func TestUserInfoKeysUnavailable(t *testing.T) {
	h := testHandler(t)
	token := signAccessToken(t, testIssuerFor(t, h, time.Now))
	h.Signer = keysDown{h.Signer}

	req := httptest.NewRequest(http.MethodGet, testIssuer+"/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rr := httptest.NewRecorder()
	h.handle(rr, req)

	require.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
	require.Empty(t, rr.Header().Get("WWW-Authenticate"))
	var body map[string]any
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
	require.Equal(t, "server_error", body["error"])
}
