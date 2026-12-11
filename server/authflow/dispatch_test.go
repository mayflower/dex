package authflow

import (
	"crypto"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

// TestDispatchIDTokenHintSubject: OIDC Core 1.0 §3.1.2.2. A request whose
// id_token_hint names an End-User is answered for that End-User only: if
// anyone else authenticated, by logging in or from a session, the request
// fails with login_required and nothing is issued.
func TestDispatchIDTokenHintSubject(t *testing.T) {
	_, server := newTestHandler(t, func(c *testFlowConfig) { c.SkipApproval = true })
	hinted, err := tokens.GenSubject("user-1", "mock")
	require.NoError(t, err)

	for name, tc := range map[string]struct {
		hint      string
		userID    string
		wantError string
	}{
		"hinted user":   {hint: hinted, userID: "user-1"},
		"another user":  {hint: hinted, userID: "user-2", wantError: oauth2.LoginRequired},
		"no hint":       {userID: "user-2"},
		"malformed sub": {hint: "not-a-subject", userID: "user-1", wantError: oauth2.LoginRequired},
	} {
		t.Run(name, func(t *testing.T) {
			authReq := storage.AuthRequest{
				ID:                 storage.NewID(),
				ClientID:           "example-app",
				ResponseTypes:      []string{oauth2.ResponseTypeCode},
				Scopes:             []string{"openid"},
				RedirectURI:        "https://example.com/callback",
				State:              "st",
				LoggedIn:           true,
				ConnectorID:        "mock",
				Claims:             storage.Claims{UserID: tc.userID},
				Expiry:             time.Now().Add(time.Hour),
				HMACKey:            storage.NewHMACKey(crypto.SHA256),
				IDTokenHintSubject: tc.hint,
			}
			require.NoError(t, server.Storage.CreateAuthRequest(t.Context(), authReq))

			w := httptest.NewRecorder()
			server.dispatch(w, httptest.NewRequest(http.MethodGet, "/auth", nil), authReq, false)
			require.Equal(t, http.StatusSeeOther, w.Code, w.Body.String())
			u, err := url.Parse(w.Header().Get("Location"))
			require.NoError(t, err)
			require.Equal(t, tc.wantError, u.Query().Get("error"))
			if tc.wantError != "" {
				require.Empty(t, u.Query().Get("code"))
				require.Equal(t, "st", u.Query().Get("state"))
				return
			}
			require.NotEmpty(t, u.Query().Get("code"))
		})
	}
}
