package introspection

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/signer"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/memory"
)

const testIssuer = "https://test.tech/non-root-path"

func testHandler(t *testing.T) *Handler {
	t.Helper()
	return &Handler{
		Issuer: testIssuer,
		Logger: slog.New(slog.DiscardHandler),
	}
}

// testAccessToken signs a valid RS256 access token for token-type guessing.
func testAccessToken(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	logger := slog.New(slog.DiscardHandler)

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	sig, err := signer.NewMockSigner(key)
	require.NoError(t, err)

	issURL, err := url.Parse(testIssuer)
	require.NoError(t, err)

	issuer := tokens.NewIssuer(memory.New(logger), sig, *issURL, time.Hour, time.Now, logger)
	token, _, err := issuer.SignIDToken(ctx, tokens.Authorization{
		Client:      storage.Client{ID: "test"},
		Claims:      storage.Claims{UserID: "1", Username: "jane"},
		Scopes:      []string{"openid"},
		Nonce:       "nonce",
		ConnectorID: "test",
	}, "", "")
	require.NoError(t, err)
	return token
}

func TestGetTokenFromRequestSuccess(t *testing.T) {
	h := testHandler(t)
	accessToken := testAccessToken(t)

	tests := []struct {
		testName          string
		expectedToken     string
		expectedTokenType TokenTypeEnum
	}{
		{
			testName:          "Access Token",
			expectedToken:     accessToken,
			expectedTokenType: AccessToken,
		},
		{
			testName:          "Refresh token",
			expectedToken:     "CgR0ZXN0EgNiYXI",
			expectedTokenType: RefreshToken,
		},
		{
			testName:          "Unknown token",
			expectedToken:     "AaAaAaA",
			expectedTokenType: RefreshToken,
		},
	}

	for _, tc := range tests {
		t.Run(tc.testName, func(t *testing.T) {
			data := url.Values{}
			data.Set("token", tc.expectedToken)
			req := httptest.NewRequest(http.MethodPost, "https://test.tech/token/introspect", strings.NewReader(data.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

			token, tokenType, err := h.getTokenFromRequest(req)
			require.NoError(t, err)
			require.Equal(t, tc.expectedToken, token)
			require.Equal(t, tc.expectedTokenType, tokenType)
		})
	}
}

func TestGetTokenFromRequestFailure(t *testing.T) {
	h := testHandler(t)

	_, _, err := h.getTokenFromRequest(httptest.NewRequest(http.MethodGet, "https://test.tech/token/introspect", nil))
	require.ErrorIs(t, err, &introspectionError{
		typ:  oauth2.InvalidRequest,
		desc: "HTTP method is \"GET\", expected \"POST\".",
		code: http.StatusBadRequest,
	})

	_, _, err = h.getTokenFromRequest(httptest.NewRequest(http.MethodPost, "https://test.tech/token/introspect", nil))
	require.ErrorIs(t, err, &introspectionError{
		typ:  oauth2.InvalidRequest,
		desc: "The POST body can not be empty.",
		code: http.StatusBadRequest,
	})

	req := httptest.NewRequest(http.MethodPost, "https://test.tech/token/introspect", strings.NewReader("token_type_hint=access_token"))
	req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
	_, _, err = h.getTokenFromRequest(req)
	require.ErrorIs(t, err, &introspectionError{
		typ:  oauth2.InvalidRequest,
		desc: "The POST body doesn't contain 'token' parameter.",
		code: http.StatusBadRequest,
	})
}

func TestIntrospectErrHelper(t *testing.T) {
	h := testHandler(t)

	tests := []struct {
		testName      string
		err           *introspectionError
		resStatusCode int
		resBody       string
	}{
		{
			testName:      "Inactive Token",
			err:           newIntrospectInactiveTokenError(),
			resStatusCode: http.StatusOK,
			resBody:       "{\"active\":false}\n",
		},
		{
			testName:      "Bad Request",
			err:           newIntrospectBadRequestError("This is a bad request"),
			resStatusCode: http.StatusBadRequest,
			resBody:       `{"error":"invalid_request","error_description":"This is a bad request"}`,
		},
		{
			testName:      "Internal Server Error",
			err:           newIntrospectInternalServerError(),
			resStatusCode: http.StatusInternalServerError,
			resBody:       `{"error":"server_error"}`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.testName, func(t *testing.T) {
			w1 := httptest.NewRecorder()

			h.writeError(w1, tc.err.typ, tc.err.desc, tc.err.code)

			res := w1.Result()
			require.Equal(t, tc.resStatusCode, res.StatusCode)
			require.Equal(t, "application/json", res.Header.Get("Content-Type"))

			data, err := io.ReadAll(res.Body)
			defer res.Body.Close()
			require.NoError(t, err)
			require.Equal(t, tc.resBody, string(data))
		})
	}
}

func TestVisible(t *testing.T) {
	p := &storage.IntrospectionPolicy{Enabled: true, AccessTokenClients: []string{"a"}, RefreshTokenClients: []string{"b"}}
	require.True(t, Visible(p, VerifiedToken{Class: AccessToken, ClientID: "a"}))
	require.False(t, Visible(p, VerifiedToken{Class: AccessToken, ClientID: "b"}), "refresh visibility does not imply access visibility")
	require.True(t, Visible(p, VerifiedToken{Class: RefreshToken, ClientID: "b"}))
	require.False(t, Visible(p, VerifiedToken{Class: RefreshToken, ClientID: "a"}), "access visibility does not imply refresh visibility")
	require.False(t, Visible(p, VerifiedToken{Class: AccessToken}), "a token without a client is never visible")
	require.False(t, Visible(nil, VerifiedToken{Class: AccessToken, ClientID: "a"}))
	require.False(t, Visible(&storage.IntrospectionPolicy{AccessTokenClients: []string{"a"}}, VerifiedToken{Class: AccessToken, ClientID: "a"}), "a disabled policy shows nothing")
}

// keysDown is a signer whose validation keys cannot be read.
type keysDown struct{ signer.Signer }

func (keysDown) ValidationKeys(context.Context) ([]*jose.JSONWebKey, error) {
	return nil, errors.New("storage unavailable")
}

// TestIntrospectKeysUnavailable: a signing-key outage is a server error,
// never an inactive token, for both access token formats.
func TestIntrospectKeysUnavailable(t *testing.T) {
	ctx := context.Background()
	logger := slog.New(slog.DiscardHandler)
	store := memory.New(logger)
	require.NoError(t, store.CreateClient(ctx, storage.Client{ID: "test", Secret: "s"}))
	require.NoError(t, store.CreateClient(ctx, storage.Client{ID: "rs", Secret: "rs-secret", Authorization: &storage.ClientAuthorization{
		Introspection: &storage.IntrospectionPolicy{Enabled: true, AccessTokenClients: []string{"test"}, AccessTokenResources: []string{"https://api.example.com"}},
	}}))
	sig, err := signer.NewMockSigner(nil)
	require.NoError(t, err)
	issURL, err := url.Parse(testIssuer)
	require.NoError(t, err)
	issuer := tokens.NewIssuer(store, sig, *issURL, time.Hour, time.Now, logger)

	idToken, _, err := issuer.SignIDToken(ctx, tokens.Authorization{
		Client: storage.Client{ID: "test"}, Claims: storage.Claims{UserID: "1"}, Scopes: []string{"openid"}, ConnectorID: "test",
	}, "", "")
	require.NoError(t, err)
	sub, err := tokens.GenSubject("1", "test")
	require.NoError(t, err)
	apiToken, _, err := issuer.SignAPIAccessToken(ctx, tokens.APIAuthorization{
		ClientID: "test", Subject: sub, Resource: "https://api.example.com", Scopes: []string{"read"}, Lifetime: time.Minute,
	})
	require.NoError(t, err)

	h := &Handler{Issuer: testIssuer, Signer: keysDown{sig}, Storage: store, Logger: logger}
	for name, token := range map[string]string{"access token": idToken, "resource-bound access token": apiToken} {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "https://test.tech/token/introspect", strings.NewReader(url.Values{"token": {token}}.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.SetBasicAuth("rs", "rs-secret")
			rr := httptest.NewRecorder()
			h.handle(rr, req)

			require.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
			var body map[string]any
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
			require.Equal(t, oauth2.ServerError, body["error"])
			require.NotContains(t, body, "active")
		})
	}
}
