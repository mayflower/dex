package authflow

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/storage"
)

// TestParseMaxAge: max_age is a non-negative decimal number of seconds
// (OIDC Core 1.0 §3.1.2.1). Values above MaxAgeLimit are lowered to it, so
// they fit every storage backend and convert to a time.Duration without
// overflowing into a negative age.
func TestParseMaxAge(t *testing.T) {
	for raw, want := range map[string]int{
		"0":                       0,
		"300":                     300,
		"0300":                    300,
		"2147483647":              MaxAgeLimit,
		"2147483648":              MaxAgeLimit,
		"9300000000":              MaxAgeLimit,
		"99999999999999999999999": MaxAgeLimit,
	} {
		got, ok := parseMaxAge(raw)
		require.True(t, ok, raw)
		require.Equal(t, want, got, raw)
	}
	for _, raw := range []string{"", "-1", "-0", "+5", " 5", "5s", "1e3", "0x10", "١٢"} {
		_, ok := parseMaxAge(raw)
		require.False(t, ok, raw)
	}
}

// identityErrorStorage fails reading user identities, as an outage would.
type identityErrorStorage struct {
	storage.Storage
}

func (identityErrorStorage) GetUserIdentity(context.Context, string, string) (storage.UserIdentity, error) {
	return storage.UserIdentity{}, errors.New("database is down")
}

// TestSessionLoginStorageError: a storage outage during session reuse is a
// server_error to the client. It is no missing login, so under prompt=none
// it must not turn into login_required. A deleted identity is no session.
func TestSessionLoginStorageError(t *testing.T) {
	s := newTestSessionServer(t)
	authReq := setupSessionLoginFixture(t, s)
	authReq.State = "st"
	s.Storage = identityErrorStorage{s.Storage}

	w := httptest.NewRecorder()
	require.True(t, s.trySessionLogin(t.Context(), sessionCookieRequest("test-nonce"), w, &authReq), "the response is written")
	require.Equal(t, http.StatusSeeOther, w.Code)
	loc, err := url.Parse(w.Header().Get("Location"))
	require.NoError(t, err)
	require.Equal(t, oauth2.ServerError, loc.Query().Get("error"))
	require.Equal(t, "st", loc.Query().Get("state"))

	s = newTestSessionServer(t)
	authReq = setupSessionLoginFixture(t, s)
	require.NoError(t, s.Storage.DeleteUserIdentity(t.Context(), "user-1", "mock"))
	w = httptest.NewRecorder()
	require.False(t, s.trySessionLogin(t.Context(), sessionCookieRequest("test-nonce"), w, &authReq))
	require.Empty(t, w.Header().Get("Location"))
}

// TestRedirectedErrorResponseMode: an error goes in the fragment for
// response types answered in the fragment, as successful responses do.
func TestRedirectedErrorResponseMode(t *testing.T) {
	for _, tc := range []struct {
		responseTypes []string
		fragment      bool
	}{
		{[]string{oauth2.ResponseTypeCode}, false},
		{[]string{oauth2.ResponseTypeIDToken}, true},
		{[]string{oauth2.ResponseTypeIDToken, oauth2.ResponseTypeToken}, true},
		{[]string{oauth2.ResponseTypeCode, oauth2.ResponseTypeIDToken}, true},
	} {
		h := &Handler{IssuerURL: oauth2.IssuerURL{URL: url.URL{Scheme: "https", Host: "dex.example"}}}
		w := httptest.NewRecorder()
		h.redirectWithError(w, httptest.NewRequest(http.MethodGet, "/auth", nil), &storage.AuthRequest{
			RedirectURI: "https://client.example/cb?keep=1", State: "st", ResponseTypes: tc.responseTypes,
		}, oauth2.LoginRequired, "Login required")
		loc, err := url.Parse(w.Header().Get("Location"))
		require.NoError(t, err)
		params := loc.Query()
		if tc.fragment {
			require.Equal(t, url.Values{"keep": {"1"}}, loc.Query(), "the registered query stays, nothing is added")
			params, err = url.ParseQuery(loc.EscapedFragment())
			require.NoError(t, err)
		} else {
			require.Empty(t, loc.Fragment)
			require.Equal(t, "1", params.Get("keep"))
		}
		require.Equal(t, oauth2.LoginRequired, params.Get("error"), tc.responseTypes)
		require.Equal(t, "Login required", params.Get("error_description"))
		require.Equal(t, "st", params.Get("state"))
		require.Equal(t, "https://dex.example", params.Get("iss"))
	}
}
