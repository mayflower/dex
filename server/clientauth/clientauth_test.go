package clientauth

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/memory"
)

func newRequest(t *testing.T, form url.Values, basicID, basicSecret string) (*http.Request, url.Values) {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if basicID != "" || basicSecret != "" {
		r.SetBasicAuth(url.QueryEscape(basicID), url.QueryEscape(basicSecret))
	}
	require.NoError(t, r.ParseForm())
	return r, r.PostForm
}

func TestParse(t *testing.T) {
	tests := []struct {
		name        string
		form        url.Values
		basicID     string
		basicSecret string
		header      string
		want        Credentials
		wantErr     string
	}{
		{
			name:        "basic",
			basicID:     "client a",
			basicSecret: "s3cr:et",
			want:        Credentials{ClientID: "client a", Secret: "s3cr:et", Method: MethodSecretBasic},
		},
		{
			name: "post",
			form: url.Values{"client_id": {"a"}, "client_secret": {"s"}},
			want: Credentials{ClientID: "a", Secret: "s", Method: MethodSecretPost},
		},
		{
			name: "none",
			form: url.Values{"client_id": {"a"}},
			want: Credentials{ClientID: "a", Method: MethodNone},
		},
		{
			name:        "basic with matching form client_id",
			form:        url.Values{"client_id": {"a"}},
			basicID:     "a",
			basicSecret: "s",
			want:        Credentials{ClientID: "a", Secret: "s", Method: MethodSecretBasic},
		},
		// The Basic header takes precedence over form credentials.
		{
			name:        "basic and post secret",
			form:        url.Values{"client_secret": {"t"}},
			basicID:     "a",
			basicSecret: "s",
			want:        Credentials{ClientID: "a", Secret: "s", Method: MethodSecretBasic},
		},
		{
			name:        "basic and another form client_id",
			form:        url.Values{"client_id": {"b"}},
			basicID:     "a",
			basicSecret: "s",
			want:        Credentials{ClientID: "a", Secret: "s", Method: MethodSecretBasic},
		},
		{
			name:        "basic and a client assertion",
			form:        url.Values{"client_assertion_type": {AssertionTypeJWTBearer}, "client_assertion": {"x.y.z"}},
			basicID:     "a",
			basicSecret: "s",
			wantErr:     oauth2.InvalidRequest,
		},
		{
			name:    "post secret and a client assertion",
			form:    url.Values{"client_id": {"a"}, "client_secret": {"s"}, "client_assertion_type": {AssertionTypeJWTBearer}, "client_assertion": {"x.y.z"}},
			wantErr: oauth2.InvalidRequest,
		},
		{
			name:    "repeated client_assertion",
			form:    url.Values{"client_assertion_type": {AssertionTypeJWTBearer}, "client_assertion": {"x.y.z", "x.y.z"}},
			wantErr: oauth2.InvalidRequest,
		},
		{
			name:    "malformed client assertion",
			form:    url.Values{"client_id": {"a"}, "client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {"x.y.z"}},
			wantErr: oauth2.InvalidClient,
		},
		// A malformed Basic header is a failed authentication with the
		// header's scheme (RFC 6749 §5.2): 401 invalid_client.
		{
			name:    "malformed basic header",
			header:  "Basic !!!notbase64",
			wantErr: oauth2.InvalidClient,
		},
		{
			name:    "basic header without colon",
			header:  "Basic " + base64.StdEncoding.EncodeToString([]byte("client-only")),
			wantErr: oauth2.InvalidClient,
		},
		{
			name:        "improperly encoded basic id",
			header:      "Basic " + basicValue("%zz", "s"),
			basicSecret: "",
			wantErr:     oauth2.InvalidClient,
		},
		{
			name:    "improperly encoded basic secret",
			header:  "Basic " + basicValue("a", "%zz"),
			wantErr: oauth2.InvalidClient,
		},
		// Parameters sent without a value count as omitted (RFC 6749 §3.2).
		{
			name:        "basic and empty post secret",
			form:        url.Values{"client_secret": {""}},
			basicID:     "a",
			basicSecret: "s",
			want:        Credentials{ClientID: "a", Secret: "s", Method: MethodSecretBasic},
		},
		{
			name: "post with empty secret",
			form: url.Values{"client_id": {"a"}, "client_secret": {""}},
			want: Credentials{ClientID: "a", Method: MethodNone},
		},
		{
			name:        "basic and empty assertion parameters",
			form:        url.Values{"client_assertion_type": {""}, "client_assertion": {""}},
			basicID:     "a",
			basicSecret: "s",
			want:        Credentials{ClientID: "a", Secret: "s", Method: MethodSecretBasic},
		},
		{
			name: "empty assertion type with client_id",
			form: url.Values{"client_id": {"a"}, "client_assertion_type": {""}},
			want: Credentials{ClientID: "a", Method: MethodNone},
		},
		{
			name:    "empty basic id",
			header:  "Basic " + basicValue("", "s"),
			wantErr: oauth2.InvalidClient,
		},
		{
			name:   "non-basic authorization header is ignored",
			form:   url.Values{"client_id": {"a"}},
			header: "Bearer abc",
			want:   Credentials{ClientID: "a", Method: MethodNone},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.form == nil {
				tc.form = url.Values{}
			}
			r, form := newRequest(t, tc.form, tc.basicID, tc.basicSecret)
			if tc.header != "" {
				r.Header.Set("Authorization", tc.header)
			}
			got, oerr := Parse(r, form)
			if tc.wantErr != "" {
				require.NotNil(t, oerr)
				require.Equal(t, tc.wantErr, oerr.Type)
				if tc.wantErr == oauth2.InvalidClient {
					require.Equal(t, http.StatusUnauthorized, oerr.Status)
				}
				return
			}
			require.Nil(t, oerr)
			require.Equal(t, tc.want, got)
		})
	}
}

func basicValue(id, secret string) string {
	r, _ := http.NewRequest(http.MethodGet, "/", nil)
	r.SetBasicAuth(id, secret)
	return strings.TrimPrefix(r.Header.Get("Authorization"), "Basic ")
}

type failingStorage struct{ storage.Storage }

func (failingStorage) GetClient(context.Context, string) (storage.Client, error) {
	return storage.Client{}, errors.New("backend down")
}

func TestAuthenticate(t *testing.T) {
	ctx := context.Background()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := memory.New(logger)
	for _, c := range []storage.Client{
		{ID: "confidential", Secret: "secret"},
		{ID: "confidential-no-secret"},
		{ID: "public", Public: true},
		{ID: "public-with-secret", Public: true, Secret: "psecret"},
	} {
		require.NoError(t, s.CreateClient(ctx, c))
	}
	a := &Authenticator{Storage: s, Logger: logger}

	tests := []struct {
		name     string
		creds    Credentials
		req      Requirement
		wantAuth bool
		wantErr  string
		// wantMethod is the result's method when it differs from the
		// credentials'.
		wantMethod Method
	}{
		{name: "confidential basic", creds: Credentials{ClientID: "confidential", Secret: "secret", Method: MethodSecretBasic}, req: Required, wantAuth: true},
		{name: "confidential post", creds: Credentials{ClientID: "confidential", Secret: "secret", Method: MethodSecretPost}, req: PublicAllowed, wantAuth: true},
		{name: "confidential wrong secret", creds: Credentials{ClientID: "confidential", Secret: "nope", Method: MethodSecretPost}, req: PublicAllowed, wantErr: oauth2.InvalidClient},
		{name: "confidential client_id only", creds: Credentials{ClientID: "confidential", Method: MethodNone}, req: PublicAllowed, wantErr: oauth2.InvalidClient},
		{name: "confidential without registered secret, client_id only", creds: Credentials{ClientID: "confidential-no-secret", Method: MethodNone}, req: PublicAllowed, wantErr: oauth2.InvalidClient},
		{name: "confidential without registered secret, empty-ish secret", creds: Credentials{ClientID: "confidential-no-secret", Secret: "", Method: MethodSecretBasic}, req: PublicAllowed, wantErr: oauth2.InvalidClient},
		{name: "public identified", creds: Credentials{ClientID: "public", Method: MethodNone}, req: PublicAllowed, wantAuth: false},
		{name: "public on confidential-only operation", creds: Credentials{ClientID: "public", Method: MethodNone}, req: Required, wantErr: oauth2.InvalidClient},
		{name: "public with Basic and an empty password is identified", creds: Credentials{ClientID: "public", Secret: "", Method: MethodSecretBasic}, req: PublicAllowed, wantAuth: false, wantMethod: MethodNone},
		{name: "public with Basic and an empty password on confidential-only operation", creds: Credentials{ClientID: "public", Secret: "", Method: MethodSecretBasic}, req: Required, wantErr: oauth2.InvalidClient},
		{name: "public with a secret and client_id only", creds: Credentials{ClientID: "public-with-secret", Method: MethodNone}, req: PublicAllowed, wantErr: oauth2.InvalidClient},
		{name: "public with a secret and Basic with an empty password", creds: Credentials{ClientID: "public-with-secret", Secret: "", Method: MethodSecretBasic}, req: PublicAllowed, wantErr: oauth2.InvalidClient},
		{name: "public presenting a secret it does not have", creds: Credentials{ClientID: "public", Secret: "x", Method: MethodSecretPost}, req: PublicAllowed, wantErr: oauth2.InvalidClient},
		{name: "public with matching secret is only identified", creds: Credentials{ClientID: "public-with-secret", Secret: "psecret", Method: MethodSecretBasic}, req: PublicAllowed, wantAuth: false},
		{name: "public with matching secret on confidential-only operation", creds: Credentials{ClientID: "public-with-secret", Secret: "psecret", Method: MethodSecretBasic}, req: Required, wantErr: oauth2.InvalidClient},
		{name: "public with wrong secret", creds: Credentials{ClientID: "public-with-secret", Secret: "nope", Method: MethodSecretBasic}, req: PublicAllowed, wantErr: oauth2.InvalidClient},
		{name: "unknown client", creds: Credentials{ClientID: "unknown", Secret: "s", Method: MethodSecretBasic}, req: PublicAllowed, wantErr: oauth2.InvalidClient},
		{name: "missing client_id", creds: Credentials{Method: MethodNone}, req: PublicAllowed, wantErr: oauth2.InvalidClient},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, oerr := a.Authenticate(ctx, tc.creds, tc.req)
			if tc.wantErr != "" {
				require.NotNil(t, oerr)
				require.Equal(t, tc.wantErr, oerr.Type)
				require.Equal(t, http.StatusUnauthorized, oerr.Status)
				return
			}
			require.Nil(t, oerr)
			require.Equal(t, tc.creds.ClientID, res.Client.ID)
			require.Equal(t, tc.wantAuth, res.Authenticated)
			want := tc.creds.Method
			if tc.wantMethod != "" {
				want = tc.wantMethod
			}
			require.Equal(t, want, res.Method)
		})
	}

	// An unauthenticated caller cannot tell a registered public client from
	// an unknown one where authentication is required.
	t.Run("public client indistinguishable from unknown client", func(t *testing.T) {
		_, public := a.Authenticate(ctx, Credentials{ClientID: "public", Method: MethodNone}, Required)
		_, unknown := a.Authenticate(ctx, Credentials{ClientID: "unknown", Method: MethodNone}, Required)
		require.NotNil(t, public)
		require.Equal(t, unknown, public)
		_, publicSecret := a.Authenticate(ctx, Credentials{ClientID: "public-with-secret", Secret: "psecret", Method: MethodSecretBasic}, Required)
		require.Equal(t, unknown, publicSecret)
	})

	t.Run("storage failure", func(t *testing.T) {
		fa := &Authenticator{Storage: failingStorage{s}, Logger: logger}
		_, oerr := fa.Authenticate(ctx, Credentials{ClientID: "confidential", Secret: "secret", Method: MethodSecretBasic}, Required)
		require.NotNil(t, oerr)
		require.Equal(t, oauth2.ServerError, oerr.Type)
		require.NotContains(t, oerr.Description, "secret")
	})
}

func TestChallenge(t *testing.T) {
	for _, tc := range []struct {
		name          string
		authorization string
		typ           string
		status        int
		want          string
	}{
		{name: "invalid_client", authorization: "Basic YTpi", typ: oauth2.InvalidClient, status: http.StatusUnauthorized, want: `Basic realm="dex"`},
		{name: "invalid_client, lowercase scheme", authorization: "basic YTpi", typ: oauth2.InvalidClient, status: http.StatusUnauthorized, want: `Basic realm="dex"`},
		{name: "invalid_client, malformed basic", authorization: "Basic !!!", typ: oauth2.InvalidClient, status: http.StatusUnauthorized, want: `Basic realm="dex"`},
		{name: "invalid_client without the Authorization header", typ: oauth2.InvalidClient, status: http.StatusUnauthorized},
		{name: "invalid_client without 401", authorization: "Basic YTpi", typ: oauth2.InvalidClient, status: http.StatusBadRequest},
		{name: "other error", authorization: "Basic YTpi", typ: oauth2.InvalidRequest, status: http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/token", nil)
			if tc.authorization != "" {
				r.Header.Set("Authorization", tc.authorization)
			}
			w := httptest.NewRecorder()
			Challenge(w, r, tc.typ, tc.status)
			require.Equal(t, tc.want, w.Header().Get("WWW-Authenticate"))
		})
	}
}

func TestAuthenticateStored(t *testing.T) {
	ctx := context.Background()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := memory.New(logger)
	jwks := jwksJSON(t, newECKey(t, "k1"))
	for _, c := range []storage.Client{
		{ID: "confidential", Secret: "secret"},
		{ID: "public", Public: true},
		{ID: "key-client", Authentication: &storage.ClientAuthentication{Methods: []string{storage.AuthMethodPrivateKeyJWT}, JWKS: jwks}},
	} {
		require.NoError(t, s.CreateClient(ctx, c))
	}
	a := &Authenticator{Storage: s, Logger: logger}

	for _, tc := range []struct {
		name, clientID, secret string
		wantAuth               bool
		wantMethod             Method
		wantErr                string
	}{
		{name: "stored secret", clientID: "confidential", secret: "secret", wantAuth: true, wantMethod: MethodSecretPost},
		{name: "stored secret changed since", clientID: "confidential", secret: "old", wantErr: oauth2.InvalidClient},
		{name: "confidential without a stored secret", clientID: "confidential", wantErr: oauth2.InvalidClient},
		{name: "public", clientID: "public", wantMethod: MethodNone},
		{name: "private_key_jwt client stores no secret", clientID: "key-client", wantAuth: true, wantMethod: MethodPrivateKeyJWT},
		{name: "unknown client", clientID: "unknown", wantErr: oauth2.InvalidClient},
		{name: "no client", wantErr: oauth2.InvalidClient},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, oerr := a.AuthenticateStored(ctx, tc.clientID, tc.secret, PublicAllowed)
			if tc.wantErr != "" {
				require.NotNil(t, oerr)
				require.Equal(t, tc.wantErr, oerr.Type)
				return
			}
			require.Nil(t, oerr)
			require.Equal(t, tc.clientID, res.Client.ID)
			require.Equal(t, tc.wantAuth, res.Authenticated)
			require.Equal(t, tc.wantMethod, res.Method)
			require.Nil(t, res.Finalize(ctx))
		})
	}
}

func TestHasCredentials(t *testing.T) {
	for _, tc := range []struct {
		name   string
		form   url.Values
		header string
		want   bool
	}{
		{name: "nothing", form: url.Values{"token": {"t"}}},
		{name: "client_id alone", form: url.Values{"client_id": {"a"}}},
		{name: "empty client_secret", form: url.Values{"client_id": {"a"}, "client_secret": {""}}},
		{name: "client_secret", form: url.Values{"client_id": {"a"}, "client_secret": {"s"}}, want: true},
		{name: "client assertion", form: url.Values{"client_assertion": {"x.y.z"}}, want: true},
		{name: "client assertion type", form: url.Values{"client_assertion_type": {AssertionTypeJWTBearer}}, want: true},
		{name: "basic", header: "Basic YTpi", want: true},
		{name: "malformed basic", header: "Basic !!!", want: true},
		{name: "bearer", header: "Bearer abc"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/token/introspect", nil)
			if tc.header != "" {
				r.Header.Set("Authorization", tc.header)
			}
			require.Equal(t, tc.want, HasCredentials(r, tc.form))
		})
	}
}
