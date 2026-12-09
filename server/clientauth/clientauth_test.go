package clientauth

import (
	"context"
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
		{
			name:        "basic and post secret",
			form:        url.Values{"client_secret": {"s"}},
			basicID:     "a",
			basicSecret: "s",
			wantErr:     oauth2.InvalidRequest,
		},
		{
			name:        "conflicting client ids",
			form:        url.Values{"client_id": {"b"}},
			basicID:     "a",
			basicSecret: "s",
			wantErr:     oauth2.InvalidRequest,
		},
		{
			name:    "repeated client_id",
			form:    url.Values{"client_id": {"a", "b"}},
			wantErr: oauth2.InvalidRequest,
		},
		{
			name:    "repeated client_secret",
			form:    url.Values{"client_id": {"a"}, "client_secret": {"s", "t"}},
			wantErr: oauth2.InvalidRequest,
		},
		{
			name:    "client assertion not supported",
			form:    url.Values{"client_id": {"a"}, "client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {"x.y.z"}},
			wantErr: oauth2.InvalidClient,
		},
		{
			name:    "malformed basic header",
			header:  "Basic !!!notbase64",
			wantErr: oauth2.InvalidRequest,
		},
		{
			name:        "improperly encoded basic id",
			header:      "Basic " + basicValue("%zz", "s"),
			basicSecret: "",
			wantErr:     oauth2.InvalidRequest,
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
	}{
		{name: "confidential basic", creds: Credentials{ClientID: "confidential", Secret: "secret", Method: MethodSecretBasic}, req: Required, wantAuth: true},
		{name: "confidential post", creds: Credentials{ClientID: "confidential", Secret: "secret", Method: MethodSecretPost}, req: PublicAllowed, wantAuth: true},
		{name: "confidential wrong secret", creds: Credentials{ClientID: "confidential", Secret: "nope", Method: MethodSecretPost}, req: PublicAllowed, wantErr: oauth2.InvalidClient},
		{name: "confidential client_id only", creds: Credentials{ClientID: "confidential", Method: MethodNone}, req: PublicAllowed, wantErr: oauth2.InvalidClient},
		{name: "confidential without registered secret, client_id only", creds: Credentials{ClientID: "confidential-no-secret", Method: MethodNone}, req: PublicAllowed, wantErr: oauth2.InvalidClient},
		{name: "confidential without registered secret, empty-ish secret", creds: Credentials{ClientID: "confidential-no-secret", Secret: "", Method: MethodSecretBasic}, req: PublicAllowed, wantErr: oauth2.InvalidClient},
		{name: "public identified", creds: Credentials{ClientID: "public", Method: MethodNone}, req: PublicAllowed, wantAuth: false},
		{name: "public on confidential-only operation", creds: Credentials{ClientID: "public", Method: MethodNone}, req: Required, wantErr: oauth2.InvalidClient},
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
			require.Equal(t, tc.creds.Method, res.Method)
		})
	}

	t.Run("storage failure", func(t *testing.T) {
		fa := &Authenticator{Storage: failingStorage{s}, Logger: logger}
		_, oerr := fa.Authenticate(ctx, Credentials{ClientID: "confidential", Secret: "secret", Method: MethodSecretBasic}, Required)
		require.NotNil(t, oerr)
		require.Equal(t, oauth2.ServerError, oerr.Type)
		require.NotContains(t, oerr.Description, "secret")
	})
}

func TestFromStored(t *testing.T) {
	require.Equal(t, Credentials{ClientID: "a", Method: MethodNone}, FromStored("a", ""))
	require.Equal(t, Credentials{ClientID: "a", Secret: "s", Method: MethodSecretPost}, FromStored("a", "s"))
}
