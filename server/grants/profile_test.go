package grants

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/connector"
	"github.com/dexidp/dex/connector/mock"
	"github.com/dexidp/dex/server/connectors"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/memory"
)

const jwtBearerType = oauth2.GrantTypeJWTBearer

// fakeProfileGrant selects its client-authentication requirement from the
// request's assertion, the way the JWT bearer grant routes its profiles: a
// client-bound one and a clientless one (WAG).
type fakeProfileGrant struct {
	connID     string
	authorized *Request
}

func (*fakeProfileGrant) GrantType() string        { return jwtBearerType }
func (*fakeProfileGrant) RequiresClientAuth() bool { return true }
func (*fakeProfileGrant) ScopePolicy() ScopePolicy {
	return ScopePolicy{Standard: map[string]bool{"openid": true}, ErrorType: oauth2.InvalidScope}
}

func (*fakeProfileGrant) SelectProfile(req *Request) (ProfileAuth, *oauth2.Error) {
	switch req.Assertion {
	case "client":
		return ProfileClientAuth, nil
	case "wag":
		return ProfileClientless, nil
	case "broken":
		return ProfileAuth(99), nil
	default:
		return 0, &oauth2.Error{Type: oauth2.InvalidGrant, Status: http.StatusBadRequest}
	}
}

func (g *fakeProfileGrant) ConnectorID(context.Context, *Request, storage.Client) (string, *oauth2.Error) {
	return g.connID, nil
}

func (g *fakeProfileGrant) Authorize(_ context.Context, req *Request, _ storage.Client, _ connectors.Connector) (Responder, error) {
	g.authorized = req
	return okResponder{}, nil
}

type okResponder struct{}

func (okResponder) Write(w http.ResponseWriter) error {
	w.WriteHeader(http.StatusOK)
	_, err := w.Write([]byte(`{}`))
	return err
}

func TestProfileGrantDispatch(t *testing.T) {
	ctx := t.Context()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := memory.New(logger)
	for _, c := range []storage.Connector{
		{ID: "ldap", Type: "mockCallback", GrantTypes: []string{jwtBearerType}},
		{ID: "other", Type: "mockCallback", GrantTypes: []string{jwtBearerType}},
		{ID: "no-bearer", Type: "mockCallback", GrantTypes: []string{oauth2.GrantTypeAuthorizationCode}},
	} {
		require.NoError(t, s.CreateConnector(ctx, c))
	}
	require.NoError(t, s.CreateClient(ctx, storage.Client{ID: "conf", Secret: "secret", AllowedConnectors: []string{"ldap", "no-bearer"}}))
	cache := connectors.NewCache(s, func(storage.Connector) (connector.Connector, error) { return mock.NewCallbackConnector(logger), nil })

	type want struct {
		status     int
		err        string
		authorized bool
		clientless bool
	}
	cases := []struct {
		name      string
		assertion string
		connID    string
		basic     bool
		scope     string
		want      want
	}{
		{"client profile requires client authentication", "client", "ldap", false, "openid", want{http.StatusUnauthorized, oauth2.InvalidClient, false, false}},
		{"client profile with authenticated client", "client", "ldap", true, "openid", want{http.StatusOK, "", true, false}},
		{"client profile cannot bypass AllowedConnectors", "client", "other", true, "openid", want{http.StatusBadRequest, oauth2.InvalidGrant, false, false}},
		{"client profile cannot bypass connector grant types", "client", "no-bearer", true, "openid", want{http.StatusBadRequest, oauth2.InvalidRequest, false, false}},
		{"clientless profile rejects client credentials", "wag", "", true, "openid", want{http.StatusBadRequest, oauth2.InvalidRequest, false, false}},
		{"clientless profile", "wag", "", false, "openid", want{http.StatusOK, "", true, true}},
		{"clientless profile cannot request cross-client scopes", "wag", "", false, "openid audience:server:client_id:conf", want{http.StatusBadRequest, oauth2.InvalidScope, false, false}},
		{"clientless profile cannot use a connector", "wag", "ldap", false, "openid", want{http.StatusInternalServerError, oauth2.ServerError, false, false}},
		{"unknown profile", "saml", "", true, "openid", want{http.StatusBadRequest, oauth2.InvalidGrant, false, false}},
		{"unknown profile identification fails closed", "broken", "", true, "openid", want{http.StatusInternalServerError, oauth2.ServerError, false, false}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := &fakeProfileGrant{connID: tc.connID}
			h := &Handler{Storage: s, Connectors: cache, Logger: logger, Now: time.Now, grants: map[string]Grant{jwtBearerType: g}}
			form := url.Values{"grant_type": {jwtBearerType}, "assertion": {tc.assertion}, "scope": {tc.scope}}
			req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if tc.basic {
				req.SetBasicAuth("conf", "secret")
			}
			rr := httptest.NewRecorder()
			h.handleToken(rr, req)

			require.Equal(t, tc.want.status, rr.Code, rr.Body.String())
			if tc.want.err != "" {
				var body struct {
					Error string `json:"error"`
				}
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
				require.Equal(t, tc.want.err, body.Error)
			}
			require.Equal(t, tc.want.authorized, g.authorized != nil, "Authorize runs only after every shared check passed")
			if g.authorized != nil {
				require.Equal(t, tc.want.clientless, g.authorized.Clientless)
				require.Equal(t, !tc.want.clientless, g.authorized.ClientAuth.Authenticated)
			}
		})
	}
}
