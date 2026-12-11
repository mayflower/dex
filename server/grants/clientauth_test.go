package grants

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestClientAuthMethodAndAttemptedClientID(t *testing.T) {
	form := func(v url.Values) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(v.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		require.NoError(t, r.ParseForm())
		return r
	}

	basic := form(url.Values{"client_id": {"ignored"}})
	basic.SetBasicAuth(url.QueryEscape("app id"), "secret")
	require.Equal(t, AuthMethodSecretBasic, ClientAuthMethod(basic, "secret"))
	require.Equal(t, "app id", AttemptedClientID(basic, basic.PostForm), "the header wins, unescaped")

	post := form(url.Values{"client_id": {"app"}, "client_secret": {"secret"}})
	require.Equal(t, AuthMethodSecretPost, ClientAuthMethod(post, "secret"))
	require.Equal(t, "app", AttemptedClientID(post, post.PostForm))

	public := form(url.Values{"client_id": {"app"}})
	require.Equal(t, AuthMethodNone, ClientAuthMethod(public, ""))

	require.Empty(t, AttemptedClientID(form(url.Values{}), url.Values{}))
}
