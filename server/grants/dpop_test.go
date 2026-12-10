package grants

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/server/dpop"
	"github.com/dexidp/dex/server/oauth2"
)

// TestEveryGrantBindsDPoP: DPoP applies to every access token request
// (RFC 9449 §5), so every token-endpoint grant binds what it issues to a
// proof it is sent.
func TestEveryGrantBindsDPoP(t *testing.T) {
	h := &Handler{DPoP: &dpop.Verifier{}}
	for _, g := range []Grant{
		&authorizationCode{}, &refresh{}, &clientCredentials{}, &password{}, &deviceCode{},
		&tokenExchange{}, &jwtBearer{}, &jwtBearer{bound: true},
	} {
		_, ok := g.(DPoPGrant)
		require.True(t, ok, g.GrantType())
		require.True(t, h.bindsDPoP(g, &Request{}), g.GrantType())
	}
}

// TestDPoPRefusedByDefault: a grant that cannot bind its tokens refuses a
// proof rather than answer with a bearer token; without DPoP the header is
// ignored, as by a server that does not support it.
func TestDPoPRefusedByDefault(t *testing.T) {
	g := &fakeProfileGrant{}
	req := &Request{dpopProofs: []string{"proof"}}

	h := &Handler{DPoP: &dpop.Verifier{}}
	require.Equal(t, DPoPRefused, h.dpopMode(g, req))
	require.False(t, h.bindsDPoP(g, req))
	oerr := h.verifyDPoP(t.Context(), g, req)
	require.NotNil(t, oerr)
	require.Equal(t, oauth2.InvalidRequest, oerr.Type)
	require.Equal(t, http.StatusBadRequest, oerr.Status)
	require.Nil(t, h.verifyDPoP(t.Context(), g, &Request{}), "no proof, nothing to refuse")

	require.Nil(t, (&Handler{}).verifyDPoP(t.Context(), g, req))
}
