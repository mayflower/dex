package grants

import (
	"context"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/server/connectors"
	"github.com/dexidp/dex/server/dpop"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/storage"
)

// TestGrantDPoPModes: DPoP applies to every access token request
// (RFC 9449 §5). The grants that mint what they issue bind it to a proof,
// an ID-JAG token exchange included; the JWT-DPoP grant requires one;
// device_code releases tokens minted before the poll and refuses a proof.
func TestGrantDPoPModes(t *testing.T) {
	h := &Handler{DPoP: &dpop.Verifier{}}
	for _, g := range []Grant{
		&authorizationCode{}, &refresh{}, &clientCredentials{}, &password{}, &tokenExchange{}, &jwtBearer{},
	} {
		_, ok := g.(DPoPGrant)
		require.True(t, ok, g.GrantType())
		require.Equal(t, DPoPOptional, h.dpopMode(g, &Request{}), g.GrantType())
	}
	require.Equal(t, DPoPRefused, h.dpopMode(&deviceCode{}, &Request{}))
	idJAG := &tokenExchange{idJAG: &idJAG{}}
	require.Equal(t, DPoPOptional, h.dpopMode(idJAG, &Request{RequestedTokenType: oauth2.TokenTypeIDJAG}))
	require.Equal(t, DPoPRequired, h.dpopMode(&jwtBearer{bound: true}, &Request{}))
	oerr := h.verifyDPoP(t.Context(), &jwtBearer{bound: true}, &Request{})
	require.NotNil(t, oerr, "the JWT-DPoP grant requires a proof")
	require.Equal(t, dpop.ErrInvalidProof, oerr.Type)

	// Without DPoP every grant ignores the header.
	require.Equal(t, DPoPIgnored, (&Handler{}).dpopMode(&authorizationCode{}, &Request{}))
}

// plainGrant is a grant that does not implement DPoPGrant.
type plainGrant struct{}

func (plainGrant) GrantType() string        { return "urn:example:plain" }
func (plainGrant) RequiresClientAuth() bool { return true }
func (plainGrant) ScopePolicy() ScopePolicy { return ScopePolicy{} }
func (plainGrant) ConnectorID(context.Context, *Request, storage.Client) (string, *oauth2.Error) {
	return "", nil
}

func (plainGrant) Authorize(context.Context, *Request, storage.Client, connectors.Connector) (Responder, error) {
	return nil, nil
}

// TestDPoPRefusedByDefault: a grant that cannot bind its tokens refuses a
// proof rather than answer with a bearer token; without DPoP the header is
// ignored, as by a server that does not support it.
func TestDPoPRefusedByDefault(t *testing.T) {
	g := plainGrant{}
	req := &Request{dpopProofs: []string{"proof"}}

	h := &Handler{DPoP: &dpop.Verifier{}}
	require.Equal(t, DPoPRefused, h.dpopMode(g, req))
	oerr := h.verifyDPoP(t.Context(), g, req)
	require.NotNil(t, oerr)
	require.Equal(t, oauth2.InvalidRequest, oerr.Type)
	require.Equal(t, http.StatusBadRequest, oerr.Status)
	require.Nil(t, h.verifyDPoP(t.Context(), g, &Request{}), "no proof, nothing to refuse")

	require.Nil(t, (&Handler{}).verifyDPoP(t.Context(), g, req))
}

// TestCheckBinding: a bound credential needs a proof of its key; a proof
// of another key is an invalid grant.
func TestCheckBinding(t *testing.T) {
	require.Nil(t, checkBinding("", &Request{}))
	require.Nil(t, checkBinding("", &Request{DPoP: &dpop.Proof{JKT: "a"}}))
	require.Nil(t, checkBinding("a", &Request{DPoP: &dpop.Proof{JKT: "a"}}))
	require.Equal(t, dpop.ErrInvalidProof, checkBinding("a", &Request{}).Type)
	require.Equal(t, oauth2.InvalidGrant, checkBinding("a", &Request{DPoP: &dpop.Proof{JKT: "b"}}).Type)
}
