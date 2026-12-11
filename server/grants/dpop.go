package grants

import (
	"context"
	"errors"
	"net/http"

	"github.com/dexidp/dex/server/dpop"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

// DPoPMode is how a grant treats DPoP proofs (RFC 9449) for a request.
type DPoPMode int

// DPoP modes.
const (
	// DPoPIgnored: the header is not verified and the result is not bound.
	// Only with DPoP disabled.
	DPoPIgnored DPoPMode = iota
	// DPoPOptional: a proof, when present, is verified and the result is
	// bound to its key.
	DPoPOptional
	// DPoPRequired: a proof is required (the JWT-DPoP grant).
	DPoPRequired
	// DPoPRefused: the grant cannot bind what it issues; a request with a
	// proof is refused rather than answered with a bearer token.
	DPoPRefused
)

// DPoPGrant is a grant that binds what it issues to the key of a DPoP proof
// (RFC 9449). The endpoint verifies the proof before the client is
// authenticated and before the grant runs. DPoP applies to every access
// token request (RFC 9449 §5): a grant that does not implement DPoPGrant is
// DPoPRefused, so a proof is never silently ignored while DPoP is enabled.
type DPoPGrant interface {
	Grant
	// DPoPMode is the grant's treatment of DPoP for req.
	DPoPMode(req *Request) DPoPMode
	// DPoPBinding returns the DPoP key thumbprint the presented credential
	// (an authorization code, a refresh token) is bound to, empty when it
	// is unbound or unknown. The endpoint checks it against the proof
	// before any single-use state is consumed; the grant checks it again
	// where it consumes the credential.
	DPoPBinding(ctx context.Context, req *Request, client storage.Client) (string, *oauth2.Error)
}

// binds reports whether a mode binds the issued tokens to a proof.
func (m DPoPMode) binds() bool {
	return m == DPoPOptional || m == DPoPRequired
}

// dpopMode is the grant's DPoP treatment of req on this server. With DPoP
// enabled every grant verifies a proof it is sent (RFC 9449 §5): a grant
// that cannot bind refuses it.
func (h *Handler) dpopMode(grant Grant, req *Request) DPoPMode {
	if h.DPoP == nil {
		return DPoPIgnored
	}
	g, ok := grant.(DPoPGrant)
	if !ok {
		return DPoPRefused
	}
	return g.DPoPMode(req)
}

// verifyDPoP runs the shared DPoP phase (RFC 9449 §5): for a grant that
// binds what it issues to a proof it verifies the request's proof, if any.
// It consumes nothing; the proof's replay state is consumed once all other
// checks of the pipeline passed.
func (h *Handler) verifyDPoP(ctx context.Context, grant Grant, req *Request) *oauth2.Error {
	switch h.dpopMode(grant, req) {
	case DPoPIgnored:
		return nil
	case DPoPRefused:
		if len(req.dpopProofs) > 0 {
			return &oauth2.Error{Type: oauth2.InvalidRequest, Description: "This grant type cannot issue DPoP-bound tokens; send the request without a DPoP proof.", Status: http.StatusBadRequest}
		}
		return nil
	case DPoPOptional, DPoPRequired:
	}
	if len(req.dpopProofs) == 0 {
		if h.dpopMode(grant, req) == DPoPRequired {
			return &oauth2.Error{Type: dpop.ErrInvalidProof, Description: "A DPoP proof is required for this grant type.", Status: http.StatusBadRequest}
		}
		return nil
	}
	proof, err := h.DPoP.Verify(ctx, dpop.Request{
		Proofs: req.dpopProofs, Method: http.MethodPost, URI: h.TokenURL,
		RequireNonce: h.DPoP.RequireNonce,
	})
	if err != nil {
		return h.dpopRefusal(ctx, err)
	}
	req.DPoP = proof
	return nil
}

// checkDPoPBinding refuses a credential bound to a DPoP key unless the
// request proves possession of that key.
func (h *Handler) checkDPoPBinding(ctx context.Context, grant Grant, req *Request, client storage.Client) *oauth2.Error {
	g, ok := grant.(DPoPGrant)
	if !ok || !h.dpopMode(grant, req).binds() {
		return nil
	}
	bound, oerr := g.DPoPBinding(ctx, req, client)
	if oerr != nil {
		return oerr
	}
	return checkBinding(bound, req)
}

// checkBinding compares a credential's DPoP binding with the request's
// proof: no proof is an invalid proof, a proof of another key an invalid
// grant (the credential cannot be used with it).
func checkBinding(bound string, req *Request) *oauth2.Error {
	switch {
	case bound == "":
		return nil
	case req.DPoP == nil:
		return &oauth2.Error{Type: dpop.ErrInvalidProof, Description: "The credential is bound to a DPoP key; a proof of that key is required.", Status: http.StatusBadRequest}
	case req.DPoP.JKT != bound:
		return &oauth2.Error{Type: oauth2.InvalidGrant, Description: "The credential is bound to another DPoP key.", Status: http.StatusBadRequest}
	}
	return nil
}

// consumeDPoP records the request's proof as used. It runs after every
// check of the pipeline and before the grant changes any state, so a
// replayed proof, or unavailable replay protection, never redeems a code or
// rotates a refresh token.
func (h *Handler) consumeDPoP(ctx context.Context, req *Request) *oauth2.Error {
	if req.DPoP == nil {
		return nil
	}
	if err := h.DPoP.Consume(ctx, req.DPoP); err != nil {
		return dpopError(err)
	}
	return nil
}

// proofJKT is the thumbprint of the request's verified proof, empty without
// one.
func proofJKT(req *Request) string {
	if req.DPoP == nil {
		return ""
	}
	return req.DPoP.JKT
}

// dpopRefusal answers a refused proof; a nonce challenge carries the current
// nonce.
func (h *Handler) dpopRefusal(ctx context.Context, err error) *oauth2.Error {
	oerr := dpopError(err)
	if oerr.Type == dpop.ErrUseNonce && h.DPoP.Nonces != nil {
		nonce, nerr := h.DPoP.Nonces.Current(ctx)
		if nerr != nil {
			h.Logger.ErrorContext(ctx, "failed to issue DPoP nonce", "err", nerr)
			return &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
		}
		oerr.DPoPNonce = nonce
	}
	return oerr
}

// dpopError maps a refused proof to its token endpoint error. A failure of
// the replay storage or the signing keys is a server error, never an
// invalid proof.
func dpopError(err error) *oauth2.Error {
	var derr *dpop.Error
	if !errors.As(err, &derr) || derr.Unavailable {
		return &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
	return &oauth2.Error{Type: derr.Code, Description: derr.Description, Status: http.StatusBadRequest}
}

// unverifiedProof reports a DPoP header that was not verified because DPoP
// is disabled. Grants that would bind refuse such a request rather than
// silently issue a bearer credential.
func unverifiedProof(req *Request) bool {
	return len(req.dpopProofs) > 0 && req.DPoP == nil
}

// dpopDisabled refuses a DPoP header while DPoP is disabled.
func dpopDisabled() *oauth2.Error {
	return &oauth2.Error{Type: oauth2.InvalidRequest, Description: "DPoP is not supported by this server.", Status: http.StatusBadRequest}
}

// jktOf is the key thumbprint of a confirmation, empty for none.
func jktOf(c *tokens.Confirmation) string {
	if c == nil {
		return ""
	}
	return c.JKT
}

// DPoPMode: client_credentials binds its access tokens to a proof when one is
// sent (RFC 9449 §5).
func (g *clientCredentials) DPoPMode(*Request) DPoPMode { return DPoPOptional }

// DPoPBinding: the client presents no bound credential.
func (g *clientCredentials) DPoPBinding(context.Context, *Request, storage.Client) (string, *oauth2.Error) {
	return "", nil
}

// DPoPMode: the password grant binds its access, ID and refresh tokens to a
// proof when one is sent (RFC 9449 §5).
func (g *password) DPoPMode(*Request) DPoPMode { return DPoPOptional }

// DPoPBinding: a username and password are not bound to a key.
func (g *password) DPoPBinding(context.Context, *Request, storage.Client) (string, *oauth2.Error) {
	return "", nil
}

// DPoPMode: the device_code grant releases tokens the browser callback
// minted before the device's poll, so they cannot be bound to the poll's
// proof. A poll with a proof is refused rather than answered with bearer
// tokens.
func (g *deviceCode) DPoPMode(*Request) DPoPMode { return DPoPRefused }

// DPoPBinding: never consulted, the grant refuses proofs.
func (g *deviceCode) DPoPBinding(context.Context, *Request, storage.Client) (string, *oauth2.Error) {
	return "", nil
}
