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

// dpopMode is the grant's DPoP treatment of req on this server.
func (h *Handler) dpopMode(grant Grant, req *Request) DPoPMode {
	g, ok := grant.(DPoPGrant)
	if !ok || h.DPoP == nil {
		return DPoPIgnored
	}
	return g.DPoPMode(req)
}

// verifyDPoP runs the shared DPoP phase (RFC 9449 §5): for a grant that
// binds what it issues to a proof it verifies the request's proof, if any,
// and requires one where the grant does. It consumes nothing; the proof's
// replay state is consumed with the client authentication, once all checks
// passed.
func (h *Handler) verifyDPoP(ctx context.Context, grant Grant, req *Request) *oauth2.Error {
	mode := h.dpopMode(grant, req)
	if mode == DPoPIgnored {
		return nil
	}
	if len(req.dpopProofs) == 0 {
		if mode == DPoPRequired {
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

// requireClientDPoP enforces the client's DPoP requirement for every grant.
func (h *Handler) requireClientDPoP(grant Grant, req *Request, client storage.Client) *oauth2.Error {
	supported := h.dpopMode(grant, req) != DPoPIgnored
	if client.RequiresDPoP() {
		if !supported {
			return &oauth2.Error{Type: oauth2.InvalidRequest, Description: "This client must use DPoP, which this grant type does not support.", Status: http.StatusBadRequest}
		}
		if req.DPoP == nil {
			return &oauth2.Error{Type: dpop.ErrInvalidProof, Description: "A DPoP proof is required for this client.", Status: http.StatusBadRequest}
		}
	}
	return nil
}

// checkDPoPBinding refuses a credential bound to a DPoP key unless the
// request proves possession of that key.
func (h *Handler) checkDPoPBinding(ctx context.Context, grant Grant, req *Request, client storage.Client) *oauth2.Error {
	g, ok := grant.(DPoPGrant)
	if !ok || h.dpopMode(grant, req) == DPoPIgnored {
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

// requireDPoPFor refuses to issue an unbound token for a resource that
// admits only DPoP-bound tokens.
func requireDPoPFor(target *ResourceTarget, jkt string) *oauth2.Error {
	if target != nil && target.Resource.RequireDPoP && jkt == "" {
		return &oauth2.Error{Type: dpop.ErrInvalidProof, Description: "The resource accepts only DPoP-bound access tokens; a DPoP proof is required.", Status: http.StatusBadRequest}
	}
	return nil
}

// dpopUnavailable refuses a resource that admits only DPoP-bound tokens
// through a grant that cannot bind them: a proof would not help, so it is
// not an invalid proof.
func dpopUnavailable() *oauth2.Error {
	return &oauth2.Error{Type: oauth2.InvalidRequest, Description: "The resource accepts only DPoP-bound access tokens, which this grant type cannot issue.", Status: http.StatusBadRequest}
}

// bindsDPoP reports whether grant binds its tokens to DPoP proofs for req
// here.
func (h *Handler) bindsDPoP(grant Grant, req *Request) bool {
	return h.dpopMode(grant, req) != DPoPIgnored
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

func dpopError(err error) *oauth2.Error {
	var derr *dpop.Error
	if !errors.As(err, &derr) || derr.Unavailable {
		return &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
	return &oauth2.Error{Type: derr.Code, Description: derr.Description, Status: http.StatusBadRequest}
}

// jktOf is the key thumbprint of a confirmation, empty for none.
func jktOf(c *tokens.Confirmation) string {
	if c == nil {
		return ""
	}
	return c.JKT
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
