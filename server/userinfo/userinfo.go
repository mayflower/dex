package userinfo

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"

	"github.com/dexidp/dex/server/dpop"
	"github.com/dexidp/dex/server/lifecycle"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/router"
	"github.com/dexidp/dex/server/signer"
	"github.com/dexidp/dex/server/tokens"
)

// Handler serves the OIDC /userinfo endpoint.
type Handler struct {
	Issuer string
	Signer signer.Signer
	Logger *slog.Logger
	// Lifecycle rejects tokens whose authorization a control disabled or
	// retired. Nil checks nothing.
	Lifecycle *lifecycle.Checker
	// DPoP verifies the proofs that DPoP-bound access tokens are presented
	// with (RFC 9449 §7). Nil accepts only bearer tokens.
	DPoP *dpop.Verifier
	// URL is the endpoint's configured URL, the target URI of its proofs.
	URL string
}

// Mount registers the userinfo route.
func (h *Handler) Mount(m router.Mux) {
	m.HandleCORS("/userinfo", h.handle)
}

// challenge is the WWW-Authenticate value for a request without a usable
// token: both schemes when DPoP is enabled (RFC 9449 §7.1). The error, if
// any, is on both challenges: the request used no scheme, or an ambiguous
// one (RFC 9449 §7.2, Figure 19).
func (h *Handler) challenge(errorCode string) string {
	return h.challengeFor("", errorCode)
}

// challengeFor is the WWW-Authenticate value for a request that used
// scheme: the error is on that scheme's challenge only, and the other
// scheme is still offered, without an error, so a client learns that DPoP
// is supported and with which algorithms (RFC 9449 §7.2, Figure 18). An
// empty scheme puts the error on both.
func (h *Handler) challengeFor(scheme, errorCode string) string {
	bearer, dpopScheme := "Bearer", "DPoP"
	if errorCode != "" && scheme != "DPoP" {
		bearer += ` error="` + errorCode + `"`
	}
	if errorCode != "" && scheme != "Bearer" {
		dpopScheme += ` error="` + errorCode + `",`
	}
	if h.DPoP == nil {
		return bearer
	}
	return bearer + ", " + dpopScheme + ` algs="` + strings.Join(h.DPoP.SupportedAlgorithms(), " ") + `"`
}

// ambiguousCredentials reports a request that presents more than one
// credential: several Authorization header fields, or one field with
// several credentials folded into it. Which token, and which scheme, the
// client meant is unknown, so the request is invalid (RFC 6750 §2,
// RFC 9449 §7.2 Figure 19).
func ambiguousCredentials(r *http.Request) bool {
	values := r.Header.Values("Authorization")
	return len(values) > 1 || len(values) == 1 && strings.Contains(values[0], ",")
}

// credentials splits the Authorization header into its scheme (Bearer or
// DPoP) and token. The caller has refused ambiguous credentials.
func credentials(r *http.Request) (scheme, token string) {
	auth := r.Header.Get("authorization")
	for _, s := range []string{"Bearer", "DPoP"} {
		if len(auth) > len(s)+1 && strings.EqualFold(auth[:len(s)+1], s+" ") {
			return s, auth[len(s)+1:]
		}
	}
	return "", ""
}

func (h *Handler) handle(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	if ambiguousCredentials(r) {
		w.Header().Set("WWW-Authenticate", h.challenge(oauth2.InvalidRequest))
		h.writeError(w, oauth2.InvalidRequest, "Multiple methods used to include access token.", http.StatusBadRequest)
		return
	}
	scheme, rawIDToken := credentials(r)
	if scheme == "" || scheme == "DPoP" && h.DPoP == nil {
		// No authentication information, or an unsupported method: RFC 6750
		// §3.1 wants the challenge without an error code, so the body
		// carries none either.
		w.Header().Set("WWW-Authenticate", h.challenge(""))
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	invalidToken := func() {
		w.Header().Set("WWW-Authenticate", h.challengeFor(scheme, oauth2.InvalidToken))
		h.writeError(w, oauth2.InvalidToken, "Invalid bearer token.", http.StatusUnauthorized)
	}

	keys := &signer.KeySet{Signer: h.Signer, AcceptAccessTokens: true}
	verifier := oidc.NewVerifier(h.Issuer, keys, &oidc.Config{SkipClientIDCheck: true})
	idToken, err := verifier.Verify(ctx, rawIDToken)
	if err != nil {
		h.Logger.ErrorContext(ctx, "failed to verify ID token", "err", err)
		if keys.KeysUnavailable() {
			// An outage says nothing about the token: a client must not
			// discard it as invalid.
			h.writeError(w, oauth2.ServerError, "", http.StatusInternalServerError)
			return
		}
		// RFC 6750 §3.1, referenced by OIDC Core §5.3.3: an expired, malformed or
		// otherwise invalid access token is answered with 401 and invalid_token,
		// so that a client knows to refresh it rather than give up.
		invalidToken()
		return
	}

	var claims json.RawMessage
	if err := idToken.Claims(&claims); err != nil {
		h.Logger.ErrorContext(ctx, "failed to decode ID token claims", "err", err)
		h.writeError(w, oauth2.ServerError, "", http.StatusInternalServerError)
		return
	}

	// A resource-bound access token (RFC 9068: carrying client_id, or a
	// clientless workload token) is for its resource, not for Dex's userinfo
	// endpoint: accepting it here would widen its audience.
	var kind struct {
		ClientID     string                      `json:"client_id"`
		AZP          string                      `json:"azp"`
		Confirmation *tokens.Confirmation        `json:"cnf"`
		Assertion    *tokens.AssertionProvenance `json:"assertion"`
	}
	if err := json.Unmarshal(claims, &kind); err != nil || kind.ClientID != "" || kind.Assertion != nil && kind.Assertion.Profile == tokens.ProfileWorkload {
		invalidToken()
		return
	}

	// A DPoP-bound token is accepted only with the DPoP scheme and a proof
	// of its key for this request and token; a bearer token never with the
	// DPoP scheme (RFC 9449 §7.2).
	bound := kind.Confirmation != nil
	if bound != (scheme == "DPoP") || bound && kind.Confirmation.JKT == "" {
		invalidToken()
		return
	}
	var proof *dpop.Proof
	if bound {
		proof, err = h.DPoP.Verify(ctx, dpop.Request{
			Proofs: r.Header.Values(dpop.HeaderName), Method: r.Method, URI: h.URL, AccessToken: rawIDToken,
		})
		if err == nil && proof.JKT != kind.Confirmation.JKT {
			err = &dpop.Error{Code: dpop.ErrInvalidProof, Description: "The DPoP proof is for another key."}
		}
		if err != nil {
			h.refuseProof(w, err)
			return
		}
	}

	// An online check: a token whose authorization was disabled or revoked
	// is invalid here, as at introspection.
	userID, connID, err := tokens.ParseSubject(idToken.Subject)
	if err != nil {
		invalidToken()
		return
	}
	clientID, _ := tokens.GetClientID(idToken.Audience, kind.AZP)
	if err := h.Lifecycle.Active(ctx, lifecycle.Subject{ConnectorID: connID, UserID: userID, ClientID: clientID}, idToken.IssuedAt); err != nil {
		if errors.Is(err, lifecycle.ErrUnavailable) {
			h.writeError(w, oauth2.ServerError, "", http.StatusInternalServerError)
			return
		}
		invalidToken()
		return
	}
	// Last: a request refused above leaves the proof unused.
	if proof != nil {
		if err := h.DPoP.Consume(ctx, proof); err != nil {
			h.refuseProof(w, err)
			return
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.Write(claims)
}

// refuseProof answers a refused DPoP proof (RFC 9449 §7.1).
func (h *Handler) refuseProof(w http.ResponseWriter, err error) {
	var derr *dpop.Error
	if errors.As(err, &derr) && derr.Unavailable {
		h.writeError(w, oauth2.ServerError, "", http.StatusInternalServerError)
		return
	}
	w.Header().Set("WWW-Authenticate", `DPoP error="`+dpop.ErrInvalidProof+`", algs="`+strings.Join(h.DPoP.SupportedAlgorithms(), " ")+`"`)
	h.writeError(w, dpop.ErrInvalidProof, "Invalid DPoP proof.", http.StatusUnauthorized)
}

func (h *Handler) writeError(w http.ResponseWriter, typ, description string, statusCode int) {
	oauth2.WriteErrorResponse(h.Logger, w, typ, description, statusCode)
}
