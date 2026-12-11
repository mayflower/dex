package grants

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"

	"github.com/dexidp/dex/server/assertion"
	"github.com/dexidp/dex/server/connectors"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/replay"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

// jwtBearer is the RFC 7523 JWT bearer grant. It redeems assertions of the
// profiles the assertion trust store serves; the profile is selected by the
// assertion's typ. Today that is the Workload Authorization Grant
// (draft-carleton-workload-authz-grant-02), which is redeemed without an
// OAuth client for an RFC 9068 access token to one Dex resource. Other
// assertion profiles are refused until a grant implements them.
//
// Trust is two separate decisions: the assertion trust store says whose
// signatures Dex verifies for a profile and how subjects become principals;
// the resource's workload grants say which verified workloads may obtain
// which scopes.
type jwtBearer struct {
	store   *assertion.Store
	replay  *replay.Guard
	storage storage.Storage
	issuer  *tokens.Issuer
	logger  *slog.Logger
}

func (g *jwtBearer) GrantType() string { return oauth2.GrantTypeJWTBearer }

// RequiresClientAuth is the requirement before a profile is selected;
// SelectProfile decides per request.
func (g *jwtBearer) RequiresClientAuth() bool { return true }

// ScopePolicy passes scopes through: they are resource scopes, checked
// against the assertion and the resource's grants in Authorize.
func (g *jwtBearer) ScopePolicy() ScopePolicy { return ScopePolicy{} }

// ResourceMode makes the shared phase validate a resource indicator's
// syntax and leave its authorization to Authorize, which checks it against
// the resource's workload grants.
func (g *jwtBearer) ResourceMode(*Request) ResourceMode { return ResourceSelected }

// SelectProfile routes by the assertion's unverified JOSE typ. Only
// Workload Authorization Grants are accepted; they are clientless. The type
// is checked again, with the signature, before anything is authorized.
func (g *jwtBearer) SelectProfile(req *Request) (ProfileAuth, *oauth2.Error) {
	if req.Assertion == "" {
		return 0, &oauth2.Error{Type: oauth2.InvalidRequest, Description: "Missing assertion.", Status: http.StatusBadRequest}
	}
	if assertionType(req.Assertion) == strings.ToLower(assertion.WAGSpec.Type) && g.store.Serves(assertion.ProfileWAG) {
		return ProfileClientless, nil
	}
	return 0, &oauth2.Error{Type: oauth2.InvalidGrant, Description: "The assertion is not of a supported profile.", Status: http.StatusBadRequest}
}

// assertionType is the lower-cased JOSE typ of a compact JWS, without an
// "application/" prefix, or "" when it cannot be read. It is a routing hint
// only.
func assertionType(raw string) string {
	if len(raw) > assertion.MaxAssertionSize {
		return ""
	}
	header, _, ok := strings.Cut(raw, ".")
	if !ok {
		return ""
	}
	b, err := base64.RawURLEncoding.DecodeString(header)
	if err != nil {
		return ""
	}
	var h struct {
		Typ string `json:"typ"`
	}
	if json.Unmarshal(b, &h) != nil {
		return ""
	}
	typ := strings.ToLower(h.Typ)
	return strings.TrimPrefix(typ, "application/")
}

// ConnectorID verifies the assertion. A workload uses no connector.
// Verification consumes nothing; Authorize consumes the replay state last.
func (g *jwtBearer) ConnectorID(ctx context.Context, req *Request, _ storage.Client) (string, *oauth2.Error) {
	v, oerr := g.verifyWAG(ctx, req)
	if oerr != nil {
		return "", oerr
	}
	req.assertion = v
	return "", nil
}

// Authorize issues the access token the verified assertion permits.
func (g *jwtBearer) Authorize(ctx context.Context, req *Request, _ storage.Client, _ connectors.Connector) (Responder, error) {
	if req.assertion == nil || !req.Clientless {
		return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
	return g.authorizeWAG(ctx, req, req.assertion)
}
