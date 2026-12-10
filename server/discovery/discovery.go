package discovery

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/dexidp/dex/server/dpop"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/router"
	"github.com/dexidp/dex/server/signer"
	"github.com/dexidp/dex/server/templates"
	"github.com/dexidp/dex/storage"
)

// Handler serves the discovery document and the JWKS. Like every other domain
// handler it takes the issuer URL and the templates directly, so it can be
// built without a Server.
type Handler struct {
	IssuerURL       oauth2.IssuerURL
	Templates       *templates.Templates
	Signer          signer.Signer
	Logger          *slog.Logger
	ResponseTypes   map[string]bool
	GrantTypes      []string
	PKCEMethods     []string
	SessionsEnabled bool
	IDJAGEnabled    bool
	// IDJAGAccepted advertises redeeming ID-JAGs (the JWT bearer grant).
	IDJAGAccepted bool
	// WAGAccepted advertises redeeming Workload Authorization Grants (the
	// JWT bearer grant, draft-carleton-workload-authz-grant-02 §8).
	WAGAccepted bool
	// DPoP advertises the accepted DPoP proof algorithms; nil when DPoP is
	// disabled.
	DPoP *dpop.Verifier
	// ClientMetadataEnabled advertises Client ID Metadata Documents.
	ClientMetadataEnabled bool
	// ACRValues are the configured authentication context classes
	// (acr_values_supported); with any, the acr and amr claims are
	// advertised too.
	ACRValues []string
	// Storage, when set, is read for the RFC 9396 authorization details
	// types the registered resources accept, which change with them.
	Storage storage.Storage

	// Now is the clock, for tests. Defaults to time.Now.
	Now func() time.Time

	// doc caches the marshaled discovery document. It is only filled once the
	// signing algorithm has been resolved, so a failed lookup is retried by the
	// next request instead of being served for the life of the process.
	doc atomic.Pointer[[]byte]
	// base is the cached document doc was marshaled from.
	base atomic.Pointer[Document]

	// typesMu guards the cached authorization details types, read from
	// storage at most once per detailTypesTTL so that unauthenticated
	// discovery traffic cannot drive storage load. Holding it during the
	// read also keeps concurrent requests to one storage call.
	typesMu      sync.Mutex
	types        []string
	typesExpires time.Time
}

// detailTypesTTL is how long the authorization details types read from
// storage are served before they are read again.
const detailTypesTTL = 5 * time.Second

// renderError renders a user-facing HTML error page.
func (h *Handler) renderError(r *http.Request, w http.ResponseWriter, status int, description string) {
	templates.RenderError(h.Templates, h.Logger, r, w, status, description)
}

// Mount registers the discovery routes.
func (h *Handler) Mount(m router.Mux) {
	m.HandleCORS("/.well-known/openid-configuration", h.serveDocument)
	m.HandleCORS("/keys", h.Keys)
}

// Document is the OIDC discovery document.
type Document struct {
	Issuer         string `json:"issuer"`
	Auth           string `json:"authorization_endpoint"`
	Token          string `json:"token_endpoint"`
	Keys           string `json:"jwks_uri"`
	UserInfo       string `json:"userinfo_endpoint"`
	DeviceEndpoint string `json:"device_authorization_endpoint,omitempty"`
	Introspect     string `json:"introspection_endpoint"`
	EndSession     string `json:"end_session_endpoint,omitempty"`
	// BackchannelLogout and BackchannelLogoutSession advertise OIDC Back-Channel
	// Logout 1.0. Both are omitted rather than sent as false when sessions are off,
	// matching how end_session_endpoint disappears with them.
	BackchannelLogout        bool     `json:"backchannel_logout_supported,omitempty"`
	BackchannelLogoutSession bool     `json:"backchannel_logout_session_supported,omitempty"`
	GrantTypes               []string `json:"grant_types_supported"`
	ResponseTypes            []string `json:"response_types_supported"`
	Subjects                 []string `json:"subject_types_supported"`
	IDTokenAlgs              []string `json:"id_token_signing_alg_values_supported"`
	CodeChallengeAlgs        []string `json:"code_challenge_methods_supported"`
	Scopes                   []string `json:"scopes_supported"`
	AuthMethods              []string `json:"token_endpoint_auth_methods_supported"`
	AuthSigningAlgs          []string `json:"token_endpoint_auth_signing_alg_values_supported,omitempty"`
	IntrospectionAuthMethods []string `json:"introspection_endpoint_auth_methods_supported"`
	IntrospectionAuthAlgs    []string `json:"introspection_endpoint_auth_signing_alg_values_supported,omitempty"`
	Claims                   []string `json:"claims_supported"`
	// IdentityChainingTokenTypes advertises ID-JAG issuance
	// (draft-ietf-oauth-identity-assertion-authz-grant §7.1).
	IdentityChainingTokenTypes []string `json:"identity_chaining_requested_token_types_supported,omitempty"`
	// AuthorizationGrantProfiles advertises accepting ID-JAGs
	// (draft-ietf-oauth-identity-assertion-authz-grant §7.2). It names the
	// profile only, never the trusted issuers.
	AuthorizationGrantProfiles []string `json:"authorization_grant_profiles_supported,omitempty"`
	// DPoPAlgorithms are the accepted DPoP proof algorithms (RFC 9449 §5.1).
	DPoPAlgorithms []string `json:"dpop_signing_alg_values_supported,omitempty"`
	// AuthorizationResponseIss advertises the iss parameter in every
	// authorization response (RFC 9207 §3).
	AuthorizationResponseIss bool `json:"authorization_response_iss_parameter_supported"`
	// RequestURIParameter is always false: Dex rejects request_uri with
	// request_uri_not_supported. Omitting it would mean true (OIDC
	// Discovery 1.0 §3).
	RequestURIParameter bool `json:"request_uri_parameter_supported"`
	// ClientIDMetadataDocument advertises Client ID Metadata Documents
	// (draft-ietf-oauth-client-id-metadata-document-03 §5).
	ClientIDMetadataDocument bool `json:"client_id_metadata_document_supported,omitempty"`
	// AuthorizationDetailsTypes are the RFC 9396 authorization details
	// types the registered resources accept (RFC 9396 §10), read per
	// request; absent when no resource accepts any.
	AuthorizationDetailsTypes []string `json:"authorization_details_types_supported,omitempty"`
	// ACRValues are the authentication context classes acr_values may
	// request (OIDC Discovery 1.0 §3); absent when none are configured.
	ACRValues []string `json:"acr_values_supported,omitempty"`
}

// Keys serves the JSON Web Key Set.
func (h *Handler) Keys(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	// Read the rotation time before the keys. A rotation in between then
	// shortens the cache time instead of extending it for the old keys.
	maxAge := h.keysMaxAge(ctx)

	// TODO(ericchiang): Cache this.
	keys, err := h.Signer.ValidationKeys(ctx)
	if err != nil {
		h.Logger.ErrorContext(ctx, "failed to get keys", "err", err)
		h.renderError(r, w, http.StatusInternalServerError, "Internal server error.")
		return
	}

	if len(keys) == 0 {
		h.Logger.ErrorContext(ctx, "no public keys found.")
		h.renderError(r, w, http.StatusInternalServerError, "Internal server error.")
		return
	}

	jwks := jose.JSONWebKeySet{
		Keys: make([]jose.JSONWebKey, len(keys)),
	}
	for i, key := range keys {
		jwks.Keys[i] = *key
	}

	data, err := json.MarshalIndent(jwks, "", "  ")
	if err != nil {
		h.Logger.ErrorContext(ctx, "failed to marshal discovery data", "err", err)
		h.renderError(r, w, http.StatusInternalServerError, "Internal server error.")
		return
	}

	w.Header().Set("Cache-Control", fmt.Sprintf("max-age=%d, must-revalidate", int(maxAge.Seconds())))
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Write(data)
}

// keysMaxAge returns how long clients may cache the key set: until the next
// key rotation, between two and ten minutes. Signers that cannot tell when
// their keys rotate, such as Vault, get ten minutes.
func (h *Handler) keysMaxAge(ctx context.Context) time.Duration {
	const maxKeysMaxAge = time.Minute * 10

	rs, ok := h.Signer.(signer.RotationScheduler)
	if !ok {
		return maxKeysMaxAge
	}
	nextRotation, err := rs.NextRotation(ctx)
	if err != nil {
		h.Logger.ErrorContext(ctx, "failed to get next key rotation", "err", err)
		return maxKeysMaxAge
	}

	now := time.Now()
	if h.Now != nil {
		now = h.Now()
	}
	maxAge := nextRotation.Sub(now)
	if maxAge < (time.Minute * 2) {
		maxAge = time.Minute * 2
	}
	// The local signer can also rotate out of schedule, when its configured
	// algorithm changes on restart, so never cache longer than for signers
	// that cannot report a rotation time.
	if maxAge > maxKeysMaxAge {
		maxAge = maxKeysMaxAge
	}
	return maxAge
}

// serveDocument serves the discovery document.
func (h *Handler) serveDocument(w http.ResponseWriter, r *http.Request) {
	data, err := h.document(r.Context())
	if err != nil {
		h.Logger.ErrorContext(r.Context(), "failed to build discovery document", "err", err)
		h.renderError(r, w, http.StatusInternalServerError, "Internal server error.")
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Write(data)
}

// document returns the marshaled discovery document, from the cache when it
// has been built successfully before. It fails rather than advertise the RS256
// fallback when the signing algorithm cannot be determined, so clients do not
// cache a wrong algorithm on their side.
func (h *Handler) document(ctx context.Context) ([]byte, error) {
	data, base := h.doc.Load(), h.base.Load()
	if data == nil || base == nil {
		doc, err := h.construct(ctx)
		if err != nil {
			return nil, fmt.Errorf("get signing algorithm: %v", err)
		}
		b, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("marshal discovery document: %v", err)
		}
		h.base.Store(&doc)
		h.doc.Store(&b)
		data, base = &b, &doc
	}
	types := h.detailTypes(ctx)
	if len(types) == 0 {
		return *data, nil
	}
	doc := *base
	doc.AuthorizationDetailsTypes = types
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal discovery document: %v", err)
	}
	return b, nil
}

// detailTypes lists the authorization details types of the registered
// resources, from a cache refreshed at most every detailTypesTTL. A storage
// failure omits them, and is cached like a result: discovery stays
// available and advertises nothing it cannot confirm.
func (h *Handler) detailTypes(ctx context.Context) []string {
	if h.Storage == nil {
		return nil
	}
	now := time.Now()
	if h.Now != nil {
		now = h.Now()
	}
	h.typesMu.Lock()
	defer h.typesMu.Unlock()
	if now.Before(h.typesExpires) {
		return h.types
	}
	h.types, h.typesExpires = h.readDetailTypes(ctx), now.Add(detailTypesTTL)
	return h.types
}

// readDetailTypes reads the authorization details types from storage.
func (h *Handler) readDetailTypes(ctx context.Context) []string {
	all, err := h.Storage.ListResources(ctx)
	if err != nil {
		h.Logger.ErrorContext(ctx, "failed to list resources for discovery", "err", err)
		return nil
	}
	var types []string
	for _, r := range all {
		for _, t := range r.AuthorizationDetailTypes {
			if !slices.Contains(types, t.Type) {
				types = append(types, t.Type)
			}
		}
	}
	sort.Strings(types)
	return types
}

// Construct builds the discovery document from the current configuration. If
// the signing algorithm cannot be determined, the document advertises RS256.
func (h *Handler) Construct(ctx context.Context) Document {
	d, err := h.construct(ctx)
	if err != nil {
		h.Logger.ErrorContext(ctx, "failed to get signing algorithm", "err", err)
	}
	return d
}

// construct builds the discovery document. The returned error reports a failed
// signing algorithm lookup, in which case the document advertises RS256.
// clientAuthMethods are the client authentication methods the shared
// authenticator implements.
var clientAuthMethods = []string{storage.AuthMethodClientSecretBasic, storage.AuthMethodClientSecretPost, storage.AuthMethodPrivateKeyJWT}

// tokenAuthMethods are those of the token endpoint, where public clients
// (registered, or by metadata document) authenticate with "none" (RFC 7591
// §2). It is listed last so that clients picking the first supported method
// still authenticate when they hold credentials. Anthropic documents that
// Claude uses a metadata document only when "none" is advertised.
var tokenAuthMethods = append(slices.Clone(clientAuthMethods), storage.AuthMethodNone)

func (h *Handler) construct(ctx context.Context) (Document, error) {
	d := Document{
		Issuer:         h.IssuerURL.String(),
		Auth:           h.IssuerURL.AbsURL("/auth"),
		Token:          h.IssuerURL.AbsURL("/token"),
		Keys:           h.IssuerURL.AbsURL("/keys"),
		UserInfo:       h.IssuerURL.AbsURL("/userinfo"),
		DeviceEndpoint: h.IssuerURL.AbsURL("/device/code"),
		Introspect:     h.IssuerURL.AbsURL("/token/introspect"),
		Subjects:       []string{"public"},

		AuthorizationResponseIss: true,
		ClientIDMetadataDocument: h.ClientMetadataEnabled,

		IDTokenAlgs:       []string{string(jose.RS256)},
		CodeChallengeAlgs: h.PKCEMethods,
		Scopes:            []string{"openid", "email", "groups", "profile", "offline_access"},
		AuthMethods:       tokenAuthMethods,
		AuthSigningAlgs:   storage.ClientAuthSigningAlgorithms,
		// RFC 8414 §2: the introspection endpoint authenticates its callers
		// with the same shared methods as the token endpoint.
		IntrospectionAuthMethods: clientAuthMethods,
		IntrospectionAuthAlgs:    storage.ClientAuthSigningAlgorithms,
		Claims: []string{
			"iss", "sub", "aud", "iat", "exp", "email", "email_verified",
			"locale", "name", "preferred_username", "at_hash", "groups",
			"federated_claims",
		},
		ACRValues: h.ACRValues,
	}
	if len(h.ACRValues) > 0 {
		d.Claims = append(d.Claims, "auth_time", "acr", "amr")
	}

	// Determine signing algorithm from signer.
	signingAlg, err := h.Signer.Algorithm(ctx)
	if err == nil {
		d.IDTokenAlgs = []string{string(signingAlg)}
	}

	for responseType := range h.ResponseTypes {
		d.ResponseTypes = append(d.ResponseTypes, responseType)
	}
	sort.Strings(d.ResponseTypes)

	d.GrantTypes = h.GrantTypes
	// RFC 8628 §4: the device authorization endpoint exists only with its grant.
	if !slices.Contains(h.GrantTypes, oauth2.GrantTypeDeviceCode) {
		d.DeviceEndpoint = ""
	}

	if h.SessionsEnabled {
		d.EndSession = h.IssuerURL.AbsURL("/logout")
		d.BackchannelLogout = true
		// Dex always puts a sid in its logout tokens, so clients never need to set
		// backchannel_logout_session_required to get one.
		d.BackchannelLogoutSession = true
		d.Claims = append(d.Claims, "sid")
	}

	if h.IDJAGEnabled {
		d.IdentityChainingTokenTypes = []string{oauth2.TokenTypeIDJAG}
	}
	if h.IDJAGAccepted {
		d.AuthorizationGrantProfiles = append(d.AuthorizationGrantProfiles, "urn:ietf:params:oauth:grant-profile:id-jag")
	}
	if h.WAGAccepted {
		d.AuthorizationGrantProfiles = append(d.AuthorizationGrantProfiles, "urn:ietf:params:oauth:grant-profile:wag")
	}
	if h.DPoP != nil {
		d.DPoPAlgorithms = h.DPoP.SupportedAlgorithms()
	}

	return d, err
}
