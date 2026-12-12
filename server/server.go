package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gorilla/mux"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/dexidp/dex/pkg/featureflags"
	"github.com/dexidp/dex/pkg/httpclient"
	"github.com/dexidp/dex/server/assertion"
	"github.com/dexidp/dex/server/audit"
	"github.com/dexidp/dex/server/authctx"
	"github.com/dexidp/dex/server/authflow"
	"github.com/dexidp/dex/server/backchannel"
	"github.com/dexidp/dex/server/cimd"
	"github.com/dexidp/dex/server/clientauth"
	"github.com/dexidp/dex/server/clientlookup"
	"github.com/dexidp/dex/server/connectors"
	"github.com/dexidp/dex/server/consent"
	"github.com/dexidp/dex/server/device"
	"github.com/dexidp/dex/server/discovery"
	"github.com/dexidp/dex/server/dpop"
	"github.com/dexidp/dex/server/grants"
	"github.com/dexidp/dex/server/home"
	"github.com/dexidp/dex/server/introspection"
	"github.com/dexidp/dex/server/lifecycle"
	"github.com/dexidp/dex/server/logout"
	"github.com/dexidp/dex/server/mfa"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/replay"
	"github.com/dexidp/dex/server/router"
	"github.com/dexidp/dex/server/session"
	"github.com/dexidp/dex/server/templates"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/server/userinfo"
	"github.com/dexidp/dex/storage"
)

// Server is the top level object.
type Server struct {
	issuerURL oauth2.IssuerURL

	// dpop verifies DPoP proofs (RFC 9449); nil when DPoP is disabled.
	dpop *dpop.Verifier
	// authContext decides authentication freshness and assurance; nil
	// when not configured.
	authContext *authctx.Policy

	// In-memory cache of opened connectors.
	connectors *connectors.Cache

	storage storage.Storage

	mux http.Handler

	templates *templates.Templates

	logger *slog.Logger

	// issuer turns an Authorization into a TokenSet.
	issuer *tokens.Issuer

	// sessions owns the session cookie, SSO and auth-session CRUD. Built before the
	// issuer because the issuer reads it to resolve the "sid" claim.
	sessions *session.Manager

	// discovery is built once from config and shared by the mounted HTTP handler
	// and the gRPC API's Discovery accessor.
	discovery *discovery.Handler

	// backchannel notifies relying parties that a session ended. Shared with the
	// gRPC API, which ends sessions too.
	backchannel *backchannel.Notifier

	// replay is the replica-safe replay guard shared by the assertion and
	// proof profiles. It is backed by the configured storage.
	replay *replay.Guard
	// assertions is the trust store for external assertions, nil when none
	// is configured.
	assertions *assertion.Store

	// audit records authorization decisions. Shared with the gRPC API.
	audit *audit.Emitter
}

// Connectors is the server's connector cache. The gRPC API needs it to
// invalidate the cache on connector CRUD.
func (s *Server) Connectors() *connectors.Cache { return s.connectors }

// Discovery is the handler that builds the OIDC discovery document. The gRPC
// API serves the same handler that is mounted for HTTP, so both return an
// identical document.
func (s *Server) Discovery() *discovery.Handler { return s.discovery }

// Backchannel notifies a session's relying parties that it has ended. The gRPC
// API terminates sessions as well, and an RP cannot tell — and has no reason to
// care — whether a session ended by logout or by an operator's hand.
func (s *Server) Backchannel() *backchannel.Notifier { return s.backchannel }

// Assertions is the assertion trust store, nil when none is configured. The
// gRPC API checks authorization controls against it.
func (s *Server) Assertions() *assertion.Store { return s.assertions }

// Audit is the server's audit emitter. The gRPC API records its changes with
// it too.
func (s *Server) Audit() *audit.Emitter { return s.audit }

// Replay is the server's replay guard.
func (s *Server) Replay() *replay.Guard { return s.replay }

// NewServer constructs a server from the provided config.
func NewServer(ctx context.Context, c Config) (*Server, error) {
	return newServer(ctx, c)
}

func newServer(ctx context.Context, c Config) (*Server, error) {
	rc, err := normalizeConfig(&c)
	if err != nil {
		return nil, err
	}

	s := &Server{
		issuerURL: rc.issuerURL,
		storage:   newKeyCacher(c.Storage, rc.now),
		templates: rc.templates,
		logger:    c.Logger,
	}
	s.sessions = &session.Manager{
		Storage:   s.storage,
		Config:    c.SessionConfig,
		Now:       rc.now,
		Logger:    s.logger,
		IssuerURL: s.issuerURL,
	}
	s.issuer = tokens.NewIssuer(s.storage, c.Signer, s.issuerURL.URL, rc.idTokensValidFor, rc.now, s.logger)
	if c.IDJAG != nil {
		// Clients with a legacy ID-JAG policy keep typed access tokens
		// (dex-access+jwt), which are refused wherever an ID token is
		// required. The ID-JAG exchange itself accepts only tokens typed as
		// ID tokens, so clients with a stored policy, like every other
		// client, keep the untyped format.
		s.issuer.TypedAccessTokenClients = make(map[string]bool, len(c.IDJAG.Policies))
		for clientID := range c.IDJAG.Policies {
			s.issuer.TypedAccessTokenClients[clientID] = true
		}
	}
	s.audit = audit.New(s.logger, registerer(c.PrometheusRegistry), c.AuditPolicyRevision)
	s.replay = replay.New(s.storage, s.logger, registerer(c.PrometheusRegistry), rc.now)
	if s.dpop, err = dpopVerifier(c, s.issuerURL.String(), s.replay, rc.now); err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}
	if err := c.AuthenticationContext.Validate(slices.Sorted(maps.Keys(c.MFAProviders))); err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}
	s.authContext = authctx.New(c.AuthenticationContext)
	if c.AssertionTrust != nil {
		specs := c.AssertionProfiles
		if specs == nil {
			specs = []assertion.ProfileSpec{assertion.IDJAGSpec, assertion.WAGSpec}
		}
		if s.assertions, err = assertion.NewStore(ctx, *c.AssertionTrust, specs, s.replay, rc.now, assertion.WithLogger(s.logger)); err != nil {
			return nil, fmt.Errorf("server: %w", err)
		}
	}
	s.connectors = connectors.NewCache(s.storage, connectors.Resolver(s.storage, s.logger, ConnectorsConfig))
	s.backchannel = &backchannel.Notifier{
		Storage:   s.storage,
		Signer:    c.Signer,
		IssuerURL: s.issuerURL,
		Logger:    s.logger,
		Now:       rc.now,
	}
	// Build the discovery handler once from config; both the mounted HTTP route
	// and the gRPC API (via Discovery) serve this same handler.
	s.discovery = &discovery.Handler{
		IssuerURL:       s.issuerURL,
		Templates:       s.templates,
		Signer:          c.Signer,
		Logger:          s.logger,
		Now:             rc.now,
		ResponseTypes:   rc.responseTypes,
		GrantTypes:      rc.grantTypes,
		PKCEMethods:     c.PKCE.CodeChallengeMethodsSupported,
		SessionsEnabled: c.SessionConfig != nil,
		IDJAGEnabled:    c.IDJAG != nil,
		IDJAGAccepted:   slices.Contains(rc.grantTypes, oauth2.GrantTypeJWTBearer) && assertionAcceptance(&c, assertion.ProfileIDJAG),
		WAGAccepted:     slices.Contains(rc.grantTypes, oauth2.GrantTypeJWTBearer) && assertionAcceptance(&c, assertion.ProfileWAG),
		DPoP:            s.dpop,

		ClientMetadataEnabled: c.ClientMetadata != nil,
		Storage:               c.Storage,
		ACRValues:             s.authContext.ACRValues(),
	}

	if err := s.openConnectors(ctx, c); err != nil {
		return nil, err
	}

	if featureflags.SessionsEnabled.Enabled() {
		s.logger.InfoContext(ctx, "sessions feature flag is enabled")
	}

	r := mux.NewRouter().SkipClean(true).UseEncodedPath()
	r.NotFoundHandler = http.NotFoundHandler()
	s.mount(router.New(router.Config{
		Router:       r,
		IssuerPath:   s.issuerURL.Path,
		Headers:      c.Headers,
		RealIPHeader: c.RealIPHeader,
		Instrument:   instrumentHandler(c.PrometheusRegistry),
		RealIP:       router.ParseRealIP(c.RealIPHeader, c.TrustedRealIPCIDRs),
		CORSOrigins:  c.AllowedOrigins,
		CORSHeaders:  corsHeaders(c.AllowedHeaders, s.dpop != nil),
	}), c, rc)
	s.mux = r

	c.Signer.Start(ctx)
	s.startGarbageCollection(ctx, value(c.GCFrequency, 5*time.Minute), rc.now)

	return s, nil
}

// openConnectors opens every connector in storage into the cache. Nothing is
// served without at least one, so an empty set is an error unless the connectors
// API can add one later; so is a single failure, unless the server is configured
// to start on a subset. When it is, every connector failing is still an error,
// unless the connectors API can fix them later.
func (s *Server) openConnectors(ctx context.Context, c Config) error {
	// This list includes the static connectors defined in the ConfigMap and
	// dynamic connectors retrieved from the storage.
	storageConnectors, err := c.Storage.ListConnectors(ctx)
	if err != nil {
		return fmt.Errorf("server: failed to list connector objects from storage: %v", err)
	}

	if len(storageConnectors) == 0 && s.connectors.Len() == 0 {
		if !featureflags.APIConnectorsCRUD.Enabled() {
			return errors.New("server: no connectors specified")
		}

		s.logger.Warn("server: no connectors specified, waiting for the connectors API to add one")

		return nil
	}

	var failedCount int
	for _, conn := range storageConnectors {
		if _, err := s.connectors.Open(conn); err != nil {
			failedCount++
			if c.ContinueOnConnectorFailure {
				s.logger.Error("server: Failed to open connector", "id", conn.ID, "err", err)
				continue
			}
			return fmt.Errorf("server: Failed to open connector %s: %v", conn.ID, err)
		}
	}

	if c.ContinueOnConnectorFailure && failedCount == len(storageConnectors) {
		if !featureflags.APIConnectorsCRUD.Enabled() {
			return fmt.Errorf("server: failed to open all connectors (%d/%d)", failedCount, len(storageConnectors))
		}

		s.logger.Warn("server: failed to open all connectors, fix them through the connectors API", "failed", failedCount)
	}

	return nil
}

// instrumentHandler returns the per-route metrics wrapper the mux applies. With
// no registry it is the identity wrapper, so metrics stay opt-in.
func instrumentHandler(registry *prometheus.Registry) func(string, http.Handler) http.HandlerFunc {
	if registry == nil {
		return func(_ string, handler http.Handler) http.HandlerFunc { return handler.ServeHTTP }
	}

	requestCounter := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "http_requests_total",
		Help: "Count of all HTTP requests.",
	}, []string{"code", "method", "handler"})

	durationHist := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "request_duration_seconds",
		Help:    "A histogram of latencies for requests.",
		Buckets: []float64{.25, .5, 1, 2.5, 5, 10},
	}, []string{"code", "method", "handler"})

	sizeHist := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "response_size_bytes",
		Help:    "A histogram of response sizes for requests.",
		Buckets: []float64{200, 500, 900, 1500},
	}, []string{"code", "method", "handler"})

	registry.MustRegister(requestCounter, durationHist, sizeHist)

	return func(handlerName string, handler http.Handler) http.HandlerFunc {
		return promhttp.InstrumentHandlerDuration(durationHist.MustCurryWith(prometheus.Labels{"handler": handlerName}),
			promhttp.InstrumentHandlerCounter(requestCounter.MustCurryWith(prometheus.Labels{"handler": handlerName}),
				promhttp.InstrumentHandlerResponseSize(sizeHist.MustCurryWith(prometheus.Labels{"handler": handlerName}), handler),
			),
		)
	}
}

// registerer avoids passing a typed nil registry as a non-nil interface.
func registerer(r *prometheus.Registry) prometheus.Registerer {
	if r == nil {
		return nil
	}
	return r
}

// idJAGMetrics registers the ID-JAG counters only when ID-JAG is enabled, so a
// server without it exports no metrics that never move.
func idJAGMetrics(c Config) *grants.IDJAGMetrics {
	if c.IDJAG == nil || c.PrometheusRegistry == nil {
		return nil
	}
	return grants.NewIDJAGMetrics(c.PrometheusRegistry)
}

// mount wires every domain onto routes. Self-contained domains mount their own
// routes through the router.Mux abstraction; this is the only place they are
// wired in.
func (s *Server) mount(routes router.Mux, c Config, rc resolvedConfig) {
	// sessions is shared infrastructure (session cookie, SSO, auth-session CRUD)
	// referenced by the flow steps mounted below. The steps themselves hold no
	// reference to one another; the /auth dispatcher decides MFA and consent from
	// persisted state and config, so mfa and consent are mounted inline like the
	// rest.
	sessions := s.sessions

	// One client authenticator for every endpoint: the token endpoint,
	// introspection and the device flow verify credentials, including
	// private_key_jwt assertions and their replay state, the same way.
	// One client lookup for every endpoint: registered clients, and with
	// ClientMetadata clients resolved from Client ID Metadata Documents.
	clients := &clientlookup.Lookup{Storage: s.storage}
	clientAuth := &clientauth.Authenticator{
		Storage: s.storage,
		Logger:  s.logger,
		Clients: clients,
		Issuer:  s.issuerURL.String(),
		Keys:    &clientauth.KeyResolver{Logger: s.logger, Now: rc.now, HTTPClient: c.ClientKeysHTTPClient},
		Replay:  s.replay,
		Now:     rc.now,
	}
	if m := c.ClientMetadata; m != nil {
		if m.Issuer == "" {
			m.Issuer = s.issuerURL.String()
		}
		if m.Logger == nil {
			m.Logger = s.logger
		}
		if m.HTTPClient == nil {
			m.HTTPClient = cimd.NewHTTPClient(httpclient.RestrictedOptions{})
		}
		// CIMD draft-03 §10.1: a client ID must not name a server Dex
		// trusts: a resource (looked up on each resolution, as resources
		// live in storage), a trusted assertion issuer, an ID-JAG audience.
		m.ReservedIdentifiers = append(m.ReservedIdentifiers, trustedServerIDs(c)...)
		if m.Reserved == nil {
			m.Reserved = func(ctx context.Context, clientID string) (bool, error) {
				_, err := s.storage.GetResource(ctx, clientID)
				if errors.Is(err, storage.ErrNotFound) {
					return false, nil
				}
				return err == nil, err
			}
		}
		clients.Metadata = m
		// CIMD draft-03 §6.1: a document that now names another client
		// invalidates what was issued to the client ID. The revocation is an
		// authorization control, so it holds on every replica.
		clients.OnIdentityMismatch = func(ctx context.Context, clientID string) {
			revokeMismatchedClient(ctx, s.storage, s.logger, rc.now, clientID)
		}
		// Key URLs in metadata documents are as untrusted as the documents
		// (CIMD draft-03 §10.7): fetch them with the same restricted client.
		clientAuth.MetadataKeys = &clientauth.KeyResolver{
			Logger: s.logger, Now: rc.now, HTTPClient: m.HTTPClient,
			MaxConcurrentFetches: cimd.DefaultMaxConcurrentFetches,
		}
	}

	// One authorization-control checker for every issuance path and
	// introspection: a control committed to storage is observed by the next
	// check on every replica.
	lc := &lifecycle.Checker{Storage: s.storage, Logger: s.logger, Now: rc.now}

	for _, h := range []router.Handler{
		s.discovery,
		&grants.Handler{
			DeviceCallback:      s.issuerURL.AbsPath(oauth2.DeviceCallbackURI),
			Lifecycle:           lc,
			ClientAuth:          clientAuth,
			Audit:               s.audit,
			Issuer:              s.issuer,
			Storage:             s.storage,
			Connectors:          s.connectors,
			Now:                 rc.now,
			Logger:              s.logger,
			PasswordConnector:   c.PasswordConnector,
			RefreshPolicy:       c.RefreshTokenPolicy,
			Sessions:            sessions,
			SessionsEnabled:     c.SessionConfig != nil,
			SupportedGrantTypes: rc.grantTypes,
			IDJAG:               c.IDJAG,
			IDJAGMetrics:        idJAGMetrics(c),
			Replay:              s.replay,
			Assertions:          s.assertions,
			DPoP:                s.dpop,
			TokenURL:            s.issuerURL.AbsURL("/token"),
		},
		&userinfo.Handler{
			Lifecycle: lc,
			Issuer:    s.issuerURL.String(),
			Signer:    c.Signer,
			Logger:    s.logger,
			DPoP:      s.dpop,
			URL:       s.issuerURL.AbsURL("/userinfo"),
		},
		&introspection.Handler{
			Clients:       clients,
			ClientAuth:    clientAuth,
			Audit:         s.audit,
			Issuer:        s.issuerURL.String(),
			Signer:        c.Signer,
			Storage:       s.storage,
			Logger:        s.logger,
			RefreshPolicy: c.RefreshTokenPolicy,
			Sessions:      sessions,
			Lifecycle:     lc,
			Now:           rc.now,
		},
		&device.Handler{
			SessionsEnabled:  sessions.Enabled(),
			GrantEnabled:     slices.Contains(rc.grantTypes, oauth2.GrantTypeDeviceCode),
			Clients:          clients,
			ClientAuth:       clientAuth,
			Audit:            s.audit,
			IssuerURL:        s.issuerURL,
			Storage:          s.storage,
			Templates:        s.templates,
			Now:              rc.now,
			RequestsValidFor: rc.deviceRequestsValidFor,
			Logger:           s.logger,
		},
		&home.Handler{
			IssuerURL: s.issuerURL,
			Storage:   s.storage,
			Templates: s.templates,
			Logger:    s.logger,
			Sessions:  sessions,
		},
		&authflow.Handler{
			DPoPDisabled:           s.dpop == nil,
			Clients:                clients,
			Lifecycle:              lc,
			Audit:                  s.audit,
			IssuerURL:              s.issuerURL,
			Connectors:             s.connectors,
			Storage:                s.storage,
			Templates:              s.templates,
			Signer:                 c.Signer,
			Now:                    rc.now,
			Logger:                 s.logger,
			AlwaysShowLogin:        c.AlwaysShowLoginScreen,
			SupportedResponseTypes: rc.responseTypes,
			PKCE:                   c.PKCE,
			AuthRequestsValidFor:   rc.authRequestsValidFor,
			Sessions:               sessions,
			Issuer:                 s.issuer,
			MFAEnabled:             len(c.MFAProviders) > 0,
			DefaultMFAChain:        c.DefaultMFAChain,
			SkipApproval:           c.SkipApprovalScreen,
			AuthContext:            s.authContext,
		},
		&mfa.Handler{
			Clients:         clients,
			Storage:         s.storage,
			Templates:       s.templates,
			Logger:          s.logger,
			IssuerURL:       s.issuerURL,
			MFAProviders:    c.MFAProviders,
			DefaultMFAChain: c.DefaultMFAChain,
			Now:             rc.now,
			Connectors:      s.connectors,
			AuthContext:     s.authContext,
		},
		&consent.Handler{
			Clients:      clients,
			Audit:        s.audit,
			Storage:      s.storage,
			Templates:    s.templates,
			Logger:       s.logger,
			IssuerURL:    s.issuerURL,
			Sessions:     sessions,
			SkipApproval: c.SkipApprovalScreen,
		},
		&logout.Handler{
			Audit:       s.audit,
			Storage:     s.storage,
			Clients:     clients,
			Templates:   s.templates,
			Logger:      s.logger,
			Sessions:    sessions,
			Connectors:  s.connectors,
			Issuer:      s.issuer,
			Signer:      c.Signer,
			IssuerURL:   s.issuerURL,
			Now:         rc.now,
			Backchannel: s.backchannel,
		},
	} {
		h.Mount(routes)
	}

	routes.Handle("/healthz", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !c.HealthChecker.IsHealthy() {
			s.renderError(r, w, http.StatusInternalServerError, "Health check failed.")
			return
		}
		fmt.Fprintf(w, "Health check passed")
	}))

	routes.HandlePrefix("/static", rc.static)
	routes.HandlePrefix("/theme", rc.theme)
	routes.HandleFunc("/robots.txt", rc.robots)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

// newKeyCacher returns a storage which caches keys so long as the next
func newKeyCacher(s storage.Storage, now func() time.Time) storage.Storage {
	if now == nil {
		now = time.Now
	}
	return &keyCacher{Storage: s, now: now}
}

type keyCacher struct {
	storage.Storage

	now  func() time.Time
	keys atomic.Value // Always holds nil or type *storage.Keys.
}

func (k *keyCacher) GetKeys(ctx context.Context) (storage.Keys, error) {
	keys, ok := k.keys.Load().(*storage.Keys)
	if ok && keys != nil && k.now().Before(keys.NextRotation) {
		return *keys, nil
	}

	storageKeys, err := k.Storage.GetKeys(ctx)
	if err != nil {
		return storageKeys, err
	}

	if k.now().Before(storageKeys.NextRotation) {
		k.keys.Store(&storageKeys)
	}
	return storageKeys, nil
}

func (s *Server) startGarbageCollection(ctx context.Context, frequency time.Duration, now func() time.Time) {
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(frequency):
				if r, err := s.storage.GarbageCollect(ctx, now()); err != nil {
					s.logger.ErrorContext(ctx, "garbage collection failed", "err", err)
				} else if !r.IsEmpty() {
					s.logger.InfoContext(ctx, "garbage collection run, delete auth",
						"requests", r.AuthRequests, "auth_codes", r.AuthCodes,
						"device_requests", r.DeviceRequests, "device_tokens", r.DeviceTokens,
						"auth_sessions", r.AuthSessions, "replay_entries", r.ReplayEntries)
				}
			}
		}
	}()
}

// renderError renders a user-facing error page for the non-flow endpoints the
// server still serves directly (e.g. /healthz).
func (s *Server) renderError(r *http.Request, w http.ResponseWriter, status int, description string) {
	templates.RenderError(s.templates, s.logger, r, w, status, description)
}

// trustedServerIDs are the identifiers of servers configured as trusted that a
// Client ID Metadata Document URL must not equal (CIMD draft-03 §10.1): the
// issuers of trusted assertions and the authorization servers ID-JAGs are
// issued for.
func trustedServerIDs(c Config) []string {
	var ids []string
	if c.AssertionTrust != nil {
		for _, iss := range c.AssertionTrust.Issuers {
			ids = append(ids, iss.Issuer)
		}
	}
	if c.IDJAG != nil {
		ids = append(ids, c.IDJAG.KnownAudiences...)
		for _, p := range c.IDJAG.Policies {
			ids = append(ids, p.AllowedAudiences...)
		}
	}
	return ids
}

// revokeMismatchedClient retires everything issued to a metadata client whose
// document now names another client. Every replica does so on the first
// mismatch it sees, whether or not it knew the valid document: replicas share
// no document cache. Only a client that was issued grants has a control
// (lifecycle.RecordIssued at code issuance), so a mismatching document of a
// client that never got anything writes nothing; a client revoked within the
// last minute is not written again.
func revokeMismatchedClient(ctx context.Context, st storage.Storage, logger *slog.Logger, now func() time.Time, clientID string) {
	target := storage.AuthorizationTarget{Scope: storage.ControlClient, ClientID: clientID}
	ctl, err := st.GetAuthorizationControl(ctx, target.ID())
	switch {
	case errors.Is(err, storage.ErrNotFound):
		return // nothing was issued to it
	case err != nil:
		logger.ErrorContext(ctx, "failed to read the control of a client whose metadata names another client", "client_id", clientID, "err", err)
		return
	case now().Sub(ctl.RevokedBefore) < time.Minute:
		return
	}
	lc := &lifecycle.Checker{Storage: st, Logger: logger, Now: now}
	if _, err := lc.Apply(context.WithoutCancel(ctx), target, lifecycle.Revoke, "client metadata identity mismatch"); err != nil {
		logger.ErrorContext(ctx, "failed to revoke a client whose metadata names another client", "client_id", clientID, "err", err)
		return
	}
	logger.WarnContext(ctx, "client metadata names another client: outstanding grants revoked", "client_id", clientID)
}

// corsHeaders adds the DPoP request header (RFC 9449 §4.1) to the allowed
// CORS headers, so that browser clients can send proofs.
func corsHeaders(allowed []string, dpopEnabled bool) []string {
	if !dpopEnabled || slices.ContainsFunc(allowed, func(h string) bool { return strings.EqualFold(h, dpop.HeaderName) }) {
		return allowed
	}
	return append(slices.Clone(allowed), dpop.HeaderName)
}
