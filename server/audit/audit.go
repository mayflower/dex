// Package audit emits Dex's authorization audit events and their metrics.
//
// An event records one authentication or authorization decision, issuance,
// consent change, administrative change or revocation. Events are written as
// structured log records (message "audit", all fields in the "audit" group)
// through Dex's configured logger, so the deployment's log collector delivers
// and retains them. They are not a transactional or tamper-proof ledger: see
// docs/agent-identity/audit.md for delivery and failure semantics.
//
// Event fields are typed. There is no free-form attribute map, so a caller
// cannot attach a token, secret, assertion or authentication header. Values
// that may originate from a caller are bounded and stripped of control
// characters before they are written.
package audit

import (
	"context"
	"log/slog"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/dexidp/dex/server/reqctx"
)

// Operation is the kind of decision an event records.
type Operation string

// Operations recorded by the existing Dex paths. Later features add their own.
const (
	OpLogin      Operation = "login"      // a connector verified (or rejected) an end user
	OpConsent    Operation = "consent"    // the end user approved or denied a client's request
	OpAuthorize  Operation = "authorize"  // the authorization endpoint issued a code or tokens
	OpToken      Operation = "token"      // the token endpoint decided a grant
	OpIntrospect Operation = "introspect" // the introspection endpoint decided a caller's request
	OpLogout     Operation = "logout"     // an end user's session was terminated through logout
	OpAdmin      Operation = "admin"      // the gRPC API changed configuration, sessions or grants
	// OpDeviceAuthorization: the device authorization endpoint decided a
	// client's request for a device code (RFC 8628 §3.1).
	OpDeviceAuthorization Operation = "device_authorization"
)

// Outcome is the result of the decision.
type Outcome string

// Outcomes.
const (
	Success Outcome = "success"
	Failure Outcome = "failure"
)

// Reason codes used by the existing paths besides OAuth 2.0 error codes.
const (
	ReasonOK                  = "ok"
	ReasonInvalidCredentials  = "invalid_credentials"
	ReasonConnectorError      = "connector_error"
	ReasonNotInRequiredGroups = "not_in_required_groups"
	ReasonAccessDenied        = "access_denied"
	ReasonServerError         = "server_error"
	ReasonNotFound            = "not_found"
	ReasonAlreadyExists       = "already_exists"
	ReasonOther               = "other"
	ReasonWriteFailed         = "write_failed"
	// ReasonUnmetAuthentication: the login cannot meet the request's
	// max_age or acr_values (RFC 9470 step-up).
	ReasonUnmetAuthentication = "unmet_authentication_requirements"
)

// Client is the client the decision applies to. Only the token and
// introspection endpoints authenticate clients; elsewhere the client is
// identified by a registered client_id and Authenticated is false.
type Client struct {
	ID            string
	Authenticated bool
	// Method is the authentication method (client_secret_basic,
	// client_secret_post, private_key_jwt, none).
	Method string
	// Source is set for a client that is not registered in Dex:
	// "metadata_document" for a Client ID Metadata Document client.
	Source string
}

// Principal is the verified end user (or workload) the decision is about. It
// must come from a connector, a stored grant or a verified token, never from
// an unverified request claim.
type Principal struct {
	Subject   string
	Connector string
}

// Event is one audit record. Absent identities are omitted from the record,
// which leaves room for future clientless workloads.
type Event struct {
	Operation Operation
	// Action narrows the operation using a bounded, server-defined value: the
	// grant type, consent decision, response type or gRPC method.
	Action  string
	Outcome Outcome
	// Reason is a stable code: ReasonOK on success, an OAuth 2.0 error code or
	// one of the Reason constants on failure.
	Reason string

	// Client is the authenticated or identified client. Nil when no client
	// was verified.
	Client *Client
	// Principal is the verified subject. Nil when none was established.
	Principal *Principal
	// Actor is the verified party acting on the principal's behalf when it is
	// neither the principal nor the client, such as an mTLS-authenticated
	// gRPC caller, or the agent of a delegated token exchange.
	Actor string
	// Delegation is the delegation reference a delegated token exchange
	// rests on.
	Delegation string
	// AttemptedClientID is the unverified client_id a failed request named.
	// It is recorded separately from Client so it can never be mistaken for an
	// authenticated identity.
	AttemptedClientID string

	// RequestedScopes and GrantedScopes keep requested and granted authority
	// apart.
	RequestedScopes []string
	GrantedScopes   []string
	// RequestedDetailTypes and GrantedDetailTypes are the types of the
	// requested and granted RFC 9396 authorization details. Their object
	// identifiers and actions are never recorded: they may name task or
	// business data.
	RequestedDetailTypes []string
	GrantedDetailTypes   []string
	// RequestedACR are the acr_values a request required and ACR the
	// authentication context class the login established
	// (mayflower/dex#17). Both are configured values.
	RequestedACR []string
	ACR          string
	// Resource is the RFC 8707 resource indicator the decision concerns. It is
	// recorded only once it is a syntactically valid resource identifier.
	Resource string
	// Audience and Resources are the target authorization server and the
	// resources of an assertion Dex issues for another authorization server
	// (an ID-JAG).
	Audience  string
	Resources []string
	// AssertionIssuer and AssertionTenant are the verified trust context of
	// an external assertion the request presented.
	AssertionIssuer string
	AssertionTenant string

	// DPoPJKT is the thumbprint of the key of a DPoP proof (RFC 9449) that
	// passed every check, replay included. A public-key digest, not a secret.
	DPoPJKT string

	// Started is when the decision began. It is used for the duration metric
	// and is optional.
	Started time.Time
}

// Bounds on recorded values.
const (
	maxValueLength = 256
	maxListLength  = 32
)

// Emitter writes audit events and counts them. A nil *Emitter discards
// events, so components work unchanged without auditing in unit tests.
type Emitter struct {
	logger    *slog.Logger
	revision  string
	now       func() time.Time
	events    *prometheus.CounterVec
	durations *prometheus.HistogramVec
	dropped   *prometheus.CounterVec
}

// New returns an emitter that writes to logger. revision identifies the
// effective policy configuration and is attached to every event. With a nil
// registerer the metrics are kept but not exported.
func New(logger *slog.Logger, reg prometheus.Registerer, revision string) *Emitter {
	e := &Emitter{
		logger:   logger,
		revision: revision,
		now:      time.Now,
		events: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "dex_audit_events_total",
			Help: "Authorization audit events by operation, action, outcome and reason.",
		}, []string{"operation", "action", "outcome", "reason"}),
		durations: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "dex_authorization_decision_duration_seconds",
			Help:    "Duration of audited authorization decisions by operation and outcome.",
			Buckets: prometheus.DefBuckets,
		}, []string{"operation", "outcome"}),
		dropped: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "dex_audit_events_dropped_total",
			Help: "Audit events that were not written, by reason (level_disabled, sink_error).",
		}, []string{"reason"}),
	}
	if reg != nil {
		reg.MustRegister(e.events, e.durations, e.dropped)
	}
	return e
}

// Emit writes ev. It never blocks or changes the decision it records: a sink
// failure is counted in dex_audit_events_dropped_total and otherwise ignored.
func (e *Emitter) Emit(ctx context.Context, ev Event) {
	if e == nil {
		return
	}
	op, action, outcome, reason := label(string(ev.Operation)), label(ev.Action), label(string(ev.Outcome)), label(ev.Reason)
	e.events.WithLabelValues(op, action, outcome, reason).Inc()
	if !ev.Started.IsZero() {
		e.durations.WithLabelValues(op, outcome).Observe(e.now().Sub(ev.Started).Seconds())
	}

	h := e.logger.Handler()
	if !h.Enabled(ctx, slog.LevelInfo) {
		e.dropped.WithLabelValues("level_disabled").Inc()
		return
	}
	r := slog.NewRecord(e.now(), slog.LevelInfo, "audit", 0)
	r.AddAttrs(slog.Attr{Key: "audit", Value: slog.GroupValue(e.attrs(ctx, ev, op, action, outcome, reason)...)})
	if err := h.Handle(ctx, r); err != nil {
		e.dropped.WithLabelValues("sink_error").Inc()
	}
}

func (e *Emitter) attrs(ctx context.Context, ev Event, op, action, outcome, reason string) []slog.Attr {
	requestID := reqctx.RequestID(ctx)
	if requestID == "" {
		requestID = uuid.NewString()
	}
	attrs := []slog.Attr{
		slog.String("event_id", uuid.NewString()),
		slog.String("request_id", Clean(requestID)),
		slog.String("operation", op),
		slog.String("outcome", outcome),
		slog.String("reason", reason),
	}
	if action != "" {
		attrs = append(attrs, slog.String("action", action))
	}
	if e.revision != "" {
		attrs = append(attrs, slog.String("policy_revision", e.revision))
	}
	if c := ev.Client; c != nil {
		group := []any{
			slog.String("id", Clean(c.ID)),
			slog.Bool("authenticated", c.Authenticated),
			slog.String("auth_method", Clean(c.Method)),
		}
		if c.Source != "" {
			group = append(group, slog.String("source", Clean(c.Source)))
		}
		attrs = append(attrs, slog.Group("client", group...))
	}
	if p := ev.Principal; p != nil {
		attrs = append(attrs, slog.Group("principal",
			slog.String("subject", Clean(p.Subject)),
			slog.String("connector", Clean(p.Connector))))
	}
	if ev.Actor != "" {
		attrs = append(attrs, slog.String("actor", Clean(ev.Actor)))
	}
	if ev.Delegation != "" {
		attrs = append(attrs, slog.String("delegation", Clean(ev.Delegation)))
	}
	if ev.AttemptedClientID != "" {
		attrs = append(attrs, slog.String("attempted_client_id", Clean(ev.AttemptedClientID)))
	}
	if ev.RequestedScopes != nil {
		attrs = append(attrs, slog.Any("requested_scopes", cleanList(ev.RequestedScopes)))
	}
	if ev.GrantedScopes != nil {
		attrs = append(attrs, slog.Any("granted_scopes", cleanList(ev.GrantedScopes)))
	}
	if ev.RequestedDetailTypes != nil {
		attrs = append(attrs, slog.Any("requested_authorization_details", cleanList(ev.RequestedDetailTypes)))
	}
	if ev.GrantedDetailTypes != nil {
		attrs = append(attrs, slog.Any("granted_authorization_details", cleanList(ev.GrantedDetailTypes)))
	}
	if ev.RequestedACR != nil {
		attrs = append(attrs, slog.Any("requested_acr_values", cleanList(ev.RequestedACR)))
	}
	if ev.ACR != "" {
		attrs = append(attrs, slog.String("acr", Clean(ev.ACR)))
	}
	if ev.Resource != "" {
		attrs = append(attrs, slog.String("resource", Clean(ev.Resource)))
	}
	if ev.AssertionIssuer != "" {
		attrs = append(attrs, slog.String("assertion_issuer", Clean(ev.AssertionIssuer)))
	}
	if ev.DPoPJKT != "" {
		attrs = append(attrs, slog.String("dpop_jkt", Clean(ev.DPoPJKT)))
	}
	if ev.AssertionTenant != "" {
		attrs = append(attrs, slog.String("assertion_tenant", Clean(ev.AssertionTenant)))
	}
	if ev.Audience != "" {
		attrs = append(attrs, slog.String("audience", Clean(ev.Audience)))
	}
	if ev.Resources != nil {
		attrs = append(attrs, slog.Any("resources", cleanList(ev.Resources)))
	}
	if !ev.Started.IsZero() {
		attrs = append(attrs, slog.Int64("duration_ms", e.now().Sub(ev.Started).Milliseconds()))
	}
	return attrs
}

// Clean bounds a caller-influenced value and replaces control and line
// separator characters, so a value can neither forge a record nor grow
// without bound, whatever handler formats it.
func Clean(s string) string {
	if len(s) > maxValueLength {
		cut := maxValueLength
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut] + "…"
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == ' ' || r == ' ' || r == utf8.RuneError {
			return '�'
		}
		return r
	}, s)
}

func cleanList(in []string) []string {
	n := min(len(in), maxListLength)
	out := make([]string, 0, n+1)
	for _, s := range in[:n] {
		out = append(out, Clean(s))
	}
	if len(in) > maxListLength {
		out = append(out, "…")
	}
	return out
}

// label keeps metric labels bounded: only short server-defined tokens are
// used, anything else collapses to "other".
func label(s string) string {
	if s == "" {
		return ""
	}
	if len(s) > 64 {
		return ReasonOther
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '.' || r == ':' || r == '-') {
			return ReasonOther
		}
	}
	return s
}

type eventKey struct{}

// WithEvent attaches the event a handler is building to ctx, so shared helpers
// deeper in the call chain, such as token minting, can record what they
// verified and granted without a separate pipeline per grant.
func WithEvent(ctx context.Context, ev *Event) context.Context {
	return context.WithValue(ctx, eventKey{}, ev)
}

// RecordIssuance records the verified principal and the granted scopes of a
// completed issuance on the event attached to ctx, if there is one. Callers
// pass only identities verified by a connector, a stored grant or a verified
// token.
// RecordResource records the resource a decision concerns on the event
// carried by ctx, for grants that learn it from a stored artifact.
func RecordResource(ctx context.Context, resource string) {
	if ev, ok := ctx.Value(eventKey{}).(*Event); ok && ev != nil {
		ev.Resource = resource
	}
}

// RecordDetailTypes records the types of a request's authorization details.
func RecordDetailTypes(ctx context.Context, types []string) {
	if ev, ok := ctx.Value(eventKey{}).(*Event); ok && ev != nil {
		ev.RequestedDetailTypes = append([]string{}, types...)
	}
}

// RecordGrantedDetailTypes records the types of the authorization details
// an issuance granted.
func RecordGrantedDetailTypes(ctx context.Context, types []string) {
	if ev, ok := ctx.Value(eventKey{}).(*Event); ok && ev != nil && len(types) > 0 {
		ev.GrantedDetailTypes = append([]string{}, types...)
	}
}

// RecordDPoP records the key of a verified DPoP proof.
func RecordDPoP(ctx context.Context, jkt string) {
	if ev, ok := ctx.Value(eventKey{}).(*Event); ok && ev != nil {
		ev.DPoPJKT = jkt
	}
}

// RecordAssertion records the verified issuer and tenant of an external
// assertion.
func RecordAssertion(ctx context.Context, issuer, tenant string) {
	if ev, ok := ctx.Value(eventKey{}).(*Event); ok && ev != nil {
		ev.AssertionIssuer, ev.AssertionTenant = issuer, tenant
	}
}

// RecordDelegation records the verified agent (its subject at its issuer,
// recorded with RecordAssertion) and the delegation of a delegated token
// exchange.
func RecordDelegation(ctx context.Context, actor, delegation string) {
	if ev, ok := ctx.Value(eventKey{}).(*Event); ok && ev != nil {
		ev.Actor, ev.Delegation = actor, delegation
	}
}

// RecordTarget records the target authorization server and resources of an
// assertion issued for another authorization server.
func RecordTarget(ctx context.Context, audience string, resources []string) {
	if ev, ok := ctx.Value(eventKey{}).(*Event); ok && ev != nil {
		ev.Audience = audience
		ev.Resources = append([]string{}, resources...)
	}
}

func RecordIssuance(ctx context.Context, p Principal, granted []string) {
	if ev, ok := ctx.Value(eventKey{}).(*Event); ok && ev != nil {
		ev.Principal = &p
		ev.GrantedScopes = append([]string{}, granted...)
	}
}

// RecordPrincipal records the verified principal of a refused request whose
// grant the server revoked in response: the user of a refresh token that was
// presented again after rotation, or of a replayed authorization code. The
// principal comes from the stored grant.
func RecordPrincipal(ctx context.Context, p Principal) {
	if ev, ok := ctx.Value(eventKey{}).(*Event); ok && ev != nil {
		ev.Principal = &p
	}
}
