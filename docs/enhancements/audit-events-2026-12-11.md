# Dex Enhancement Proposal (DEP) - 2026-12-11 - Audit Events for Authorization Decisions

**Status:** draft

## Table of Contents

- [Summary](#summary)
- [Context](#context)
- [Motivation](#motivation)
    - [Goals/Pain](#goalspain)
    - [Non-goals](#non-goals)
- [Proposal](#proposal)
    - [User Experience](#user-experience)
    - [Implementation Details/Notes/Constraints](#implementation-detailsnotesconstraints)
    - [Backward Compatibility and Upgrade](#backward-compatibility-and-upgrade)
    - [Security Considerations](#security-considerations)
    - [Testing](#testing)
    - [Risks and Mitigations](#risks-and-mitigations)
    - [Alternatives](#alternatives)
    - [Open Questions](#open-questions)
- [Future Improvements](#future-improvements)

## Summary

Dex logs what it does, but its log lines are free-form, differ between
endpoints, and often do not say which client and which user a decision was
about. Operators who need an audit trail of logins, consents, token issuance
and administrative changes have to scrape messages that were never meant to
be parsed.

This DEP proposes a small `server/audit` package that records every
authentication and authorization decision as **one structured event** with
typed fields, written through Dex's configured logger, plus three Prometheus
metrics. Events are emitted from the existing code paths (login, consent,
authorization endpoint, token endpoint for every grant, device authorization,
logout, and every state-changing gRPC API call). Delivery is best effort and
never changes a decision. No new configuration is required.

## Context

- The [ID-JAG DEP](id-jag-2026-03-02%234600.md) introduced a structured log
  entry and dedicated counters (`dex_id_jag_*`) for one grant. This DEP
  generalizes that idea to every decision so that each new feature does not
  invent its own log format and metrics.
- The [Auth Sessions DEP](auth-sessions-2026-02-18.md) added session
  termination through logout and the gRPC API; those terminations are among
  the events recorded here.
- Companion drafts that build on these events:
  [Authorization Controls](authorization-controls-2026-12-11.md) (its gRPC
  calls are recorded as admin events) and
  [Protected Introspection](protected-introspection-2026-12-11.md).
- No upstream discussion exists yet; one will be opened and its number added
  to this file name.

## Motivation

### Goals/Pain

What upstream Dex does today:

- `server/authflow/finalize.go` writes `"login successful"` with the user ID,
  username, preferred username, email and groups. A failed login is logged
  as `"failed login attempt: Invalid credentials."` with the attempted
  username, or as a connector error. These are messages, not records: the
  field set differs per path, and the client is often missing.
- `server/grants/clientauth.go` logs `"invalid client_secret"` and
  `"missing client_secret"`; a successful token request is not logged at all
  except for ID-JAG (`server/grants/idjag.go`).
- Consent approvals and denials (`server/consent`) are not logged.
- The gRPC API (`server/apiserver`) logs only failures
  (`"failed to create client"`, ...). A successful `CreateClient`,
  `DeleteClient`, `UpdatePassword` or `RevokeRefresh` leaves no trace, and
  gRPC calls carry no request ID, unlike HTTP requests, which get one from
  `server/router`.
- Metrics are limited to the generic HTTP metrics of `instrumentHandler`
  (`http_requests_total`, `request_duration_seconds`, `response_size_bytes`)
  and the ID-JAG counters. An operator cannot alert on "token requests
  failing with `invalid_client`" or "logins rejected by group requirements".

Goals:

- One event per decision with a fixed, typed schema: operation, action,
  outcome, stable reason code, client, principal, actor, requested and
  granted scopes, request ID and a configuration revision.
- Cover the existing decision points: login, consent, authorization response,
  token endpoint (all grants), device authorization, RP-initiated logout and
  every state-changing gRPC call.
- Keep authenticated and claimed identities apart: an unauthenticated
  `client_id` must never look like an authenticated client in a record.
- Make it impossible for an event to carry tokens, codes, secrets, assertions
  or authentication headers, and impossible for caller-controlled values to
  forge a record or inflate metric cardinality.
- Reuse the deployment's existing log pipeline; no new sink, no new
  configuration.
- Provide an extension point (typed fields, new operations) for later
  features instead of a pipeline per feature.

### Non-goals

- A transactional or tamper-evident audit ledger. Retention, integrity,
  access control and shipping are the log pipeline's job.
- Changing or removing the existing free-form log lines. They stay as they
  are; audit events are written in addition.
- Auditing read-only operations: gRPC `Get*`, `List*` and `VerifyPassword`,
  the userinfo endpoint, discovery, and token introspection.
- MFA step decisions (`server/mfa`); they are not wired in this change.
- A dedicated audit sink, separate log level, or sampling.

## Proposal

### User Experience

There is nothing to configure. After the upgrade, Dex writes one additional
log record per decision, at `info` level, with the message `audit` and all
fields in an `audit` group. With `logger.format: json` a successful
authorization code redemption looks like this (values shortened):

```json
{
  "time": "2026-12-11T10:15:02.123Z",
  "level": "INFO",
  "msg": "audit",
  "audit": {
    "event_id": "6f0c…",
    "request_id": "1b9e…",
    "operation": "token",
    "outcome": "success",
    "reason": "ok",
    "action": "authorization_code",
    "policy_revision": "sha256:3f1c9a0b5d2e7f61",
    "client": {"id": "example-app", "authenticated": true, "auth_method": "client_secret_basic"},
    "principal": {"subject": "0-385-28089-0", "connector": "mock"},
    "requested_scopes": ["openid", "email", "offline_access"],
    "granted_scopes": ["openid", "email", "offline_access"],
    "duration_ms": 12
  },
  "request_id": "1b9e…"
}
```

A failed request names the client only as `attempted_client_id`:

```json
{"msg": "audit", "audit": {"operation": "token", "action": "refresh_token",
 "outcome": "failure", "reason": "invalid_client",
 "attempted_client_id": "example-app", "...": "..."}}
```

A collector selects audit records with `msg == "audit"` and reads the
`audit` object. The top-level `request_id` (and `client_remote_addr` when
Dex is configured to read a real-IP header) is added by Dex's logger as for
every other line, so the event correlates with the other log lines of its
request.

Operations and actions:

| `operation` | Emitted when | `action` |
|---|---|---|
| `login` | a connector verified or rejected the user (callback, SAML, password and SPNEGO logins) | — |
| `consent` | the user approved or denied a client on the approval page | `approve`, `deny` |
| `authorize` | the authorization endpoint issued a code and/or tokens, or rejected a request back to the client | sorted response types, such as `code` or `code+id_token` |
| `token` | once per token request, for every grant, after the response is final | the grant type, or `unsupported` |
| `device_authorization` | a client requested a device code, or the user's approval stored the device's tokens | `request`, `approve` |
| `logout` | an RP-initiated logout terminated a session | `session_terminate` |
| `admin` | a state-changing gRPC call completed | the gRPC method, such as `CreateClient` |

`reason` is `ok` on success. On failure it is the OAuth 2.0 error code
(`invalid_client`, `invalid_grant`, ...) or one of `invalid_credentials`,
`connector_error`, `not_in_required_groups`, `access_denied`,
`server_error`, `not_found`, `already_exists`, `write_failed` and `other`.
Admin failures use the gRPC status code in snake case (`invalid_argument`,
`failed_precondition`, ...), or `not_found`/`already_exists` when the
response reports them in a field.

`actor` is set for admin events when the gRPC caller presented a verified
mTLS client certificate: `mtls:<certificate subject>`. Without mTLS it is
absent rather than guessed from the network.

`policy_revision` is `sha256:` followed by the first 16 hex characters of the
SHA-256 of the configuration file, so an event can be related to the
configuration in force.

Metrics:

- `dex_audit_events_total{operation,action,outcome,reason}`
- `dex_authorization_decision_duration_seconds{operation,outcome}`
  (default Prometheus buckets)
- `dex_audit_events_dropped_total{reason}` with `level_disabled` (the logger
  is configured above `info`) or `sink_error` (the handler failed)

Example alerts: a rise of
`dex_audit_events_total{operation="token",reason="invalid_client"}`, or any
increase of `dex_audit_events_dropped_total`.

### Implementation Details/Notes/Constraints

#### Package `server/audit`

```go
type Event struct {
    Operation Operation       // login, consent, authorize, token, device_authorization, logout, admin
    Action    string          // bounded, server-defined
    Outcome   Outcome         // success, failure
    Reason    string          // "ok", an OAuth 2.0 error code or a Reason constant

    Client            *Client    // {ID, Authenticated, Method}; nil when none was identified
    Principal         *Principal // {Subject, Connector}; only from a connector, a stored grant or a verified token
    Actor             string     // verified party that is neither principal nor client (mTLS gRPC caller)
    AttemptedClientID string     // unverified client_id of a failed request

    RequestedScopes []string
    GrantedScopes   []string
    Started         time.Time    // optional; drives duration_ms and the histogram
}

func New(logger *slog.Logger, reg prometheus.Registerer, revision string) *Emitter
func (e *Emitter) Emit(ctx context.Context, ev Event)       // nil *Emitter discards
func WithEvent(ctx context.Context, ev *Event) context.Context
func RecordIssuance(ctx context.Context, p Principal, granted []string)
func Clean(s string) string
```

- `Emit` increments the counter (and the histogram when `Started` is set),
  then checks `Handler().Enabled(ctx, slog.LevelInfo)`. If `info` is
  disabled the event is counted as dropped (`level_disabled`). Otherwise it
  builds one `slog.Record` with message `audit` and the `audit` group and
  calls the handler directly; a handler error is counted as `sink_error`.
  `Emit` never returns an error and never blocks on anything but the logger.
- `event_id` is a fresh UUID. `request_id` comes from the context
  (`reqctx.RequestID`, added to `server/reqctx`), or a fresh UUID if there is
  none.
- There is no free-form attribute map. Every value that may come from a
  caller goes through `Clean`: truncated to 256 bytes on a rune boundary,
  with control characters and the Unicode line and paragraph separators
  replaced by U+FFFD. Lists are capped at 32 entries.
- Metric labels go through `label`: only short `[A-Za-z0-9_.:-]` tokens up
  to 64 bytes are used; anything else becomes `other`. Client IDs and
  subjects are never labels.
- A nil `*Emitter` discards events, so components and their unit tests work
  unchanged when no emitter is wired.

#### Wiring

- `server.Server` creates one emitter in `newServer` from `Config.Logger`,
  `Config.PrometheusRegistry` and the new `Config.AuditPolicyRevision`, and
  exposes it as `Server.Audit()`. `cmd/dex/serve.go` sets the revision from
  the configuration file and adds `apiserver.AuditInterceptor(serv.Audit())`
  as a chained unary interceptor of the gRPC server.
- The handlers get an `Audit *audit.Emitter` field: `grants.Handler`,
  `authflow.Handler`, `consent.Handler`, `device.Handler` and
  `logout.Handler`.

#### Token endpoint (`server/grants`)

`Handler.dispatch` creates one event per handled request, attaches it to the
context with `audit.WithEvent`, and emits it in a `defer` after the response
is final:

```go
ev := &audit.Event{Operation: audit.OpToken, Action: grant.GrantType(), Outcome: audit.Failure, Started: time.Now()}
ctx := audit.WithEvent(r.Context(), ev)
defer func() { h.Audit.Emit(ctx, *ev) }()
// parse            -> on error: AttemptedClientID from Basic header or form
// authenticate     -> on error: AttemptedClientID = req.ClientID
//                  -> on success: Client{ID, Authenticated: true, Method}
// scopes, connector, grant.Authorize -> on error: Reason = OAuth error code or server_error
// resp.Write       -> on error: Reason = write_failed
ev.Outcome, ev.Reason = audit.Success, audit.ReasonOK
```

- Success is recorded only after the response carrying the tokens was
  written.
- The grants record the principal and granted scopes through
  `audit.RecordIssuance` once tokens are signed: `issueTokens` (and thereby
  authorization code, password and client credentials), the refresh grant,
  token exchange (the connector-verified identity, never the subject token)
  and ID-JAG (the user of the verified subject token).
- A grant that does not authenticate the client (`device_code` polling)
  records the `client_id` only as `attempted_client_id`.
- Requests refused before dispatch (wrong method, unparsable body, unknown
  grant type) produce a `token` failure; an unknown `grant_type` is recorded
  with the fixed action `unsupported` so the caller's value never becomes a
  label.
- `grants.ClientAuthMethod` names how credentials were presented
  (`client_secret_basic`, `client_secret_post`, `none`);
  `grants.AttemptedClientID` reads the unverified ID from the Basic header or
  the form; `grants.AuditClient` builds an authenticated `audit.Client`.

#### Browser flows

- `server/authflow`: login failures in `callback.go` (`connector_error`,
  `not_in_required_groups`) and `password.go` (`invalid_credentials`,
  `connector_error`, including SPNEGO errors); a failure inside
  `finalizeLogin` (for example a locked account or a storage error) is
  `server_error`. Success is recorded in `finalizeLogin` with the
  connector-verified user. No attempted username is ever recorded: it is
  unverified, personal and caller-controlled.
- `authorize` success is recorded in `writeResponse` with the response types
  and the granted scopes. A request rejected back to the client
  (`redirectedAuthErr`) is recorded with `attempted_client_id`. A request
  that cannot be redirected (unknown client or redirect URI) gets an error
  page and no event: it never reached a client.
- Browser flows only identify the client; `client.authenticated` is `false`
  there.
- `server/consent`: `approve` and `deny` with the client, the user, and the
  granted or requested scopes.

#### Device flow and logout

- `/device/code`: action `request`. The client is recorded as authenticated
  only after `grants.AuthenticateClient` verified it.
- Device callback: action `approve`, recorded once the device's tokens are
  stored. The browser carrying the callback is not the client; the client is
  taken from the device request and re-checked against its stored
  credentials. A caller-controlled `error` parameter becomes
  `access_denied` only for that exact value and `other` otherwise.
- `server/logout`: `session_terminate` with the session's principal;
  `not_found` or `server_error` on failure.

#### gRPC API (`server/apiserver/audit.go`)

`AuditInterceptor` assigns a request ID to every call (so the call's other
log lines correlate), skips read-only methods (`Get*`, `List*`,
`VerifyPassword`), and records every other call with the method as action,
the verified mTLS subject as actor, and the outcome derived from the gRPC
status or the response's `not_found`/`already_exists` field.

### Backward Compatibility and Upgrade

- No configuration, storage, API or protocol change. Responses are
  unchanged.
- Log volume grows by one record per decision. A deployment whose logger is
  set to `warn` or `error` gets no audit records; the drop is visible in
  `dex_audit_events_dropped_total{reason="level_disabled"}`.
- Three new metric families are registered when a Prometheus registry is
  configured.
- gRPC calls now carry a `request_id` in their log lines.
- Code that constructs the handlers directly (embedders, tests) is
  unaffected: the new `Audit` fields default to nil, which discards events.

### Security Considerations

- **No secrets in events.** The event type has typed fields only. Tokens,
  codes, client secrets, client assertions, subject tokens, ID-JAGs and
  authentication headers have no field to go into.
  `TestAuditBrowserLoginAndIssuance`, `TestAuditTokenExchangeIDJAG` and
  `TestAuditLogout` check the raw log for them.
- **Log injection.** Caller-influenced values (client IDs, scopes, subjects)
  are bounded and stripped of control and line-separator characters, so they
  cannot forge a record even with the text log format.
- **Authenticated versus claimed identity.** `client.authenticated` is true
  only after the token or device authorization endpoint verified the client's
  credentials. A client ID that failed authentication, or was never
  authenticated (`device_code`), is recorded as `attempted_client_id`.
  Principals come only from a connector, a stored grant or a verified token.
- **Personal data.** Events contain the connector user ID and the client ID,
  as the existing `"login successful"` line already does (which also logs
  email, username and groups). Events do not add email, username or groups.
  Operators subject to data-protection rules should treat the audit stream
  like the rest of Dex's logs.
- **Metric cardinality.** Labels come from fixed sets; caller values collapse
  to `other`. Client IDs and subjects are never labels.
- **Availability.** Audit delivery cannot fail a request. The flip side is
  that a lost event is not retried; it is counted.

### Testing

- `server/audit/audit_test.go`: record shape (`TestEmit`), generated request
  IDs, `Clean`, bounded lists and labels, sink failures and disabled levels,
  nil emitter.
- `server/apiserver/audit_test.go`: `TestAuditInterceptor` (mutating versus
  read-only calls, `not_found`/`already_exists` responses, gRPC errors, mTLS
  actor, request IDs) and `TestSnake`.
- `server/grants/clientauth_test.go`: authentication method and attempted
  client ID extraction.
- `server/server_audit_test.go`, end to end through the HTTP server with a
  JSON logger and a Prometheus registry:
  `TestAuditBrowserLoginAndIssuance`, `TestAuditConsent`,
  `TestAuditDeviceAuthorization`, `TestAuditDeviceApproval`,
  `TestAuditTokenExchangeIDJAG`, `TestAuditLogout`,
  `TestAuditConcurrentRequests` (20 concurrent client credentials requests
  each produce one record with their own client and request ID; a
  caller-chosen `grant_type` and client IDs never appear in metric labels)
  and `TestAuditForgedRecords` (a client ID with line breaks cannot forge a
  record in the text log format).
- `cmd/dex/serve_test.go`: `TestPolicyRevision`.

### Risks and Mitigations

- **Log volume.** One extra info record per decision. Busy deployments can
  filter on `msg == "audit"` in their pipeline. A future option could route
  audit records to a separate handler.
- **Schema stability.** Collectors will parse these fields. The schema is
  typed and documented here; additions are new fields or new operations,
  never renames.
- **Partial configuration revision.** `policy_revision` covers the
  configuration file only. Environment expansion and storage-managed objects
  (clients and connectors created through the gRPC API) are not part of it;
  changes to those are recorded as `admin` events instead.
- **Breaking changes.** None.

### Alternatives

- **Keep free-form logs and document them.** Field sets would still differ
  per path, and nothing would stop a later change from logging a token.
- **A dedicated audit sink (file, webhook, database).** Adds configuration,
  delivery guarantees and failure modes Dex would have to own. Every
  deployment already ships its logs.
- **OpenTelemetry events or spans.** Useful for tracing, but would add a
  dependency and a second pipeline; an exporter can be added later on top of
  the same `Event`.
- **Per-feature metrics as for ID-JAG.** Does not scale; every grant would
  need its own counters and its own log format.
- **Do nothing.** Operators keep scraping messages and cannot see successful
  administrative changes at all.

### Open Questions

- Should audit records be routable to a separate handler or level, so a
  deployment can keep `warn` for operational logs and still get audit
  records?
- Should `policy_revision` also cover storage-managed clients and
  connectors, for example as a separate revision counter?
- Should the free-form `"login successful"` line, which logs email,
  username and groups, be reduced once audit events exist?
- Are `introspection` and `userinfo` decisions worth recording, given their
  volume?

## Future Improvements

- Events for MFA steps, introspection and userinfo.
- Typed fields for later features (resource, audience, authorization
  control, assertion issuer) on the same `Event`.
- An optional separate audit handler (file or stream) configured in the
  `logger` section.
- An OpenTelemetry exporter for the same events.
- A `remote_addr` field on the event itself, independent of the logger
  wrapper.
