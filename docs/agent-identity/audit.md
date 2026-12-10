# Authorization audit events

Tracking: [mayflower/dex#1](https://github.com/mayflower/dex/issues/1) · Implemented in
[mayflower/dex#14](https://github.com/mayflower/dex/issues/14).

Dex records each authentication and authorization decision, issuance, consent
change, administrative change and revocation as one structured **audit event**.
Events use Dex's normal logger: no separate audit service is involved. Each
event is a log record with the message `audit` and all fields in the `audit`
group.

```json
{"time":"…","level":"INFO","msg":"audit","audit":{
  "event_id":"6f0c…","request_id":"9b1e…","operation":"token","outcome":"success",
  "reason":"ok","action":"authorization_code","policy_revision":"sha256:3a7bd3e2360a3d29",
  "client":{"id":"app","authenticated":true,"auth_method":"client_secret_basic"},
  "principal":{"subject":"0-385-28089-0","connector":"ldap"},
  "requested_scopes":["openid","offline_access"],"granted_scopes":["openid","offline_access"],
  "duration_ms":3},"request_id":"9b1e…"}
```

## Schema

| Field | Meaning |
| --- | --- |
| `event_id` | Unique per event |
| `request_id` | The server-generated request ID. It equals the `request_id` on every other log line of the same HTTP request or gRPC call. Incoming headers never set it. |
| `operation` | `login`, `consent`, `authorize`, `token`, `device_authorization`, `introspect`, `logout`, `admin` |
| `action` | A bounded, server-defined refinement: the grant type, `approve`/`deny`, response types (`code`, `code+id_token`), `active`/`inactive`, `session_terminate`, or the gRPC method |
| `outcome` | `success` or `failure` |
| `reason` | Stable code: `ok`, an OAuth 2.0 error code (`invalid_client`, `invalid_grant`, `authorization_pending`, …), a gRPC code (`not_found`, `invalid_argument`, …) or one of `invalid_credentials`, `connector_error`, `not_in_required_groups`, `access_denied`, `already_exists`, `server_error`, `write_failed`, `unmet_authentication_requirements`. A value longer than 64 bytes or with characters other than letters, digits, `_`, `.`, `:` and `-` is replaced by `other`, in the event and in the metrics; this applies to `operation`, `action` and `outcome` too. |
| `policy_revision` | `sha256:` plus the first 16 hex characters of the configuration file's digest. Storage-managed objects (clients, connectors, passwords) are not covered; changes to them appear as `admin` events. |
| `client` | The client the decision applies to. `authenticated: true` only after the shared client authenticator verified it; browser flows only *identify* the client (`authenticated: false`). `source: "metadata_document"` marks a client resolved from a Client ID Metadata Document ([client-metadata.md](client-metadata.md)); registered clients have no `source`. A client identified only by a verified DPoP-bound ID-JAG has `authenticated: false` and `auth_method: "dpop_bound_assertion"` ([id-jag-dpop.md](id-jag-dpop.md#client-authentication)). |
| `principal` | The verified subject (`subject`, `connector`), taken only from a connector, a stored grant or a verified token |
| `actor` | A verified acting party other than client and principal: the mTLS-verified gRPC caller of an `admin` event (`mtls:<subject DN>`; without mTLS it is absent), or the agent of a delegated token exchange (its `sub` at its issuer, [delegation.md](delegation.md#audit)) |
| `delegation` | The delegation references a delegated token exchange rests on, current first, space-separated ([delegation.md](delegation.md#audit)) |
| `dpop_jkt` | The RFC 7638 thumbprint of the key of a DPoP proof that passed every check, including replay ([dpop.md](dpop.md#audit)); a public-key digest, never the proof |
| `assertion_issuer` / `assertion_tenant` | The issuer and tenant of a **verified** assertion: an ID-JAG redemption ([id-jag-acceptance.md](id-jag-acceptance.md#audit)), a WAG redemption ([wag.md](wag.md#audit)), or the agent's WAG in a delegated exchange ([delegation.md](delegation.md#audit)); absent before verification succeeds |
| `resource` | The RFC 8707 resource the decision concerns, recorded once it is a syntactically valid resource identifier |
| `audience` / `resources` | The target authorization server and the resources of an ID-JAG Dex issues ([id-jag.md](id-jag.md#audit)) |
| `attempted_client_id` | The **unverified** client ID that a failed request named. It is kept apart from `client`, so it can never read as an authenticated identity. |
| `requested_scopes` / `granted_scopes` | Requested and granted authority, kept separate |
| `requested_authorization_details` / `granted_authorization_details` | The *types* of requested and granted RFC 9396 authorization details ([rar.md](rar.md#audit)); identifiers and actions are never recorded |
| `requested_acr_values` / `acr` | Login and authorize events: the acr values the request required and the authentication context class the login established ([step-up.md](step-up.md#audit)). A refused login records reason `unmet_authentication_requirements` |
| `duration_ms` | Time spent on the decision, where measured |

Absent identities are omitted rather than filled with placeholders. This also
covers future clientless workloads.

## What is never recorded

- Tokens, authorization codes, refresh tokens, client secrets, assertions,
  private keys and authentication headers. The event type has no field for
  them, and there is no free-form attribute map.
- Unverified claims as identities. Request parameters such as `sub`, `actor`
  or `run_id` are never read into an event.
- Personal attributes beyond the subject ID: no email, name, groups or
  attempted usernames.

Caller-influenced values (`attempted_client_id`, scopes and identifiers) are
truncated to 256 bytes, lists to 32 entries, and control and line-separator
characters are replaced. A value therefore cannot forge an extra record, even
with the `text` log format.

## Covered paths

| Path | Events |
| --- | --- |
| Connector login (password, SPNEGO, callback/SAML) | `login` success with principal; failure with `invalid_credentials`, `connector_error`, `not_in_required_groups` or `server_error` (for example a locked account) |
| Consent screen | `consent` `approve` (granted scopes) or `deny` (`access_denied`, requested scopes) |
| Authorization response | `authorize`, recorded once the code and/or tokens have been issued |
| Token endpoint (all grants) | One `token` event per request, written after the response is final. Success means the token response was written; failures carry the OAuth error code. Device polling retries appear as `authorization_pending`/`slow_down`; every poll carries the polling client, a release the device code's resource ([device-flow.md](device-flow.md#audit)). A resource token exchange records the resource and the granted scopes; a delegated exchange also the agent (`actor`, with its issuer as `assertion_issuer`) and the `delegation` reference; subject and actor tokens are never recorded ([token-exchange.md](token-exchange.md#audit), [delegation.md](delegation.md#audit)). An ID-JAG issuance records the target `audience` and the requested `resources`; subject tokens and ID-JAGs are never recorded ([id-jag.md](id-jag.md#audit)). An ID-JAG redemption records the verified `assertion_issuer`/`assertion_tenant`, the resource and the granted scopes; the assertion is never recorded ([id-jag-acceptance.md](id-jag-acceptance.md#audit)). A refused refresh that presented a replaced refresh token, or a replayed authorization code, records the principal of the grant it revoked ([resources.md](resources.md#rotation-and-reuse)). |
| Introspection | `introspect` with `active`/`inactive`, `invalid_client` or `unauthorized_client` |
| Device authorization (`/device/code`) | `device_authorization` with the authenticated client, or `invalid_client`, `unauthorized_client`, `invalid_scope`, `invalid_target` and the attempted `client_id` |
| RP-initiated logout | `logout` `session_terminate` |
| gRPC API | `admin` for every state-changing method (client, connector, password, identity and MFA changes, refresh and consent revocation, session termination, resource changes, `UpdateAuthorizationControl`, `CreateDelegation` and `DeleteDelegation`), with the method as `action`. `Get*`, `List*` and `VerifyPassword` are not recorded. |

## Metrics

| Metric | Labels |
| --- | --- |
| `dex_audit_events_total` | `operation`, `action`, `outcome`, `reason` |
| `dex_authorization_decision_duration_seconds` (histogram) | `operation`, `outcome` |
| `dex_audit_events_dropped_total` | `reason`: `level_disabled`, `sink_error` |

All label values are server-defined. Client IDs, subjects, tenants, run IDs,
JWT IDs and resource URLs are never labels. A caller-supplied unknown grant type
is counted as `action="unsupported"`.

## Delivery, retention and failure semantics

- **Process logs, not a ledger.** Events go to Dex's log output (stderr) with
  the configured format. Delivery, retention, integrity protection and access
  control are the job of the deployment's log collector. Dex does not claim
  that an event was durably recorded.
- **Log level.** Events are written at `info`. With `logger.level: warn` or
  higher they are dropped and counted as `level_disabled`. Do not remove
  `audit` fields with `logger.excludeFields`.
- **Sink failures** never change or delay the decision. A handler error is
  counted as `sink_error`; the decision itself is still counted in
  `dex_audit_events_total`.
- **Concurrency.** Each event is a single log record written atomically by the
  handler; concurrent requests never interleave within one record. Order across
  requests is not guaranteed, so correlate by `request_id`/`event_id`, not by
  position.
- **Completed operations.** A `success` record is written only after the
  operation completed (token response written, session deleted, consent
  persisted and redirected). An operation that fails after a partial effect
  (for example `write_failed` after tokens were minted) is a `failure`.

## Adding events for new features

Later features (#6, #20–#24) emit through the same emitter instead of adding
their own pipeline:

- Token-endpoint grants are recorded automatically by the shared dispatch.
  A grant that mints tokens outside `issueTokens` calls
  `audit.RecordIssuance(ctx, principal, granted)` with the **verified**
  principal and the granted scopes.
- Other handlers receive `Audit *audit.Emitter` and call `Emit` once per
  decision, using `Client` only for an authenticated or registered client,
  `AttemptedClientID` for unverified input, and a server-defined `Action` and
  `Reason`. New identity kinds (resource permissions, confirmation keys,
  delegation actors) are added as typed fields, never as free-form attributes.
- Each feature's tests must check that its events carry the right attribution
  and contain none of the test fixture's credentials or tokens; see
  `server/server_audit_test.go`.
