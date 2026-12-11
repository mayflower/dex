# Dex Enhancement Proposal (DEP) - 2026-12-11 - Protected Token Introspection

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
    - [Dependency: Shared Client Authentication and private_key_jwt](#dependency-shared-client-authentication-and-private_key_jwt)
    - [Backward Compatibility and Upgrade](#backward-compatibility-and-upgrade)
    - [Security Considerations](#security-considerations)
    - [Testing](#testing)
    - [Pull Request Plan](#pull-request-plan)
    - [Risks and Mitigations](#risks-and-mitigations)
    - [Alternatives](#alternatives)
    - [Open Questions](#open-questions)
- [Future Improvements](#future-improvements)

## Summary

[RFC 7662] §2.1 requires the token introspection endpoint to be protected,
so that it cannot be used to scan for valid tokens or to read their
metadata. Dex's `/token/introspect` answers anonymous callers.

This DEP proposes that an introspection caller **authenticate as a
confidential client** (`client_secret_basic`, `client_secret_post` or
`private_key_jwt`) and hold an **explicit permission**,
`authorization.introspection`, which also lists **whose tokens it may see**:
access tokens and refresh tokens separately, by originating client. A token
the caller may not see is answered exactly like an inactive one.

To avoid breaking existing resource servers, anonymous introspection stays
available, deprecated, through `oauth2.introspection.allowAnonymous`, which
defaults to `true`. In that mode every caller that does not authenticate as
a client with the permission (no credentials, credentials that fail, or no
permission) is answered as before, about every token. Dex logs a deprecation
warning at startup and counts these requests in
`dex_introspection_anonymous_requests_total{reason}`. Setting
`allowAnonymous: false` gives the protected endpoint RFC 7662 asks for:
`401` for callers that do not authenticate, `403` for callers without the
permission. A later release can flip the default. **There is no breaking
change by default.**

The change builds on a shared client authentication component with
`private_key_jwt` support, summarized in
[Dependency](#dependency-shared-client-authentication-and-private_key_jwt).

[RFC 7662]: https://www.rfc-editor.org/rfc/rfc7662.html

## Context

- [#3387 Implement Token introspection endpoint onto Dex](https://github.com/dexidp/dex/issues/3387)
  (closed) introduced `/token/introspect` for resource servers and API
  gateways that validate tokens online. The endpoint was implemented without
  caller authentication.
- [RFC 7662] §2.1: "the endpoint MUST also require some form of
  authorization to access this endpoint"; §4 discusses token scanning and
  disclosure of token metadata to unauthorized parties.
- [RFC 8414] §2 defines `introspection_endpoint_auth_methods_supported` and
  `introspection_endpoint_auth_signing_alg_values_supported`.
- [RFC 7523] §2.2 and §3 define `private_key_jwt` client authentication,
  which the dependency adds.
- Companion drafts: [Authorization Controls](authorization-controls-2026-12-11.md)
  makes introspection report disabled or revoked authorizations as inactive;
  [Audit Events](audit-events-2026-12-11.md) defines the structured event
  format that later introspection auditing would use.
- No upstream discussion exists yet; one will be opened and its number added
  to this file name.

[RFC 8414]: https://www.rfc-editor.org/rfc/rfc8414.html
[RFC 7523]: https://www.rfc-editor.org/rfc/rfc7523.html

## Motivation

### Goals/Pain

Upstream `server/introspection/introspection.go` today:

- `Handler.handle` reads `token` from the form and introspects it. No
  client credentials are read or checked; the route is mounted with
  `HandleCORS`.
- Anyone who can reach Dex can therefore test whether a string is a valid
  access or refresh token and, if so, read its `sub`, `username`,
  `client_id`, `scope`, `aud` and timestamps. For refresh tokens, which are
  opaque and long-lived, this turns a leaked or guessed value into a
  confirmed one.
- Every caller sees every client's tokens. A resource server that only
  serves one application can introspect tokens of all applications.
- `token=` (empty) is accepted as present, and a repeated `token` parameter
  is silently reduced to its first value.
- Responses carry no `Cache-Control: no-store`.
- Discovery advertises `introspection_endpoint` but no authentication
  methods for it.

Goals:

- Authenticate callers with the same methods and the same code as the token
  endpoint, including `private_key_jwt`.
- Separate "may call the endpoint" from "may see this token".
- Default deny: no permission without explicit configuration, no wildcard,
  not even a caller's own tokens unless it lists itself.
- Keep refresh-token visibility separate from access-token visibility.
- Never reveal to a permitted caller that a token it may not see exists.
- Follow RFC 6749 §3.2 request syntax for permitted callers (empty means
  omitted, no repeated parameters) and mark every response `no-store`.
- Advertise the accepted methods in discovery.
- Break no existing caller on upgrade: keep anonymous introspection as a
  deprecated, measurable default until the operator turns it off.

### Non-goals

- Bearer-token authentication of introspection callers (RFC 7662 allows it;
  only client authentication is implemented).
- JWT-secured introspection responses (RFC 9701).
- Visibility by audience, resource or scope rather than by originating
  client.
- Changing the fields of an active response; they are unchanged.
- Protecting `/userinfo`, which is a bearer-token endpoint for the token's
  own holder.
- Token revocation (RFC 7009).

## Proposal

### User Experience

A resource server gets its own confidential client with an introspection
policy. In the configuration file (from `config.yaml.dist`):

```yaml
staticClients:
  - id: orders-api
    name: 'Orders API'
    secret: b3JkZXJzLWFwaS1zZWNyZXQ
    authorization:
      introspection:
        enabled: true
        accessTokenClients: [example-app]
        # Only if it really needs to inspect refresh tokens:
        # refreshTokenClients: [example-app]
```

Or with `private_key_jwt` instead of a secret:

```yaml
  - id: billing-service
    name: 'Billing'
    authentication:
      methods: [private_key_jwt]
      jwksURI: https://billing.example.com/.well-known/jwks.json
    authorization:
      introspection:
        enabled: true
        accessTokenClients: [billing-ui]
```

Through the gRPC API, `Client.authorization` (and
`ClientInfo.authorization`) carries the same policy:

```proto
message ClientAuthorization {
  IntrospectionPolicy introspection = 1;
}
message IntrospectionPolicy {
  bool enabled = 1;
  repeated string access_token_clients = 2;
  repeated string refresh_token_clients = 3;
}
```

`UpdateClientReq.authorization` replaces the policy, `clear_authorization`
removes it, and an update that sends neither keeps it.

A caller sends its credentials with the request:

```sh
curl -u orders-api:b3JkZXJzLWFwaS1zZWNyZXQ \
  -d token="$ACCESS_TOKEN" \
  https://dex.example.com/token/introspect
```

Once every caller does, the operator turns anonymous introspection off:

```yaml
oauth2:
  introspection:
    # Default true (deprecated): callers that do not authenticate as a
    # client with an introspection permission are answered as before.
    allowAnonymous: false
```

Responses, by mode:

| Situation | `allowAnonymous: true` (default) | `allowAnonymous: false` |
|---|---|---|
| no credentials; `client_id` alone (a public client is only identified) | answered as before, about every token; counted as `no_credentials` | `401 invalid_client` |
| invalid or malformed credentials (wrong secret, unknown client, malformed Basic header, failed or replayed assertion, a public client's secret) | answered as before, about every token; counted as `invalid_credentials` | `401 invalid_client`, with `WWW-Authenticate: Basic realm="dex"` only if the request used Basic |
| authenticated, but no `authorization.introspection` or `enabled: false` | answered as before, about every token; counted as `no_permission` | `403 unauthorized_client` |
| permitted caller: `token` missing or empty, any parameter repeated | `400 invalid_request` | `400 invalid_request` |
| permitted caller: token unknown, expired, revoked, or issued to a client not listed for its class | `200 {"active": false}` | `200 {"active": false}` |
| permitted caller: token active and its client listed for its class | `200` with the unchanged active response | `200` with the unchanged active response |

"Answered as before" means the request is read as Dex reads it today: a
missing `token` is `400 invalid_request`, an empty one is inactive, and the
first of repeated values counts. Every response, in both modes, carries
`Cache-Control: no-store` and `Pragma: no-cache`.

Discovery adds:

```json
"introspection_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "private_key_jwt"],
"introspection_endpoint_auth_signing_alg_values_supported": ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"]
```

`none` is never listed for introspection. Discovery advertises the methods
in both modes.

`config.yaml.dist` documents `oauth2.introspection.allowAnonymous` and an
example resource server client. `examples/config-dev.yaml` gives
`example-app` a policy listing itself for both token classes, so the
example app's token tool keeps working when it authenticates, also once
anonymous introspection is turned off.

### Implementation Details/Notes/Constraints

#### Request pipeline (`server/introspection`)

```go
func (h *Handler) handle(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Cache-Control", "no-store"); w.Header().Set("Pragma", "no-cache")
    // POST only; parse form

    // 1. authorizeCaller(r), on a normalized copy of the form
    //    (oauth2.NormalizeParams: empty = omitted, repeats = invalid_request):
    //    clientauth.Parse + Authenticator.Authenticate(..., clientauth.Required),
    //    then caller.CanCallIntrospection(), then Result.Finalize(ctx), which
    //    consumes a private_key_jwt assertion before any answer is given.
    //    On success r.PostForm becomes the normalized form.
    //    On failure:
    //      AllowAnonymous == false -> clientauth.Challenge + 401 invalid_client
    //                                 or 403 unauthorized_client
    //      AllowAnonymous == true  -> count the reason, log at debug level,
    //                                 continue with r untouched and no caller
    // 2. Inspect the token as before (signature, expiry, refresh lookup, sessions)
    // 3. Disclose, for a permitted caller only:
    //    Visible(caller.Authorization.Introspection,
    //            VerifiedToken{Class: tokenType, ClientID: introspect.ClientID})
    //    -> otherwise the same 200 {"active": false} as an unknown token
}
```

- `Handler.ClientAuth` is the server-wide `*clientauth.Authenticator`, shared
  with the token and device endpoints, so `private_key_jwt` assertions and
  their replay state are verified identically. If nil, a secret-only
  authenticator over the handler's storage is used.
- `Handler.AllowAnonymous` selects the mode; `Handler.AnonymousRequests` is
  the counter `dex_introspection_anonymous_requests_total{reason}`. The
  reason is `no_credentials` when `clientauth.HasCredentials` finds no
  credential (no Basic header, well-formed or not, no `client_secret`, no
  client assertion parameter; `client_id` alone is not a credential),
  `invalid_credentials` when credentials or the request syntax fail, and
  `no_permission` when the caller authenticated without the permission.
- A caller that passes authentication and the permission check is always
  held to its permission, in both modes. Only such a caller's request is
  read with the stricter syntax; an anonymous request is read exactly as
  before.
- `Visible` is default deny: the policy must be enabled and the token's
  originating client listed for the token's class (`AccessTokenClients` or
  `RefreshTokenClients`). A token without a client ID is never visible.
- `VerifiedToken` is the normalized context of a verified active token, so a
  future token format supplies its class and client there instead of
  re-implementing caller checks.
- The assertion is consumed only after the permission check, so an assertion
  presented by a client without permission is not used up, and before any
  answer, so a replayed assertion never receives an answer as its client. In
  protected mode it gets `401`; in the default mode it is counted as
  `invalid_credentials` and answered like any anonymous request.

#### Configuration

- `oauth2.introspection.allowAnonymous` (`*bool`): unset or `true` keeps
  anonymous introspection, deprecated; `false` turns it off.
- `server.Config.IntrospectionRequireAuthentication` is its inverse, so the
  zero value keeps the current behavior for library users too.
- While anonymous introspection is allowed, Dex logs at startup:
  `anonymous token introspection is deprecated: callers that do not
  authenticate as a client with an introspection permission are still
  answered; give each caller a client with authorization.introspection,
  watch dex_introspection_anonymous_requests_total, then set
  oauth2.introspection.allowAnonymous to false`. The counter is registered
  only in that mode (and only with a Prometheus registry).

#### Storage

`storage.Client` gains `Authorization *ClientAuthorization`, kept apart from
`Authentication` (how the client proves itself) so later endpoint
permissions can be added next to `Introspection`:

```go
type ClientAuthorization struct {
    Introspection *IntrospectionPolicy `json:"introspection,omitempty"`
}
type IntrospectionPolicy struct {
    Enabled             bool     `json:"enabled"`
    AccessTokenClients  []string `json:"accessTokenClients,omitempty"`
    RefreshTokenClients []string `json:"refreshTokenClients,omitempty"`
}
func (a *ClientAuthorization) Validate() error
func (c Client) CanCallIntrospection() bool
```

`Validate` rejects empty or duplicate client IDs, the wildcard `*`, and
visibility lists on a policy that is not enabled. It runs at startup for
static clients (`cmd/dex/config.go`) and on every gRPC `CreateClient` and
`UpdateClient`.

| Backend | Storage of the policy |
|---|---|
| SQL | new nullable column `client.client_authorization` (JSON, one migration) |
| ent | optional JSON field `client_authorization` on `OAuth2Client` |
| Kubernetes | `authorization` field of the `OAuth2Client` object (no CRD change; the schema preserves unknown fields) |
| etcd, memory | part of the JSON client |

The client conformance test covers setting, replacing and clearing the
policy.

#### gRPC API

`Client.authorization` (field 14), `ClientInfo.authorization` (13),
`UpdateClientReq.authorization` (13) and `clear_authorization` (14), plus
the `ClientAuthorization` and `IntrospectionPolicy` messages. No call is
added; `apiVersion` stays at its current value (see
[Open Questions](#open-questions)). Setting both `authorization` and
`clear_authorization` is `InvalidArgument`; an invalid policy is
`InvalidArgument`.

#### Discovery

`server/discovery` lists the shared methods except `none` in
`introspection_endpoint_auth_methods_supported` and
`storage.ClientAuthSigningAlgorithms` in
`introspection_endpoint_auth_signing_alg_values_supported`.

### Dependency: Shared Client Authentication and private_key_jwt

Protected introspection reuses a component prepared as a separate change:
a replay protection primitive, two fixes of the token endpoint (each its
own pull request), then shared client authentication. It is a
prerequisite and would be proposed first. Its relevant parts:

**Replay protection (`storage`, `server/replay`).** `storage.ReplayEntry`
and `Storage.CreateReplayEntry`, an atomic insert that returns
`ErrAlreadyExists` for a known ID on every backend (SQL table
`replay_entry` with an expiry index, ent schema `ReplayEntry`, etcd
create-revision transaction, Kubernetes CRD
`replayentries.dex.coreos.com`, memory mutex). `GarbageCollect` deletes
expired entries. `replay.Guard` separates `Prepare` (validation, no storage
access) from `Consume` (the insert); only a SHA-256 digest is stored, and
entries are kept five minutes past their window to tolerate clock skew
between replicas. `dex_replay_checks_total{namespace,result}` counts
decisions.

**Shared client authentication (`server/clientauth`).**

- `Parse` reads `client_secret_basic`, `client_secret_post`,
  `private_key_jwt` or `none` (client ID only). As before, the HTTP Basic
  header wins over `client_id` and `client_secret` in the form, which are
  then ignored. A client assertion is never combined with another method:
  assertion parameters next to a secret, a `client_id` naming another
  client than the assertion, or a repeated assertion parameter are
  `400 invalid_request` (RFC 6749 §2.3, RFC 7521 §4.2). A malformed Basic
  header is `401 invalid_client`.
- `Authenticator.Authenticate(ctx, creds, Requirement)` with
  `PublicAllowed` or `Required` returns the client, the method, and whether
  the client was **authenticated**. Only a confidential client that proved
  possession of its secret or key is authenticated; a public client is only
  identified, even with a matching secret. It keeps the rule of the fix
  below: a confidential client must authenticate, and one registered
  without a secret cannot.
- Every failure is `401 invalid_client` with the same description;
  `Challenge` adds `WWW-Authenticate: Basic realm="dex"` when the request
  used the Basic scheme (RFC 6749 §5.2). `HasCredentials` reports whether a
  request presents any credential. Storage errors are `server_error` and
  never fall back to treating the client as public.
- `Result.Finalize` consumes a `private_key_jwt` assertion's replay state at
  the end of the protected operation; for other methods it is a no-op.
- At the token endpoint, grants keep `RequiresClientAuth`. The shared phase
  authenticates a confidential client or identifies a public one and
  records the result in `Request.ClientAuth`; `client_credentials` and
  ID-JAG issuance check that the client authenticated instead of looking
  at its registration. A public client using `client_credentials` gets
  `400 unauthorized_client`, as before, even with a secret that matches
  its registration. `/device/code` uses the same component; `device_code`
  polling is unchanged.

**`private_key_jwt`.** `storage.Client.Authentication` holds the allowed
methods, the client's keys (`jwks` inline or `jwksURI`) and optional
`signingAlgs`. A client with a policy uses only the listed methods; a
`private_key_jwt`-only client needs no secret. Assertions must be compact
JWS with one signature, an asymmetric algorithm (never `none` or HMAC),
`typ` absent, `JWT` or `client-authentication+jwt`, a key from the client's
own registration (`jku`, `x5u`, `jwk` and `x5c` are ignored),
`iss == sub == client_id`, Dex's issuer as the sole audience (following the
audience rules of RFC 10070 §4), `exp` at most ten minutes ahead, `nbf` and
`iat` not in the future (one minute skew) and a `jti`. They are single-use
through the replay guard. `jwksURI` keys are fetched with a five-second
timeout, no redirects and a 64 KiB limit, cached for ten minutes, refetched
for an unknown `kid` at most every 30 seconds, and dropped after 30 minutes
of failed refetches.

**Behavior changes.** The component changes nothing for clients without an
authentication policy; its only new interpretation concerns the
`client_assertion` and `client_assertion_type` parameters, which Dex
ignored before. The stricter rules live in the two fix commits it builds
on, each proposed as its own pull request:

- *Follow RFC 6749 request syntax at the token endpoint*: a repeated
  parameter other than `resource` and `audience` is `400 invalid_request`;
  a missing `grant_type` is `invalid_request` instead of
  `unsupported_grant_type`; a malformed Basic header is
  `401 invalid_client` instead of falling back to form credentials; `401`
  answers to Basic requests carry the challenge.
- *Require confidential clients to authenticate*: a client registered
  without `public: true` and without a secret that sends only `client_id`,
  an empty `client_secret` or Basic with an empty password gets
  `401 invalid_client` at `/token` and `/device/code`.

**Its API and storage:** `staticClients[].authentication`;
`Client.authentication`, `ClientInfo.authentication`,
`UpdateClientReq.authentication`/`clear_authentication`; SQL column
`client.client_authentication`, an ent JSON field, a Kubernetes client
field; discovery lists `private_key_jwt` in
`token_endpoint_auth_methods_supported`.

### Backward Compatibility and Upgrade

**No breaking change by default.** With `oauth2.introspection.allowAnonymous`
unset or `true`, every caller that does not authenticate as a client with an
introspection permission (no credentials, credentials that fail, or no
permission) is answered exactly as before: its request is read as before and
every token is visible to it. Dex logs a deprecation warning at startup and
counts these requests in `dex_introspection_anonymous_requests_total{reason}`,
with `reason` one of `no_credentials`, `invalid_credentials` and
`no_permission`.

Only a client that an operator gives an introspection permission is held to
it, and it is held to it in both modes. A component that already sends
credentials today, which Dex ignored, is restricted to the tokens it lists
as soon as its client gets the permission.

Upgrade steps to the protected mode, for each component that calls
`/token/introspect`:

1. Create a confidential client for it (a secret or `private_key_jwt`).
2. Add `authorization.introspection` with `enabled: true` and the client IDs
   whose access tokens (and, only if needed, refresh tokens) it must see.
3. Configure the component to send its credentials, typically HTTP Basic.
   Most introspection libraries and API gateways support this.
4. Watch `dex_introspection_anonymous_requests_total` until it stops
   growing. `no_credentials` points to callers that send nothing,
   `invalid_credentials` to wrong credentials, `no_permission` to a missing
   permission.
5. Set `oauth2.introspection.allowAnonymous: false`.

In the protected mode, callers that do not authenticate get `401`
(challenged only when they used Basic); callers without the permission get
`403`; callers with a permission that does not list a token's client see
`{"active": false}`. The last case is silent by design; Dex logs
`"introspection: token not visible to caller"` with both client IDs to help
diagnose a missing list entry.

Other changes:

- Every response carries `Cache-Control: no-store` and `Pragma: no-cache`.
- A permitted caller's request follows RFC 6749 §3.2: `token=` (empty) is
  `400 invalid_request`, and a repeated `token` or `token_type_hint` is
  `400 invalid_request`. Anonymous requests are read as before.
- Storage: SQL runs one migration adding `client.client_authorization`; ent
  adds an optional field; no Kubernetes CRD change.
- Mixed versions: an old replica keeps answering anonymous callers about
  every token. Roll out completely before setting `allowAnonymous: false`
  and relying on the protection.
- Rollback: an older version ignores the stored policy and the
  `allowAnonymous` key (unless the `config_disallow_unknown_fields` feature
  flag makes it refuse the key) and answers anonymously again.

### Security Considerations

- **Default mode.** With `allowAnonymous: true` the endpoint is as open as
  today; the startup warning and the counter make that visible, and the
  protection below applies only to callers that hold a permission. The
  protected mode is what RFC 7662 §2.1 requires.
- **Token scanning** (RFC 7662 §4), in the protected mode, requires valid
  client credentials, and a caller can only confirm tokens of clients it is
  explicitly allowed to see.
- **No existence oracle.** A token a permitted caller may not see gets the
  same `200 {"active": false}` with no other field as an unknown token.
  Error responses never contain `active`.
- **Least privilege.** No wildcard, no implicit access to the caller's own
  tokens, refresh tokens only through a separate list.
- **Uniform authentication failures.** In the protected mode, unknown
  client, wrong credential, disallowed method and public client all produce
  the same `401` body. In the default mode a failed authentication is
  answered like an anonymous request.
- **Assertion replay.** A `private_key_jwt` assertion authenticates one
  introspection request on any replica; replay-store failures fail closed.
  A replayed assertion is never answered as its client.
- **No secrets in logs.** `TestIntrospectionCallerAuthorization` checks that
  no caller secret or token reaches the log.
- **Caching.** `no-store` keeps token metadata out of shared caches.
- **CORS.** The route stays CORS-enabled. A browser can only call it as a
  permitted caller with credentials of a confidential client, which a
  browser application should not hold.

### Testing

- `server/server_introspection_test.go`:
  - `TestIntrospectionCallerAuthorization` covers the protected mode
    (`allowAnonymous: false`): anonymous callers, wrong secrets,
    `client_id` only, public clients, authenticated callers without or with
    a disabled permission, visible and concealed access tokens,
    `client_secret_post`, own tokens not implicitly visible, refresh tokens
    needing their own list, unknown tokens, malformed Basic headers, empty
    and repeated parameters, `no-store`, the `WWW-Authenticate` challenge
    only for Basic requests, and logs free of secrets and tokens.
  - `TestIntrospectionAnonymousTransition` covers the default mode: callers
    without credentials, with `client_id` only, a wrong secret, an unknown
    client or no permission are answered about every token, without a
    challenge, and counted by reason; their requests are read as before
    (repeated and empty `token`); a permitted caller is held to its
    permission.
  - The existing introspection tests now call with an authorized caller.
- `server/introspection/introspection_test.go`: `TestVisible`.
- `server/clientauth/clientauth_test.go`: `TestHasCredentials` (what counts
  as a credential: Basic, well-formed or not, a non-empty `client_secret`,
  assertion parameters; not `client_id` alone, an empty secret or a Bearer
  header).
- `server/server_private_key_jwt_test.go`: `TestPrivateKeyJWTIntrospection`
  (assertion-authenticated callers, single use).
- `server/server_logout_test.go`: session-bound introspection tests with a
  caller that lists itself.
- `storage/clientauthorization_test.go` (validation),
  `cmd/dex/config_test.go` (static client validation, and
  `TestIntrospectionAllowAnonymous`: unset and `true` allow anonymous
  introspection, `false` turns it off),
  `server/apiserver/api_test.go` (create, update, keep and clear the policy),
  `server/discovery` tests, and the client conformance test on every backend.
- The dependency brings `server/clientauth` unit tests,
  `TestTokenEndpointClientAuthentication`, `TestPrivateKeyJWT`,
  `TestPrivateKeyJWTDeviceFlow`, `TestPrivateKeyJWTReplayAcrossReplicas`,
  `TestTokenEndpointParameters`, replay conformance tests, and a
  multi-instance replay race against real shared backends.

### Pull Request Plan

1. Replay protection primitive (`storage`, `server/replay`), wired to
   nothing.
2. Shared client authentication and `private_key_jwt`
   (`server/clientauth`), migrating the token and device endpoints. It
   builds on the two fixes above, which are proposed as separate pull
   requests and can be merged first.
3. Protected introspection (this DEP), with `allowAnonymous` defaulting to
   `true`.
4. In a later release, flip the default of `allowAnonymous` to `false`; in
   a release after that, remove the flag and the anonymous path.

### Risks and Mitigations

- **Operators never turn anonymous introspection off.** Mitigated by the
  startup warning, the counter, release notes and the planned flip of the
  default.
- **Breakage when the default flips.** Mitigated by the counter, which
  shows per reason which callers still need a client or a permission, and
  by the explicit `allowAnonymous: true` that keeps the old behavior for
  one more release.
- **Callers that already send credentials** are restricted to their lists
  once their client gets a permission. Mitigated by release notes and the
  info log line for concealed tokens.
- **Misconfigured visibility lists** look like inactive tokens. Mitigated by
  the info log line naming caller and token client.
- **Operational load of `private_key_jwt`.** Key fetching is bounded and
  cached; secret authentication remains available.
- **Stricter request syntax and client authentication at the token
  endpoint** come from the two fix pull requests, not from this change.

### Alternatives

- **Protect immediately, without a transition.** Refusing anonymous callers
  on upgrade, as an earlier draft proposed, would break every resource
  server that introspects today, with no way to see beforehand which
  callers are affected. The transition mode costs one code path and keeps
  the scanning hole open where it is left on, which the warning, the
  counter and the planned default flip address.
- **Refuse failing credentials already in the default mode.** Clearer for
  callers with a typo in their secret, but callers that send credentials
  Dex ignored so far (some libraries always send Basic) would break on
  upgrade. They are counted as `invalid_credentials` instead.
- **Authentication only, no visibility lists.** Simpler, but any client with
  a secret, including every application's own client, could read every
  token's metadata.
- **Implicit visibility of the caller's own tokens.** Convenient for single
  application setups, but grants a permission nobody configured. Listing
  itself is one line.
- **Wildcard `*`.** Rejected to keep visibility explicit; an operator can
  still list every client.
- **Bearer-token authentication of callers.** Allowed by RFC 7662, but
  needs a scope or audience model for introspection permission that Dex
  does not have.
- **Separate authentication code for introspection.** Would duplicate the
  token endpoint's credential handling and its `private_key_jwt` replay
  state.
- **Do nothing.** Dex keeps violating RFC 7662 §2.1 without a way to
  comply, and any network peer can validate stolen refresh tokens.

### Open Questions

- In which release should the default of `allowAnonymous` flip to `false`,
  and when should the flag be removed?
- Should callers whose credentials fail be refused already in the default
  mode, instead of being answered anonymously?
- Should anonymous requests also be logged per request above debug level,
  or is the counter enough?
- `403 unauthorized_client` for an authenticated caller without permission
  is not prescribed by RFC 7662. Is it preferable to `401 invalid_client`
  (which hides that the client exists) or to `400 unauthorized_client`?
- No gRPC call is added, so `apiVersion` is not increased. Should new
  `Client` fields also bump it, so API clients can detect support for
  `authorization`?
- Should visibility eventually be expressible by audience or resource
  instead of originating client?

## Future Improvements

- Further endpoint permissions in `ClientAuthorization` (for example for a
  future revocation endpoint).
- Audit events for introspection decisions using the
  [Audit Events](audit-events-2026-12-11.md) format.
- JWT-secured introspection responses (RFC 9701).
- Bearer-token or mTLS (RFC 8705) authentication of introspection callers.
- CEL-based visibility rules for dynamic setups.
