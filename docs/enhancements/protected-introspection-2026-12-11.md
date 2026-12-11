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

This DEP proposes that every introspection caller must **authenticate as a
confidential client** (`client_secret_basic`, `client_secret_post` or
`private_key_jwt`) and hold an **explicit permission**,
`authorization.introspection`, which also lists **whose tokens it may see**:
access tokens and refresh tokens separately, by originating client. A token
the caller may not see is answered exactly like an inactive one.

This is a **breaking change**: anonymous introspection stops working, with
no compatibility switch in the prepared implementation. A transition option
is discussed under [Alternatives](#alternatives) and
[Open Questions](#open-questions).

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

- Require caller authentication with the same methods and the same code as
  the token endpoint, including `private_key_jwt`.
- Separate "may call the endpoint" from "may see this token".
- Default deny: no permission without explicit configuration, no wildcard,
  not even a caller's own tokens unless it lists itself.
- Keep refresh-token visibility separate from access-token visibility.
- Never reveal that a token exists to a caller that may not see it.
- Follow RFC 6749 §3.2 request syntax (empty means omitted, no repeated
  parameters) and mark every response `no-store`.
- Advertise the accepted methods in discovery.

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

Responses:

| Situation | Response |
|---|---|
| no, invalid or malformed credentials; a public client identified only by `client_id` | `401 invalid_client`, `WWW-Authenticate: Basic realm="dex"` |
| authenticated, but no `authorization.introspection` or `enabled: false` | `403 unauthorized_client` |
| `token` missing or empty, any parameter repeated | `400 invalid_request` |
| token unknown, expired, revoked, or issued to a client not listed for its class | `200 {"active": false}` |
| token active and its client listed for its class | `200` with the unchanged active response |

Every response carries `Cache-Control: no-store` and `Pragma: no-cache`.

Discovery adds:

```json
"introspection_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "private_key_jwt"],
"introspection_endpoint_auth_signing_alg_values_supported": ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"]
```

`none` is never listed for introspection.

`examples/config-dev.yaml` gives `example-app` a policy listing itself for
both token classes, so the example app's token tool keeps working.

### Implementation Details/Notes/Constraints

#### Request pipeline (`server/introspection`)

```go
func (h *Handler) handle(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Cache-Control", "no-store"); w.Header().Set("Pragma", "no-cache")
    // POST only; parse form; oauth2.NormalizeParams: empty = omitted, repeats = invalid_request

    // 1. Authenticate: clientauth.Parse + Authenticator.Authenticate(..., clientauth.Required)
    //    -> 401 invalid_client + clientauth.Challenge on failure
    // 2. Authorize the call: caller.CanCallIntrospection()
    //    -> 403 unauthorized_client
    //    Result.Finalize(ctx): consume a private_key_jwt assertion now,
    //    before any answer (an inactive one included)
    // 3. Inspect the token as before (signature, expiry, refresh lookup, sessions)
    // 4. Disclose: Visible(caller.Authorization.Introspection,
    //                      VerifiedToken{Class: tokenType, ClientID: introspect.ClientID})
    //    -> otherwise the same 200 {"active": false} as an unknown token
}
```

- `Handler.ClientAuth` is the server-wide `*clientauth.Authenticator`, shared
  with the token and device endpoints, so `private_key_jwt` assertions and
  their replay state are verified identically. If nil, a secret-only
  authenticator over the handler's storage is used.
- `Visible` is default deny: the policy must be enabled and the token's
  originating client listed for the token's class (`AccessTokenClients` or
  `RefreshTokenClients`). A token without a client ID is never visible.
- `VerifiedToken` is the normalized context of a verified active token, so a
  future token format supplies its class and client there instead of
  re-implementing caller checks.
- The assertion is consumed only after the permission check, so an assertion
  presented by a client without permission is not used up, and before any
  answer, so a replayed assertion never receives one.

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

Protected introspection reuses a component prepared as a separate change
(two commits: a replay protection primitive, then shared client
authentication). It is a prerequisite and would be proposed first. Its
relevant parts:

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
  `private_key_jwt` or `none` (client ID only). It rejects more than one
  method, two different client IDs, repeated credential parameters and
  malformed Basic headers instead of resolving them by precedence.
- `Authenticator.Authenticate(ctx, creds, Requirement)` with
  `PublicAllowed` or `Required` returns the client, the method, and whether
  the client was **authenticated**. Only a confidential client that proved
  possession of its secret or key is authenticated; a public client is only
  identified, even with a matching secret. A confidential client without a
  registered secret can no longer authenticate with an empty one.
- Every failure is `401 invalid_client` with the same description;
  `Challenge` adds `WWW-Authenticate: Basic realm="dex"`. Storage errors are
  `server_error` and never fall back to treating the client as public.
- `Result.Finalize` consumes a `private_key_jwt` assertion's replay state at
  the end of the protected operation; for other methods it is a no-op.
- At the token endpoint, grants declare `ClientAuthNone`,
  `ClientAuthPublicAllowed` or `ClientAuthRequired` instead of
  `RequiresClientAuth`; `client_credentials` and ID-JAG require an
  authenticated client. `/device/code` uses the same component.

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

**Its own behavior changes** (relevant when upgrading both together):

- A client registered without `public: true` and without a secret that
  sends only `client_id` gets `401 invalid_client`.
- Credentials in both the Basic header and the form, conflicting
  `client_id` values, repeated parameters, and assertions next to a secret
  are `400 invalid_request`; a malformed Basic header is
  `401 invalid_client`.
- A missing `grant_type` is `invalid_request`.
- A public client with a registered secret using `client_credentials` gets
  `401 invalid_client` instead of `400 unauthorized_client`.

**Its API and storage:** `staticClients[].authentication`;
`Client.authentication`, `ClientInfo.authentication`,
`UpdateClientReq.authentication`/`clear_authentication`; SQL column
`client.client_authentication`, an ent JSON field, a Kubernetes client
field; discovery lists `private_key_jwt` in
`token_endpoint_auth_methods_supported`.

### Backward Compatibility and Upgrade

**Breaking change.** Anonymous introspection stops working when this is
deployed. There is no compatibility switch in the prepared implementation.

Upgrade steps for each component that calls `/token/introspect`:

1. Create a confidential client for it (a secret or `private_key_jwt`).
2. Add `authorization.introspection` with `enabled: true` and the client IDs
   whose access tokens (and, only if needed, refresh tokens) it must see.
3. Configure the component to send its credentials, typically HTTP Basic.
   Most introspection libraries and API gateways support this.
4. Deploy Dex.

Callers that stay anonymous get `401`; callers without the permission get
`403`; callers with a permission that does not list a token's client see
`{"active": false}`. The last case is silent by design; Dex logs
`"introspection: token not visible to caller"` with both client IDs to help
diagnose a missing list entry.

Other changes:

- `token=` (empty) is now `400 invalid_request`; a repeated `token` or
  `token_type_hint` is `400 invalid_request`.
- Responses carry `Cache-Control: no-store`.
- Storage: SQL runs one migration adding `client.client_authorization`; ent
  adds an optional field; no Kubernetes CRD change.
- Mixed versions: an old replica keeps answering anonymous callers. Roll out
  completely before relying on the protection.
- Rollback: an older version ignores the stored policy and answers
  anonymously again.

### Security Considerations

- **Token scanning** (RFC 7662 §4) requires valid client credentials, and a
  caller can only confirm tokens of clients it is explicitly allowed to see.
- **No existence oracle.** A token the caller may not see gets the same
  `200 {"active": false}` with no other field as an unknown token. Error
  responses never contain `active`.
- **Least privilege.** No wildcard, no implicit access to the caller's own
  tokens, refresh tokens only through a separate list.
- **Uniform authentication failures.** Unknown client, wrong credential,
  disallowed method and public client all produce the same `401` body.
- **Assertion replay.** A `private_key_jwt` assertion authenticates one
  introspection request on any replica; replay-store failures fail closed.
- **No secrets in logs.** `TestIntrospectionCallerAuthorization` checks that
  no caller secret or token reaches the log.
- **Caching.** `no-store` keeps token metadata out of shared caches.
- **CORS.** The route stays CORS-enabled. A browser can only call it with
  credentials of a confidential client, which a browser application should
  not hold.

### Testing

- `server/server_introspection_test.go`:
  `TestIntrospectionCallerAuthorization` covers anonymous callers, wrong
  secrets, `client_id` only, public clients, authenticated callers without or
  with a disabled permission, visible and concealed access tokens,
  `client_secret_post`, own tokens not implicitly visible, refresh tokens
  needing their own list, unknown tokens, malformed Basic headers, empty and
  repeated parameters, `no-store`, the `WWW-Authenticate` challenge, and logs
  free of secrets and tokens. The existing introspection tests now call with
  an authorized caller.
- `server/introspection/introspection_test.go`: `TestVisible`.
- `server/server_private_key_jwt_test.go`: `TestPrivateKeyJWTIntrospection`
  (assertion-authenticated callers, single use).
- `server/server_logout_test.go`: session-bound introspection tests with a
  caller that lists itself.
- `storage/clientauthorization_test.go` (validation),
  `cmd/dex/config_test.go` (static client validation),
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
   (`server/clientauth`), migrating the token and device endpoints.
3. Protected introspection (this DEP).
4. Optional: the transition flag described below, if maintainers want a
   deprecation release.

### Risks and Mitigations

- **Silent breakage of resource servers.** Every anonymous caller fails
  after the upgrade. Mitigated by the `401` challenge, release notes with
  the upgrade steps above, and optionally a transition release.
- **Misconfigured visibility lists** look like inactive tokens. Mitigated by
  the info log line naming caller and token client.
- **Operational load of `private_key_jwt`.** Key fetching is bounded and
  cached; secret authentication remains available.
- **Breaking changes.** Anonymous introspection removed; stricter request
  syntax; and, through the dependency, stricter client authentication at the
  token endpoint.

### Alternatives

- **Transition option: opt-in anonymous acceptance with a deprecation
  warning.** A server-wide flag (for example
  `oauth2.introspection.allowAnonymous: true`; the name is illustrative and
  not implemented) would let requests without credentials through with
  today's behavior (every token visible), log a deprecation warning per
  request and count them in a metric, while authenticated callers are
  already subject to their policies. It would be removed one or two releases
  later. It eases upgrades, but keeps the scanning hole open on every
  deployment that sets it, and splits behavior into two code paths. It is
  not part of the prepared change and could be added on top of it without
  changing the authenticated path.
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
- **Do nothing.** Dex keeps violating RFC 7662 §2.1, and any network peer
  can validate stolen refresh tokens.

### Open Questions

- Should a transition release ship the opt-in anonymous flag described
  above, and for how many releases?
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
