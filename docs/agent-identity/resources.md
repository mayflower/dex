# Resource-bound API access tokens

Tracking: [mayflower/dex#1](https://github.com/mayflower/dex/issues/1) · Implemented in
[mayflower/dex#20](https://github.com/mayflower/dex/issues/20) (client credentials) and
[mayflower/dex#2](https://github.com/mayflower/dex/issues/2) (authorization code and consent) and
[mayflower/dex#3](https://github.com/mayflower/dex/issues/3) (refresh tokens).

Dex can issue access tokens for a registered **protected resource** (an API).
A confidential service client names the resource with an
[RFC 8707](https://www.rfc-editor.org/rfc/rfc8707.html) resource indicator and
receives an [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068.html) JWT access
token whose audience is that resource. The resource validates the token
locally against Dex's JWKS, or through protected introspection.

Three grants issue resource-bound tokens: `client_credentials` for a service
acting as itself, and `authorization_code` and the device authorization grant
for a user delegating API access to a client
([Interactive authorization](#interactive-authorization),
[device-flow.md](device-flow.md#api-resources)), with resource-bound refresh
tokens ([Refresh tokens](#refresh-tokens)). Exchange slices reuse the same
contract later. A resource may also accept RFC 9396 authorization details
that narrow a scope to single objects ([rar.md](rar.md)).

## Registering a resource

A resource has an **exact identifier**, the **scopes** it defines, an optional
**access-token lifetime** and explicit **grants**. Registering or managing a
resource grants nobody access to it. A resource without grants denies every
request.

```yaml
resources:
  - id: https://orders.example.com/api      # absolute URI, no fragment, ≤ 384 characters; compared byte for byte
    name: Orders API
    scopes: [orders.read, orders.write]
    accessTokenLifetime: 5m                  # 1m … 24h; default 10m; independent of expiry.idTokens
    requireDPoP: false                       # true: only DPoP-bound tokens (dpop.md)
    grants:
      - clientID: billing-service            # exactly one client; no wildcards
        grantTypes: [client_credentials]     # client_credentials, authorization_code, urn:ietf:params:oauth:grant-type:device_code, urn:ietf:params:oauth:grant-type:token-exchange (token-exchange.md), urn:ietf:params:oauth:grant-type:jwt-bearer (id-jag-acceptance.md)
        scopes: [orders.read]                # subset of the resource's scopes
      - clientID: orders-web                 # a user-facing client, through the code flow
        grantTypes: [authorization_code]
        scopes: [orders.read, orders.write]
    workloads:                               # agents of a trusted workload platform, no client (wag.md)
      - issuer: https://agents.example.com
        scopes: [orders.read]
        defaultScopes: [orders.read]
```

The configuration file takes `accessTokenLifetime` as a duration string
(`5m`). The gRPC API takes `Resource.access_token_lifetime_seconds`, an
integer number of seconds (`300`); `0` uses the default, and the same range
applies.

Resources from the configuration file are read-only. Resources managed at
runtime use the gRPC API: `CreateResource`, `GetResource`, `UpdateResource`
(replaces the resource and its grants), `DeleteResource` and `ListResources`.
Every storage backend persists them: memory, SQLite, Postgres, MySQL, ent,
etcd and Kubernetes (`oauthresources.dex.coreos.com`). gRPC mutations are
recorded as audit events ([audit.md](audit.md)).

Validation rejects:

- non-absolute or fragment-bearing identifiers;
- identity scopes as resource scopes (`openid`, `profile`, `email`, `groups`,
  `offline_access`, `federated:id`, cross-client scopes);
- duplicates, wildcard clients, and grant scopes the resource does not define;
- grant types that cannot issue resource-bound tokens;
- malformed token-exchange sources ([token-exchange.md](token-exchange.md#configuration));
- malformed workload grants ([wag.md](wag.md#local-authorization));
- lifetimes outside the allowed range.

## Requesting a token

```http
POST /token
Authorization: Basic YmlsbGluZy1zZXJ2aWNlOnNlY3JldA==
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials&resource=https%3A%2F%2Forders.example.com%2Fapi&scope=orders.read
```

```json
{"access_token": "eyJ…", "token_type": "Bearer", "expires_in": 300, "scope": "orders.read"}
```

No ID token and no refresh token are issued. The authorization is
**default-deny** and runs in the shared token-endpoint pipeline, after client
authentication:

| Request | Result |
| --- | --- |
| No `resource` | Unchanged OIDC behavior (identity scopes, ID token) |
| More than one `resource` | `invalid_target`: one token serves one resource |
| Malformed resource (relative, fragment) | `invalid_target` |
| Unknown resource, or no grant for this client and grant type | `invalid_target` (indistinguishable, so resources cannot be enumerated) |
| No scope, a scope outside the client's grant, or an identity scope | `invalid_scope` |
| The same scope more than once | Granted once, in the order of its first occurrence (the scope is a set, RFC 6749 §3.3) |
| Public client, missing or wrong credentials | `401 invalid_client` |
| `resource` with a grant that cannot issue resource-bound tokens (password) | `invalid_target` |
| `resource` with token exchange: exchanged under the grant's explicit exchange sources ([token-exchange.md](token-exchange.md)) | see there |
| `resource` at `/device/code` without a device-flow grant for the client | `invalid_target` |

Ignoring a resource indicator would issue a token without the audience
restriction the client asked for, so Dex rejects it instead. Token exchange for an
ID-JAG keeps forwarding `resource` into the ID-JAG's `resource` claim: there
it names the resource of another authorization server, and Dex issues no
token for it.

## Interactive authorization

A client obtains a resource-bound token on behalf of a user through the
authorization code flow, with `resource` on the authorization request:

```http
GET /auth?response_type=code&client_id=orders-web
   &redirect_uri=https%3A%2F%2Forders-web.example%2Fcb
   &scope=openid%20orders.read
   &resource=https%3A%2F%2Forders.example.com%2Fapi
   &code_challenge=…&code_challenge_method=S256&state=…
```

```http
POST /token
Authorization: Basic …
Content-Type: application/x-www-form-urlencoded

grant_type=authorization_code&code=…&code_verifier=…&redirect_uri=…
   &resource=https%3A%2F%2Forders.example.com%2Fapi
```

```json
{"access_token": "eyJ…", "token_type": "Bearer", "expires_in": 600, "scope": "orders.read", "id_token": "eyJ…"}
```

**Before any user interaction**, `/auth` checks the request against the same
policy as the token endpoint. Errors are redirected to the client:

| Request | Result |
| --- | --- |
| More than one `resource`, malformed resource | `invalid_target` |
| Unknown resource, or no `authorization_code` grant for this client | `invalid_target` |
| No resource scope, or a scope outside the client's grant | `invalid_scope` |
| `response_type` other than exactly `code` | `invalid_request` |
| Missing PKCE, or a method other than `S256` | `invalid_request` |
| Identity scopes (`email`, `profile`, …) without `openid` | `invalid_scope` |
| A resource scope without `resource` | `invalid_scope` (unchanged OIDC behavior) |

The requested scopes are split. **Identity scopes** (`openid`, `profile`,
`email`, `groups`, …) govern the ID token, whose audience remains the client.
**Resource scopes** become the access token's `scope`. `openid` is optional:
without it, Dex issues only the access token. `offline_access` asks for a
resource-bound refresh token and does not need `openid`.

**Consent is per user, client and resource.** The approval page names the
resource and lists its requested permissions separately from the identity
scopes. Approving stores the resource scopes, and `offline_access`, under the
client and resource. A consent for `read` (or offline access) on one resource
never covers a scope of the same name on another. Asking for more scope on the same resource asks again.
Revoking a client's consent (`RevokeConsent`) removes both its identity and
its resource consent. `skipApprovalScreen` does not skip this page: it
skips only the approval of identity scopes. A user approves a resource's
permissions at least once; a remembered consent for them (with sessions
enabled) then skips the page.

**Denied consent.** If the user denies the request, it ends, and the client
receives `access_denied` at its redirect URI, with `state` and `iss`
(RFC 6749 §4.1.2.1, RFC 9207), for resource and plain OpenID Connect
requests alike. For the device flow that redirect URI is Dex's own
`/device/callback`. Earlier versions showed an error page. Redirected errors
use the request's response mode: the query for `response_type=code`, the
fragment for response types that return a token from the authorization
endpoint.

**At the token endpoint:**

- The code fixes the resource. `resource` may be omitted or repeat the
  approved resource; any other value is `invalid_target` and leaves the code
  unused. A code issued without a resource cannot be redeemed for one.
- A `scope` parameter never broadens the approved scopes.
- Dex checks the resource policy again before consuming the code. When the
  client's grant no longer covers the approved scopes, the request fails with
  `invalid_grant`.
- The code is single use, and PKCE and client binding apply as usual. See
  [Authorization codes](#authorization-codes) for its lifetime and replay.
- The response carries the access token for the resource, an ID token only if
  `openid` was approved, and a refresh token only if `offline_access` was
  approved (and the connector supports refresh).

The access token's `sub` is the user's subject, the same value as in the ID
token. `auth_time` records the user's authentication, when Dex can vouch for
its time; `acr` and `amr` its verified context, when one was established
([step-up.md](step-up.md#tokens)).

## Refresh tokens

A refresh token from a resource authorization stores the **approved resource
and scopes**. They are the ceiling of every refresh and do not change when
the token rotates. A refresh returns a new access token for the same
resource, an ID token if `openid` is among the refreshed scopes, and the
rotated refresh token. The response's `scope` is the access token's scope.

```http
POST /token
Authorization: Basic …
Content-Type: application/x-www-form-urlencoded

grant_type=refresh_token&refresh_token=…
```

| Refresh request | Result |
| --- | --- |
| No `resource`, no `scope` | The stored resource and scopes |
| `resource` equal to the stored resource | Same as omitting it |
| Another resource, or more than one | `invalid_target` |
| `scope` that is a subset of the stored scopes | A narrower token for this response only; the stored ceiling is unchanged |
| `scope` with a scope that was not approved | `invalid_scope` |
| `scope` without any resource scope | `invalid_scope` |
| `resource` with a refresh token issued without one (an OIDC or legacy refresh token) | `invalid_target`: a refresh token never becomes a resource grant, even when its client has since been granted the resource |

**The current policy applies at every refresh.** Dex intersects the requested
resource scopes with the client's current grant for the resource through the
flow that approved the token (`authorization_code`, or the device code grant
for a token from the device flow):

- **Permission removed:** the refresh succeeds with the remaining scopes and
  reports them in `scope`. The access token carries only those.
- **No scope remains:** the refresh fails with `invalid_grant`, and the token
  is not rotated. The same applies when the resource is deleted or the client
  loses that grant.
- **Permission restored:** later refreshes regain it, but never beyond the
  stored approval. A scope the user never approved needs a new authorization.

The policy check runs before rotation. Every refresh reads the policy itself,
so concurrent refreshes of one token cannot restore a removed scope.
`resources.Permitted` is the policy hook that revocation and disablement
(#8) extend.

The existing refresh semantics apply:

- rotation, the reuse interval and reuse detection
  ([Rotation and reuse](#rotation-and-reuse));
- connector refresh, or cached identity when sessions are enabled;
- session binding: a client with `refreshTokenLifetime: session` loses its
  refresh token when the browser session ends; a standalone client keeps it;
- a deleted client cannot refresh (`invalid_client`).

Dex keeps **one refresh token per user, connector and client**, as before. A
new authorization for the same client replaces the previous refresh token,
whatever its resource. The admin API's `ListRefresh` reports each token's
`resource`. Dex points the user's offline session at the new token first and
deletes the replaced one only then. A failed issuance therefore leaves the
client's previous token working. Of two concurrent authorizations for one
client, the later one replaces the earlier one's token. A token replaced
this way is refused with `invalid_grant` and deleted at its next use.

### Rotation and reuse

Refresh tokens rotate on every refresh unless
`expiry.refreshTokens.disableRotation` is set. **Public clients always
rotate**, whatever `disableRotation` says. This covers registered public
clients and public [metadata clients](client-metadata.md). The MCP
authorization specification requires rotation for public clients, and
[RFC 9700 §4.14.2](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.14.2)
requires rotation or sender-constrained refresh tokens. DPoP-bound tokens of
public clients rotate as well. The MCP rule has no exception for them, and a
token issued without DPoP is bound by whoever first refreshes it with a
proof. `disableRotation` therefore only affects confidential clients.

**Reuse revokes the grant** (RFC 9700 §4.14.2). The token's ID stays the
same across rotation; only its secret changes. When a request presents a
known ID with the secret the last rotation replaced, after `reuseInterval`,
a replaced token is being used again. It counts only once the request passed
every other check of a redemption: the client's authentication and, for a
DPoP-bound token, a proof of the token's key, so a copied secret alone
cannot end a bound grant. Dex cannot tell
whether the legitimate client or an attacker sent it. It therefore deletes
the token, which ends the grant for whoever holds the current secret, and
answers `invalid_grant`. The same applies when two requests race to rotate one
token and the loser finds it already rotated: the winner's new token belongs
to the revoked grant, so the winner may be refused as well. The revocation is
made in storage, so it applies on every replica. Dex logs it at warning level
(`refresh token reuse detected, grant revoked`), and the request's audit
event names the grant's principal. `reuseInterval` is `3s` unless
configured, so a client that refreshes one token concurrently, for example
from two browser tabs, or retries a refresh whose response it lost, does not
lose its grant. Setting it to `0s` turns the interval off: such clients can
then lose their grant.
Within that interval the previous secret returns the current token instead.
Only the secret the last rotation replaced counts as reuse. Any other wrong
secret, and the legacy raw-ID form, which carries none, is refused without
revoking anything: a token's ID appears in logs and the admin API, and must
not let its holder end the grant. A secret older than the last rotation
cannot be told apart from a made-up one, so presenting it is refused without
revocation as well.

**Expiry.** `expiry.refreshTokens.validIfNotUsedFor` (inactivity) and
`absoluteLifetime` are unset by default, as upstream: a refresh token that is
not revoked stays valid. RFC 9700 §4.14.2 recommends expiring refresh tokens
after a period of inactivity. Set `validIfNotUsedFor` (for example `720h`)
when your clients refresh regularly. Dex does not set a default for public
clients either: rotation with reuse revocation already limits a stolen public
client token, and an inactivity limit that suits one deployment's clients
would end long-lived, legitimate sessions in another.

## Authorization codes

An authorization code is valid for **10 minutes**, the maximum
[RFC 6749 §4.1.2](https://www.rfc-editor.org/rfc/rfc6749.html#section-4.1.2)
recommends. Upstream Dex used 30 minutes. A code issued by an earlier version
keeps its 30-minute expiry ([upgrading.md](upgrading.md)). While such codes
exist, during the first 30 minutes after an upgrade, an authorization
control may treat a code that was issued before a revocation as issued after
it.

Redemption checks everything that has no side effects first: the client, the
redirection URI (`invalid_grant` on a mismatch, RFC 6749 §5.2), PKCE, the DPoP
binding, authorization controls, the resource policy and the connector. It
also signs the access and ID tokens before it consumes the code. A failure in
any of these steps, such as a connector that was removed or a signer
outage, leaves the code redeemable. Deleting the code is the atomic commit
point, so concurrent redemptions still yield tokens at most once. Only the
refresh token is stored after the commit. If storing it fails, the code is
spent and the request fails with `500 server_error`.

**Replay revokes the refresh token** (RFC 6749 §4.1.2). The refresh token
issued from a code has an ID derived from the code: a one-way hash, so the
ID reveals nothing about the code. When the client the code was issued to
presents it again within the code's lifetime, Dex finds that token and
revokes it, even after it has rotated. The answer is still `invalid_grant`.
Access and ID tokens are self-contained JWTs and stay valid until they
expire. A replay after the code's lifetime revokes nothing: by then the code
may have leaked into logs or browser history, and replaying it should not end
the user's grant. A replay that races the first redemption can find the
refresh token not yet stored and revokes nothing either.

**Introspection:** a resource-bound refresh token is visible only to callers
that list its client in `refreshTokenClients`, never through
`accessTokenResources`. The response adds `resource` and `scope`: the stored
approval under the current resource policy, which is what a refresh would
grant now. When the policy no longer permits any of it (the resource or the
client's grant was removed, or none of its scopes remain), the refresh would
fail and the token is reported inactive.

**Upgrade:** existing refresh tokens are stored without a resource. They keep
their OIDC behavior and cannot be turned into resource grants. The upgrade
notes of all features are in [upgrading.md](upgrading.md).

## Errors

| Error | Cause |
| --- | --- |
| `invalid_target` | more than one `resource`, a malformed one, an unknown resource, no grant for the client and grant type (indistinguishable), a grant type that cannot issue resource-bound tokens, a resource other than the one a code or refresh token fixes, or a `resource` on a refresh token issued without one |
| `invalid_scope` | no resource scope, a scope outside the client's grant or the stored approval, an identity scope as a resource scope, identity scopes without `openid` at `/auth`, a resource scope without `resource` |
| `invalid_request` | at `/auth`: a `response_type` other than `code`, or PKCE missing or not `S256` |
| `invalid_grant` | the client's grant no longer covers the approved scopes of a code, or no scope of a refresh token remains; a replaced or reused refresh token; a replayed code |
| `access_denied` | the user denied consent |
| `401 invalid_client` | a public client, missing or wrong credentials, or a deleted client refreshing |

## The token (RFC 9068)

Header `typ: at+jwt`, signed with Dex's signing keys. Claims:

| Claim | Value |
| --- | --- |
| `iss` | Dex issuer |
| `aud` | the resource identifier (a single string) |
| `client_id` | the requesting client |
| `sub` | client credentials: the service principal, the same `sub` as in client-credentials ID tokens; authorization code: the user, the same `sub` as in the ID token |
| `scope` | the granted resource scopes, space-separated |
| `iat`, `exp` | lifetime from the resource, independent of the ID token lifetime |
| `jti` | unique identifier |
| `auth_time` | authorization code only: when the user authenticated, if evidenced ([step-up.md](step-up.md#tokens)) |
| `acr`, `amr` | authorization code only: the verified authentication context class and methods ([step-up.md](step-up.md)) |
| `cnf` | DPoP-bound tokens only: `{"jkt": "<key thumbprint>"}` ([dpop.md](dpop.md)) |

The token carries no identity claims. A client's `clientCredentialsClaims`
groups confer no API permission. The token construction is separate from the
ID token model. An internal authorization without an OAuth client (a future
workload profile) cannot be encoded in this client-bound profile.

## Validating at the resource

`tokens.APIAccessTokenValidator` implements the resource-side checks of RFC 9068 §4:

- `typ` must be `at+jwt`;
- the signature must verify against the issuer's keys (for example `oidc.NewRemoteKeySet` on `jwks_uri`);
- `iss` must match exactly;
- `aud` must be exactly the expected resource;
- `client_id`, `sub` and `jti` must be present;
- `exp` and `iat` are checked with 30 seconds of leeway.

The validator rejects ID tokens, legacy (ID-token-shaped) access tokens,
ID-JAGs and tokens for other resources. Dex's own endpoints apply the same
separation:

- `/userinfo` rejects resource-bound tokens, because they are not issued for Dex.
- Every ID-token verifier rejects `at+jwt`.

## Introspection

[Protected introspection](introspection.md) recognizes resource-bound tokens.
It reports `client_id` from the `client_id` claim and never infers it from the
audience. The response also carries `aud` (the resource), `scope`, `sub`,
`jti`, `iat` and `exp`.

Visibility is decided by the **resource**: the caller must list it in
`authorization.introspection.accessTokenResources`. Listing the originating
client in `accessTokenClients` does **not** reveal resource-bound tokens. A
token whose resource or client has been deleted introspects as inactive.

```yaml
staticClients:
  - id: orders-api                       # the resource server
    secret: orders-api-secret
    authorization:
      introspection:
        enabled: true
        accessTokenResources: [https://orders.example.com/api]
```

## Audit

Token decisions record the requested resource (`resource`) together with the
requested and granted scopes ([audit.md](audit.md)). Denials (`invalid_target`,
`invalid_scope`) record the resource but no granted scopes. In the code flow,
`authorize` and `consent` events carry the resource. Refresh decisions record
the stored resource, even when the request omits it. A rejected authorization
request records the claimed client as `attempted_client_id`. A token event
records the resource from the code, even when the token request omits it.
Tokens, codes and secrets are never logged.
