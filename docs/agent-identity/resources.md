# Resource-bound API access tokens

Tracking: [mayflower/dex#1](https://github.com/mayflower/dex/issues/1) · Implemented in
[mayflower/dex#20](https://github.com/mayflower/dex/issues/20) (client credentials) and
[mayflower/dex#2](https://github.com/mayflower/dex/issues/2) (authorization code and consent).

Dex can issue access tokens for a registered **protected resource** (an API).
A confidential service client names the resource with an
[RFC 8707](https://www.rfc-editor.org/rfc/rfc8707.html) resource indicator and
receives an [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068.html) JWT access
token whose audience is that resource. The resource validates the token
locally against Dex's JWKS, or through protected introspection.

Two grants issue resource-bound tokens: `client_credentials` for a service
acting as itself, and `authorization_code` for a user delegating API access
to a client ([Interactive authorization](#interactive-authorization)).
Refresh, device and exchange slices reuse the same contract later.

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
    grants:
      - clientID: billing-service            # exactly one client; no wildcards
        grantTypes: [client_credentials]     # client_credentials and/or authorization_code
        scopes: [orders.read]                # subset of the resource's scopes
      - clientID: orders-web                 # a user-facing client, through the code flow
        grantTypes: [authorization_code]
        scopes: [orders.read, orders.write]
```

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
- grant types that cannot issue resource-bound tokens yet;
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
| Public client, missing or wrong credentials | `401 invalid_client` |
| `resource` with a grant that cannot issue resource-bound tokens yet (refresh, device, password, token exchange for Dex tokens) | `invalid_target` |
| `resource` at `/device/code` | `invalid_target` |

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
| `offline_access` | `invalid_scope` (resource-bound refresh tokens are not supported yet) |
| A resource scope without `resource` | `invalid_scope` (unchanged OIDC behavior) |

The requested scopes are split. **Identity scopes** (`openid`, `profile`,
`email`, `groups`, …) govern the ID token, whose audience remains the client.
**Resource scopes** become the access token's `scope`. `openid` is optional:
without it, Dex issues only the access token.

**Consent is per user, client and resource.** The approval page names the
resource and lists its requested permissions separately from the identity
scopes. Approving stores the resource scopes under the client and resource,
so a consent for `read` on one resource never covers a scope of the same
name on another. Asking for more scope on the same resource asks again.
Revoking a client's consent (`RevokeConsent`) removes both its identity and
its resource consent.

**At the token endpoint:**

- The code fixes the resource. `resource` may be omitted or repeat the
  approved resource; any other value is `invalid_target` and leaves the code
  unused. A code issued without a resource cannot be redeemed for one.
- A `scope` parameter never broadens the approved scopes.
- Dex checks the resource policy again before consuming the code. When the
  client's grant no longer covers the approved scopes, the request fails with
  `invalid_grant`.
- The code is single use, and PKCE and client binding apply as usual.
- The response carries the access token for the resource, an ID token only if
  `openid` was approved, and no refresh token.

The access token's `sub` is the user's subject, the same value as in the ID
token. `auth_time` records the user's authentication.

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
| `auth_time` | authorization code only: when the user authenticated |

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
`authorize` and `consent` events carry the resource. A rejected authorization
request records the claimed client as `attempted_client_id`. A token event
records the resource from the code, even when the token request omits it.
Tokens, codes and secrets are never logged.
