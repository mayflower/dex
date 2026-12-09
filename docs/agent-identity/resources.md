# Resource-bound API access tokens

Tracking: [mayflower/dex#1](https://github.com/mayflower/dex/issues/1) · Implemented in
[mayflower/dex#20](https://github.com/mayflower/dex/issues/20).

Dex can issue access tokens for a registered **protected resource** (an API).
A confidential service client names the resource with an
[RFC 8707](https://www.rfc-editor.org/rfc/rfc8707.html) resource indicator and
receives an [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068.html) JWT access
token whose audience is that resource. The resource validates the token
locally against Dex's JWKS, or through protected introspection.

This first slice covers the `client_credentials` grant. Interactive
authorization (#2), refresh, device and exchange slices reuse the same
contract later.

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
        grantTypes: [client_credentials]     # grant types that can issue resource-bound tokens
        scopes: [orders.read]                # subset of the resource's scopes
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
| `resource` with a grant that cannot issue resource-bound tokens yet (authorization code, refresh, device, password, token exchange for Dex tokens) | `invalid_target` |
| `resource` at `/auth` or `/device/code` | `invalid_target` |

Ignoring a resource indicator would issue a token without the audience
restriction the client asked for, so Dex rejects it instead. Clients that
send `resource` in interactive flows (for example MCP clients) are rejected
until #2 adds interactive resource authorization. Token exchange for an
ID-JAG keeps forwarding `resource` into the ID-JAG's `resource` claim: there
it names the resource of another authorization server, and Dex issues no
token for it.

## The token (RFC 9068)

Header `typ: at+jwt`, signed with Dex's signing keys. Claims:

| Claim | Value |
| --- | --- |
| `iss` | Dex issuer |
| `aud` | the resource identifier (a single string) |
| `client_id` | the requesting client |
| `sub` | the service principal in its existing namespace, the same `sub` as in client-credentials ID tokens |
| `scope` | the granted resource scopes, space-separated |
| `iat`, `exp` | lifetime from the resource, independent of the ID token lifetime |
| `jti` | unique identifier |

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
`invalid_scope`) record the resource but no granted scopes. Tokens and
secrets are never logged.
