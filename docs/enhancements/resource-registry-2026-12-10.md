# Dex Enhancement Proposal (DEP) - 2026-12-10 - Resource Registry and Resource-Bound Access Tokens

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
    - [Pull Request Plan](#pull-request-plan)
    - [Open Questions](#open-questions)
    - [Risks and Mitigations](#risks-and-mitigations)
    - [Alternatives](#alternatives)
- [Future Improvements](#future-improvements)

## Summary

Dex issues tokens for its clients: the ID token and the access token both
name the client as their audience. Dex has no notion of the APIs those
clients call. This DEP proposes a **resource registry**: operators register
protected resources (APIs, MCP servers) with an exact identifier, the scopes
they define and explicit per-client grants. A client names a resource with an
[RFC 8707] resource indicator and receives an [RFC 9068] JWT access token
whose audience is that resource. The resource binding is carried through
authorization requests, codes, refresh tokens and device codes, consent is
recorded per client **and** resource, and resource servers validate the token
locally or through [RFC 7662] introspection limited to the resources they
govern. Token exchange ([RFC 8693]) can turn a resource token into a token
for another resource under explicit scope mappings.

While no resource is registered, Dex ignores resource indicators as it does
today, so the change alters nothing for deployments that do not use it.

The proposal comes with an implementation, split into the pull requests
described in the [Pull Request Plan](#pull-request-plan).

[RFC 8707]: https://www.rfc-editor.org/rfc/rfc8707.html
[RFC 9068]: https://www.rfc-editor.org/rfc/rfc9068.html
[RFC 7662]: https://www.rfc-editor.org/rfc/rfc7662.html
[RFC 8693]: https://www.rfc-editor.org/rfc/rfc8693.html

## Context

- [DEP #2812 Token Exchange](token-exchange-2023-02-03-%232812.md) left
  "authorization checks based on targeted resources" (RFC 8693 §2.1.1) out
  of scope. This DEP supplies the resource model those checks need.
- [DEP #4600 ID-JAG](id-jag-2026-03-02%234600.md) forwards `resource` into
  the ID-JAG for a *foreign* authorization server. Today that is the only
  place Dex reads the `resource` parameter (`server/grants/grants.go` parses
  it; only `server/grants/idjag.go` uses it).
- [#3387 Implement token introspection](https://github.com/dexidp/dex/issues/3387)
  added `/token/introspect`. Protected introspection (authenticated callers
  with an explicit `authorization.introspection` policy) is the prerequisite
  pull request of this DEP.
- [#4444 Support RFC 8414](https://github.com/dexidp/dex/issues/4444) and
  [#4836 RFC 8252 loopback port flexibility](https://github.com/dexidp/dex/issues/4836)
  come from the same use case: MCP clients that use Dex as their
  authorization server. The [MCP authorization specification] requires
  clients to send `resource` on authorization and token requests and
  requires the server to issue tokens for that resource only.

[MCP authorization specification]: https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization

## Motivation

### Goals/Pain

Dex today behaves as follows:

- **Access tokens are client tokens.** `tokens.Issuer.SignAccessToken` builds
  the access token from the ID-token model: `aud` is the client, and only
  clients with an ID-JAG policy get `typ: at+jwt`. An API that accepts Dex
  access tokens must either trust every token for any client it knows, or
  maintain its own client-to-API mapping. Nothing stops a token obtained by
  client A for API X from being replayed at API Y that also trusts client A.
- **`resource` is ignored.** A client that asks for a token for
  `https://orders.example.com/api` receives an ordinary token and has no way
  to tell that the audience restriction it asked for was not applied.
- **Scopes are identity scopes.** `/auth` requires `openid`
  (`server/authflow/request.go`), and there is no place to declare API
  scopes, who may request them, or for how long tokens live. Access tokens
  live as long as ID tokens (`expiry.idTokens`, default 24h).
- **Consent is per client.** `UserIdentity.Consents` maps a client to
  approved scopes. Two APIs that both define `read` cannot be told apart.

Goals:

- A registry of protected resources (`resources` in the configuration file,
  gRPC CRUD, storage in every backend), where **registering a resource grants
  nothing**: access comes only from explicit per-client grants.
- RFC 8707 resource indicators at `/auth`, `/device/code` and the token
  endpoint, with a single, shared, default-deny policy check.
- RFC 9068 JWT access tokens for a resource, with their own lifetime and a
  separate construction path from ID tokens.
- The resource binding persisted in authorization requests, codes, refresh
  tokens (across rotation), device codes and offline-session references, so
  a code, device code or refresh token can never be redeemed for another
  resource or more scope.
- Consent per user, client and resource, with resource permissions shown on
  the approval page.
- Introspection for resource servers: visibility of resource-bound tokens
  only to the callers that govern the resource.
- A resource-side validator (`tokens.APIAccessTokenValidator`) implementing
  RFC 9068 §4, usable by Go resource servers and by Dex's own tests.
- Token exchange between resources, and from upstream identity evidence,
  under explicit per-grant rules.

### Non-goals

- Changing tokens for requests **without** `resource`. OIDC flows keep their
  ID token and their client-audience access token.
- Multiple resources per token. RFC 8707 permits several `resource`
  parameters; Dex rejects more than one (`invalid_target`). One token serves
  one resource.
- A policy language. Grants are static lists; CEL-based grant conditions
  ([CEL DEP](cel-expressions-2026-02-28.md)) are a future improvement.
- Rich Authorization Requests ([RFC 9396]), sender-constrained tokens (DPoP,
  [RFC 9449]) and step-up authentication ([RFC 9470]) per resource; see
  [Future Improvements](#future-improvements).
- Protected Resource Metadata ([RFC 9728]). It is served by the resource
  server, not by Dex.
- RFC 8414 authorization server metadata (tracked by #4444).
- Delegation (`act`, actor tokens) in token exchange.

[RFC 9396]: https://www.rfc-editor.org/rfc/rfc9396.html
[RFC 9449]: https://www.rfc-editor.org/rfc/rfc9449.html
[RFC 9470]: https://www.rfc-editor.org/rfc/rfc9470.html
[RFC 9728]: https://www.rfc-editor.org/rfc/rfc9728.html

## Proposal

### User Experience

#### Registering a resource

```yaml
resources:
  - id: https://orders.example.com/api     # absolute URI, no fragment, at most 384 characters; compared byte for byte
    name: Orders API
    scopes: [orders.read, orders.write]
    accessTokenLifetime: 5m                # 1m to 24h; default 10m; independent of expiry.idTokens
    grants:
      - clientID: billing-service          # exactly one client, no wildcards
        grantTypes: [client_credentials]
        scopes: [orders.read]              # a subset of the resource's scopes
      - clientID: orders-web
        grantTypes: [authorization_code]
        scopes: [orders.read, orders.write]
      - clientID: orders-tv
        grantTypes: ["urn:ietf:params:oauth:grant-type:device_code"]
        scopes: [orders.read]
```

Resources from the configuration file are read-only. Resources managed at
runtime use new gRPC calls: `CreateResource`, `GetResource`, `UpdateResource`
(replaces the resource including its grants), `DeleteResource` and
`ListResources`. The gRPC API takes the lifetime as
`access_token_lifetime_seconds`. A configured resource shadows a stored one
with the same ID.

Validation (`storage.Resource.Validate`) rejects non-absolute or
fragment-bearing identifiers, identity scopes as resource scopes (`openid`,
`profile`, `email`, `groups`, `offline_access`, `federated:id`,
`audience:server:client_id:*`), duplicate scopes, wildcard clients, grant
scopes the resource does not define, grant types that cannot issue
resource-bound tokens, malformed token-exchange sources and lifetimes
outside 1m to 24h.

#### Service clients

```http
POST /token
Authorization: Basic YmlsbGluZy1zZXJ2aWNlOnNlY3JldA==
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials&resource=https%3A%2F%2Forders.example.com%2Fapi&scope=orders.read
```

```json
{"access_token": "eyJ…", "token_type": "Bearer", "expires_in": 300, "scope": "orders.read"}
```

No ID token and no refresh token. While no resource is registered (neither
in the configuration nor through the API), `resource` is ignored at every
endpoint, as before, and none of the rows below apply. Once a resource is
registered, the policy is default-deny:

| Request | Result |
| --- | --- |
| No `resource` | Unchanged OIDC behavior |
| More than one `resource`, or a malformed one | `invalid_target` |
| Unknown resource, or no grant for this client and grant type | `invalid_target` (indistinguishable, so resources cannot be enumerated) |
| No scope, a scope outside the grant, or an identity scope | `invalid_scope` |
| Public client | `400 unauthorized_client`, as for client credentials without a resource |
| Missing or wrong credentials | `401 invalid_client` |
| `resource` with a grant that cannot issue resource-bound tokens (`password`) | `invalid_target` |

#### Users through the code flow

```http
GET /auth?response_type=code&client_id=orders-web&redirect_uri=…
   &scope=openid%20orders.read%20offline_access
   &resource=https%3A%2F%2Forders.example.com%2Fapi
   &code_challenge=…&code_challenge_method=S256&state=…
```

- `/auth` checks the resource policy **before** any user interaction and
  redirects `invalid_target` or `invalid_scope` to the client.
- Resource requests require `response_type=code` and S256 PKCE
  (`invalid_request` otherwise).
- Requested scopes are split. Identity scopes govern the ID token, whose
  audience stays the client. Resource scopes become the access token's
  `scope`. `openid` is optional for resource requests: without it, no ID
  token is issued. `offline_access` requests a resource-bound refresh token.
- The approval page names the resource and lists its permissions separately
  from identity scopes. Consent is stored per client and resource. A consent
  for `read` on one resource never covers `read` on another, and asking for
  more scope asks again. `skipApprovalScreen` skips only the approval of
  identity scopes: a user approves a resource's permissions at least once;
  a remembered consent for them (with sessions enabled) then skips the page.
  `RevokeConsent` removes identity and resource consent.
- A user who denies the approval of a resource request ends the request:
  the client receives `access_denied` at its redirect URI, with `state`
  (RFC 6749 §4.1.2.1). Requests without a resource keep the existing error
  page.
- At the token endpoint the code fixes the resource. `resource` may be
  omitted or repeat the approved one; any other value is `invalid_target`
  and leaves the code unused. `scope` never broadens. The resource policy is
  checked again before the code is consumed.

#### Refresh tokens

A resource-bound refresh token stores the approved resource and scopes as
the ceiling of every refresh. Each refresh intersects that ceiling with the
client's **current** grant: a removed permission narrows the next access
token, no remaining scope is `invalid_grant` (without rotating the token),
and a restored permission comes back, but never beyond the original
approval. A refresh token issued without a resource can never be redeemed
for one, even if its client is granted the resource later. `ListRefresh`
reports each token's resource.

#### Devices

The device flow builds on a prerequisite fix of the device flow itself
(`fix(device): issue device flow tokens to the polling client, not at
approval`): the device code is bound to the requesting client and scopes, Dex
starts the user's authorization request itself with a PKCE challenge whose
verifier never leaves Dex, records the resulting authorization code against
the device code, and mints the tokens only when the bound client polls with
its own authentication.

On top of that, `/device/code` accepts `resource`, checked against the
resource's grant for `urn:ietf:params:oauth:grant-type:device_code`. The
binding records the resource, the approval must be for exactly that
resource, and a poll may repeat but not change it (nor, for a resource
device code, the scopes). The poll redeems the code under the policy current
at that time. A refresh token from the device flow records the device grant
type, so withdrawing the device-flow grant ends its refreshes.

#### Token exchange

```yaml
resources:
  - id: https://ledger.example.com/api
    scopes: [ledger.read, ledger.write]
    grants:
      - clientID: gateway
        grantTypes: ["urn:ietf:params:oauth:grant-type:token-exchange"]
        scopes: [ledger.read]
        tokenExchange:
          - resource: https://frontend.example.com/api   # Dex tokens for this resource
            scopeMappings:
              - source: fe.orders
                target: [ledger.read]
          - connectorID: corp                            # upstream ID tokens verified by a connector
            audiences: [gateway-upstream]
            scopes: [ledger.read]
```

A token-exchange request with `resource` exchanges a subject token for an
RFC 9068 token for that resource. The client must authenticate. A Dex
resource token as subject yields only the target scopes its own scopes are
mapped to; scope names are never matched. An upstream ID token verified by a
connector proves only who the subject is and yields exactly the source's
scopes, and only when it was issued to one of the listed audiences. The
issued token keeps the subject token's subject and does not outlive it. No
refresh token and no ID token are issued, and actor tokens are refused. The
issued token records the Dex tokens it was exchanged from (`exchanged_from`,
at most four hops): once the client or the resource of any of them is
deleted, introspection reports it inactive and it can no longer be
exchanged. Without `resource`, token exchange behaves as today.

#### The token

Header `typ: at+jwt`, signed with Dex's existing signer:

| Claim | Value |
| --- | --- |
| `iss` | Dex issuer |
| `aud` | the resource identifier (a single string) |
| `client_id` | the requesting client |
| `sub` | client credentials: the same subject as in client-credentials ID tokens; user flows: the user's subject, the same as in the ID token |
| `scope` | the granted resource scopes |
| `iat`, `exp`, `jti` | lifetime from the resource; unique ID |
| `auth_time` | user flows: when the user authenticated |
| `exchanged_from` | token exchange: client, resource and `iat` of each Dex token it was exchanged from |

The token carries no identity claims, and a client's
`clientCredentialsClaims` groups confer no API permission. `/userinfo`
rejects resource-bound tokens, and every ID-token verifier in Dex rejects
`at+jwt`.

#### Introspection for resource servers

```yaml
staticClients:
  - id: orders-api                          # the resource server, as a confidential client
    secret: orders-api-secret
    authorization:
      introspection:
        enabled: true
        accessTokenResources: [https://orders.example.com/api]
        # accessTokenClients: [example-app]  # ordinary (non-resource) access tokens
        # refreshTokenClients: [example-app] # never implied by the lists above
```

A resource-bound token is visible only to callers listing its resource in
`accessTokenResources`; listing the originating client does not reveal it.
Non-visible, unknown and inactive tokens all answer `200 {"active":false}`.
A token whose resource or client was deleted, or a refresh token whose
refresh would no longer be honored, is inactive.

### Implementation Details/Notes/Constraints

#### Shared policy

`server/resources` holds the RFC 8707 parsing (`ParseIndicator`: one
non-empty value, absolute URI, no fragment), the identity/resource scope
split (`SplitScopes`, `ConsentScopes`), the default-deny check
(`Authorize`) and the current-policy check for existing authorizations
(`Permitted`, `RefreshGrantType`). The authorization endpoint, the device
authorization endpoint, the token endpoint and introspection all call it, so
a resource is authorized the same way everywhere and refresh and
introspection see the same current policy.

In the token pipeline (`server/grants/grants.go`), a grant declares how it
treats `resource` through the `ResourceIndicating` interface
(`server/grants/resource.go`): `ResourceIssued` (the shared pipeline
authorizes the indicator against the registry, as for client credentials),
`ResourceSelected` (the code, device code or refresh token being redeemed
fixes the resource), `ResourceForwarded` (the ID-JAG branch of token
exchange, which issues no Dex token for it) or the default
`ResourceUnsupported`, which refuses `resource` with `invalid_target`. The
check runs after client authentication and before the grant's own logic, so
no grant can bypass it. While no resource is registered, the phase drops the
indicator instead (`resources.Indicator`, also used by `/auth` and
`/device/code`), and every grant behaves as before.

#### Token construction

`server/tokens/apitoken.go` adds `Issuer.SignAPIAccessToken` with its own
claim struct (`APIAccessTokenClaims`), separate from the ID-token claims, and
`APIAccessTokenValidator` for RFC 9068 §4 (`typ`, signature against the
issuer's keys, exact `iss`, exact `aud`, required `client_id`/`sub`/`jti`,
time checks with 30 seconds of leeway). `DefaultAPIAccessTokenLifetime` is
10 minutes.

#### Storage

New entity `storage.Resource` (`storage/resource.go`) with `ID`, `Name`,
`Scopes`, `AccessTokenLifetime` and `Grants []ResourceGrant{ClientID,
GrantTypes, Scopes, TokenExchange}`, and the interface methods
`CreateResource`, `GetResource`, `ListResources`, `UpdateResource` (updater
function, as for clients) and `DeleteResource`.
`storage.WithStaticResources` overlays the configured resources read-only
(`storage/static.go`).

New fields on existing entities (all empty for existing records):

| Entity | Field | Meaning |
| --- | --- | --- |
| `AuthRequest`, `AuthCode`, `DeviceRequest` | `Resource` | the requested resource; `Scopes` then hold its approved scopes |
| `RefreshToken` | `Resource`, `ResourceGrantType` | the bound resource and the grant whose policy governs refresh |
| `RefreshTokenRef` (offline session) | `Resource` | reported by `ListRefresh` |
| `UserIdentity` | `ResourceConsents` | client → resource → approved scopes |
| `DeviceToken` | `Binding` | the client, scopes and resource the device code is bound to, and the approval to redeem |
| `IntrospectionPolicy` | `AccessTokenResources` | the resources whose tokens the caller may introspect |

Per backend:

| Backend | Change |
| --- | --- |
| SQL (SQLite, Postgres, MySQL) | `storage/sql/migrate.go`: new table `oauth_resource` (`id`, `name`, `scopes`, `access_token_lifetime`, `grants` as JSON bytes); `resource text not null default ''` on `auth_request`, `auth_code`, `refresh_token`, `device_request`; `resource_grant_type` on `refresh_token`; `resource_consents bytea` on `user_identity`; `binding bytea` on `device_token` |
| ent | `storage/ent/schema/oauthresource.go` and matching fields on the existing schemas; ent creates the columns on startup |
| etcd | key prefix `resource/`; new fields are optional JSON members of the existing objects |
| Kubernetes | new CRD `oauthresources.dex.coreos.com` (created by the storage like the other CRDs); new fields are optional JSON members |
| memory | map keyed by resource ID |

Resource IDs are limited to 384 characters so that they fit the MySQL
`varchar(384)` primary keys Dex already uses.

#### gRPC API

`api/v2/api.proto` adds `Resource`, `ResourceGrant`,
`TokenExchangeSource`, `TokenExchangeScopeMapping` and the five resource
RPCs, `access_token_resources` on `IntrospectionPolicy`, and `resource` on
`RefreshTokenRef`. All additions are new fields or messages; no existing
field changes.

#### Endpoints, connectors and templates

No new endpoint, and `resource` needs no discovery flag (RFC 8707 defines
none). The approval template (`web/templates/approval.html`) gains the
resource name and permission list (`.Resource`, including whether offline
access to it is requested). Connectors that can verify the recipient of an
upstream token implement the optional `connector.TokenEvidenceConnector`
interface (the OIDC connector, for ID tokens); only they can be token-exchange
sources.

### Backward Compatibility and Upgrade

- **Requests without `resource`** behave as today. No existing token,
  code, refresh token or consent changes meaning; existing refresh tokens
  are stored without a resource and stay OIDC refresh tokens.
- **No registered resource, no change.** While no resource is registered,
  `resource` is ignored at `/auth`, `/device/code` and the token endpoint,
  exactly as today; token exchange, ID-JAG included, works as before.
- **Once a resource is registered, `resource` is no longer ignored.** A
  value that is not a registered resource, or a grant that cannot serve one,
  is `invalid_target`. Clients that always send `resource` (MCP clients)
  then need their resource registered. The alternative, issuing an ordinary
  token, gives the client a token it believes is audience-restricted.
- **Protected introspection** (the prerequisite pull request) keeps
  answering anonymous callers by default
  (`oauth2.introspection.allowAnonymous: true`, deprecated, with a startup
  warning and `dex_introspection_anonymous_requests_total`). Only callers
  that authenticate with an introspection permission are restricted; setting
  the flag to `false` enforces `401`/`403`.
- **Denied consent** of a resource request redirects `access_denied` to the
  client; other requests keep the error page.
- **Device flow.** Client authentication at the poll and minting tokens at
  the poll come from the prerequisite device-flow fix, not from this change.
- **Custom themes** must render the new resource fields of the approval page
  to show what is being approved.
- **Migrations** are additive. SQL and ent add tables and nullable or
  defaulted columns. Downgrading leaves unused columns behind.
- **Mixed versions.** On SQL and ent an old replica updates only the columns
  it knows, so a rolling upgrade keeps the new fields, but an old replica
  ignores `resource` and serves ordinary tokens until it is replaced. On
  **etcd and Kubernetes** objects are rewritten whole: a refresh token
  rotated by an old replica loses its resource. Operators must stop old
  replicas before new ones start (for example the Kubernetes `Recreate`
  strategy) and must not roll back once the new fields are in use. Release
  notes must say so.
- **Kubernetes RBAC** must allow the new `oauthresources` resource in the
  `dex.coreos.com` group where roles list resources individually.

### Security Considerations

- **Default-deny.** A resource without grants denies every request; unknown
  resource and missing grant give the same error, so resources cannot be
  enumerated by clients.
- **No silent widening.** Codes, device codes and refresh tokens fix their
  resource; `scope` can narrow but never widen; legacy refresh tokens cannot
  become resource grants; multiple resources are refused instead of merged.
- **Current policy at every use.** Redemption, device release and refresh
  re-check the grant before consuming the code or rotating the token.
  Concurrent refreshes read the policy themselves, so a race cannot restore a
  removed scope.
- **Token confusion.** `typ: at+jwt`, a resource audience and the absence
  of identity claims separate API tokens from ID tokens; Dex's own
  verifiers reject the other type in both directions.
- **Consent separation.** Per-resource consent prevents a scope name on one
  API from authorizing the same name on another. `skipApprovalScreen` cannot
  skip the first approval of resource scopes.
- **Device codes.** A device code is redeemed only by the client that
  requested it, with its own authentication, and only through the
  authorization request Dex started for it.
- **Token exchange.** Exchange needs an explicit source per subject token
  kind, maps scopes explicitly and keeps the subject; upstream evidence must
  be issued to a listed recipient.
- **Introspection.** A resource server sees only tokens for resources it
  governs and never refresh tokens unless listed separately.
- **Revocation latency.** A resource that validates JWTs locally accepts a
  token until it expires; the per-resource `accessTokenLifetime` (default
  10m instead of the 24h ID-token default) bounds that window.
  Introspection reflects deletions at once.

### Testing

- Unit tests: `server/resources/resources_test.go`, `storage/resource_test.go`,
  `server/tokens` (validator), `cmd/dex/config_test.go`,
  `connector/oidc` (`TokenEvidence`).
- Storage conformance (`storage/conformance`): `ResourceCRUD` and
  `ResourceAuthorizationContext` (auth request, code, per-resource consent,
  refresh token across rotation, offline-session reference, legacy rows
  without a resource) and the device token binding, run against memory,
  SQLite, Postgres, MySQL, ent, etcd and Kubernetes.
- Server tests: `server/server_resource_test.go` (client credentials,
  rejections, introspection visibility, token separation),
  `server/server_resource_registry_test.go` (indicators ignored without a
  registered resource),
  `server/server_resource_code_test.go`, `server/server_resource_refresh_test.go`,
  `server/server_device_binding_test.go`,
  `server/server_token_exchange_resource_test.go`,
  `server/apiserver/resources_test.go`.

### Pull Request Plan

Each step is usable and tested on its own, and none advertises an incomplete
feature.

1. **Protected introspection** (prerequisite): shared client authentication,
   `authorization.introspection` policy on clients (`accessTokenClients`,
   `refreshTokenClients`), storage and gRPC. Anonymous callers are still
   answered by default (`oauth2.introspection.allowAnonymous`).
2. **Registry and storage**: `storage.Resource`, all backends and
   conformance tests, `resources` configuration, gRPC CRUD. No request path
   reads it yet.
3. **RFC 9068 tokens and client credentials**: `server/resources`,
   `SignAPIAccessToken`, `APIAccessTokenValidator`, the token-pipeline hook,
   `accessTokenResources` in introspection, `invalid_target` for other
   grants, and the rule that `resource` is ignored while no resource is
   registered.
4. **Authorization code and consent**: `resource` on auth requests and
   codes, the scope split, optional `openid`, per-resource consent and the
   approval page. `offline_access` with a resource is refused
   (`invalid_scope`) until step 5.
5. **Refresh tokens**: stored resource, ceiling and current policy on
   refresh, `ListRefresh`, refresh-token introspection.
6. **Device flow**: `resource` at `/device/code`, bound through approval and
   polling, on top of the device-flow fix (client binding and
   authentication on every poll), which the series carries as a
   prerequisite commit.
7. **Token exchange for resources**: `tokenExchange` sources on resource
   grants, resource and connector sources, scope mappings.

### Open Questions

- When should protected introspection's `allowAnonymous` default flip to
  `false`, and when should the flag be removed?
- Should Dex log when it ignores `resource` because no resource is
  registered?

### Risks and Mitigations

- **Size of the change.** The plan above keeps each PR reviewable; steps 2
  and 3 are useful alone for service-to-service APIs.
- **Introspection.** No break by default; operators move callers to
  clients with a permission, watch the anonymous-request metric, then set
  `allowAnonymous: false`.
- **Clients sending `resource` today.** Unaffected until the operator
  registers a resource; from then on an unregistered resource is
  `invalid_target`, and the release notes and the error description tell
  the operator to register it.
- **Whole-object backends.** Mixed old/new replicas lose new fields on etcd
  and Kubernetes; documented as a stop-the-world upgrade.

### Alternatives

- **Use `audience` scopes (`audience:server:client_id:*`)**. They put
  another *client* into the ID token's audience. They do not describe APIs,
  cannot carry API scopes, and keep the ID-token shape for API access.
- **Accept any `resource` and copy it into `aud`.** Without a registry,
  any client can obtain a token for any API that trusts Dex, which is the
  confused-deputy problem RFC 8707 exists to prevent.
- **Model resources as clients.** Resources would need fake credentials and
  redirect URIs, and client grants would be ambiguous between "may act as"
  and "may obtain tokens for".
- **Per-resource policy in CEL only.** Configuration-time validation of
  static lists catches mistakes that expressions only reveal at runtime; CEL
  can be layered on later.
- **Do nothing.** Deployments run a separate authorization server next to
  Dex for API and MCP access, or keep accepting client-audience tokens.

## Future Improvements

- Rich Authorization Requests ([RFC 9396]): a resource declares the
  authorization details types that narrow a scope to single objects.
- DPoP-bound tokens per resource ([RFC 9449]).
- Step-up authentication requirements per resource ([RFC 9470]).
- ID-JAG redemption (JWT bearer grant) and workload grants as further grant
  types on a resource.
- CEL conditions on resource grants.
- RFC 8414 metadata (#4444) so OAuth-only clients discover Dex without the
  OpenID configuration fallback.
- Pairwise or opaque resource-specific subjects.
