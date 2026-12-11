# Dex Enhancement Proposal (DEP) - 2026-12-10 - Assertion Trust and the Workload Authorization Grant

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
    - [Risks and Mitigations](#risks-and-mitigations)
    - [Alternatives](#alternatives)
- [Future Improvements](#future-improvements)

## Summary

This DEP proposes two layers.

1. **Assertion trust** (`assertionTrust`): a generic way to accept JWTs
   signed by external issuers through the JWT bearer grant ([RFC 7523]).
   Each trust entry names an exact issuer, the assertion **profiles** it may
   assert, an optional **tenant** partition, its keys and algorithms, and how
   its subjects become Dex principals. Verification is strict and
   profile-typed, so trusting an issuer for one kind of assertion never lets
   it assert another.
2. **The Workload Authorization Grant** ([draft-carleton-workload-authz-grant-02],
   WAG) as the first profile on top of it: an agent platform (a Workload
   Identity Provider) signs a short, single-use assertion for one agent, and
   Dex redeems it **without an OAuth client** for an access token to one
   registered resource, under workload grants the operator configured on that
   resource.

Agents run by a local platform or hosted by another provider can then call
Dex-protected APIs without an OAuth client registration per agent, while each
agent keeps its own identity and entitlements.

[RFC 7523]: https://www.rfc-editor.org/rfc/rfc7523.html
[draft-carleton-workload-authz-grant-02]: https://datatracker.ietf.org/doc/html/draft-carleton-workload-authz-grant-02

## Context

- [#5182 Accept ID-JAGs from a trusted IdP through the JWT bearer grant](https://github.com/dexidp/dex/issues/5182)
  asks whether a trusted issuer should be a connector or its own
  configuration block. This DEP answers with a separate block shared by every
  assertion profile; ID-JAG redemption can be proposed on top of it.
- [DEP #4600 ID-JAG](id-jag-2026-03-02%234600.md) lists the JWT bearer grant
  (Resource Authorization Server role) as a future improvement.
- [DEP #2812 Token Exchange](token-exchange-2023-02-03-%232812.md) and
  [#2450 Non-OIDC JWT Connector](https://github.com/dexidp/dex/issues/2450)
  cover exchanging upstream *user* tokens through a connector. Workloads
  that are not users have no connector and no client today.
- [Resource Registry DEP](resource-registry-2026-12-10.md): the resource, its
  scopes and the RFC 9068 token that a WAG redemption issues. Workload grants
  are a new kind of grant on a resource.

## Motivation

### Goals/Pain

Dex has no JWT bearer grant. An agent therefore has two ways to reach a
Dex-protected API:

- **One OAuth client per agent.** Agents are created and retired by a
  platform at a rate that does not fit static configuration, and each needs
  a secret. WAG -02 §5 says the authorization server must not require a
  per-agent client registration.
- **One shared platform client.** Every agent gets the platform's
  authority; Dex cannot tell agents apart or scope one of them down.

Token exchange through an OIDC connector (DEP #2812) treats the presented
token as a *user* login and maps it into a connector's user namespace. A
workload is not a user, and an issuer that signs for several customers
(tenants) must not share one namespace.

Goals:

- An explicit, exact trust registry for external assertion issuers, keyed by
  issuer, profile and tenant, with no ambiguity and no fallback.
- Strict verification: protected `typ` per profile, asymmetric algorithms
  only, keys only from configuration (never `jku`, `x5u` or `jwk` from the
  token), strict claim parsing, bounded lifetimes.
- Stable principals: the same `sub` under another issuer, tenant or principal
  kind is always a different principal.
- A grant pipeline in which the selected profile declares its client
  requirement **before** the shared checks, and in which "no client" is an
  explicit state, not an empty client.
- WAG redemption without client authentication, for one resource, with
  entitlements on the resource (issuer, tenant, subjects, scopes), single
  use across replicas, and a bounded token lifetime.

### Non-goals

- Dex issuing WAGs, scheduling agents or keeping an agent directory.
- ID-JAG redemption (the `id_jag` profile). It reuses this trust layer and
  is a separate proposal (#5182).
- Bound WAGs (`cnf` in the WAG), `act` in a WAG and `authorization_details`
  in a WAG: all are refused.
- Account selection by the issuer (an `aud_tenant` claim, which WAG -02 §6.3
  mentions only by reference to ID-JAG) and conditions on other claims: a
  WAG with `aud_tenant` is refused. See [Future Improvements](#future-improvements).
- Refresh tokens or ID tokens for workloads (WAG -02 §5).
- Automatic OpenID discovery of issuer keys; operators configure `jwksURI`
  or inline `jwks`.
- Storing trust entries in storage or managing them through gRPC.
- Agents acting for users (an `actor_token` in token exchange): the
  authorization rule is not standardized yet. See
  [Future Improvements](#future-improvements).
- Disabling a single agent while its platform keeps signing for it
  (authorization controls). It is a follow-up; until then the operator
  removes the agent from the workload grant's `subjects`, or the grant, or
  the trust entry.

## Proposal

### User Experience

#### Trust

```yaml
assertionTrust:
  issuers:
    - issuer: https://platform.internal.example    # exact; https, no query, fragment or userinfo
      profiles: [wag]                               # enabling one profile never enables another
      principalKinds: [workload]
      algorithms: [ES256]                           # asymmetric only
      jwksURI: https://platform.internal.example/jwks   # or inline `jwks`, exactly one key source
      maxLifetime: 5m                               # default 10m, at most 1h
    - issuer: https://shared.example.com            # one issuer signing for several customers
      profiles: [wag]
      principalKinds: [workload]
      algorithms: [RS256]
      jwksURI: https://shared.example.com/keys
      tenant: {claim: tenant, value: acme}          # the verified claim must equal the value
```

Configuration validation rejects non-`https` issuers (plain HTTP only on a
loopback host), unknown profiles, principal kinds that do not fit the
profile, symmetric algorithms and `none`, zero or two key sources,
non-`https` key URLs, lifetimes above the profile's replay retention, and
**ambiguous trust**: two entries for one issuer and profile are allowed only
when both are tenant-scoped on the same claim with different values.

#### Workload grants on a resource

```yaml
resources:
  - id: https://orders.example.com/api
    scopes: [orders.read, orders.write]
    workloads:
      - issuer: https://platform.internal.example    # every agent of the local platform
        scopes: [orders.read, orders.write]
        defaultScopes: [orders.read]                  # when neither request nor WAG names a scope
      - issuer: https://shared.example.com            # two named agents of one tenant
        tenant: acme
        subjects: [agent-1, agent-2]
        scopes: [orders.read]
```

A trusted issuer without a workload grant on the requested resource obtains
nothing. An entry matches a WAG when its issuer and tenant equal the
verified ones exactly (an entry without a tenant matches only an issuer
whose trust has no tenant partition, never every tenant of one that has),
and, when it lists subjects, the WAG's `sub` is one of them. The scopes of
all matching entries add up. There are no wildcards. A static workload grant
whose issuer and tenant have no `wag` trust entry stops Dex from starting.
The same list is managed through the gRPC API (`Resource.workloads`).

#### Redemption

```http
POST /token
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
&assertion=eyJ0eXAiOiJvYXV0aC13YWcrand0Ii...
&resource=https%3A%2F%2Forders.example.com%2Fapi
&scope=orders.read
```

```json
{"access_token": "eyJ...", "token_type": "Bearer", "expires_in": 300, "scope": "orders.read"}
```

- No client authentication. Client credentials (a secret, a client
  assertion or a bare `client_id`) are refused with `invalid_request`, not
  ignored: with credentials it would be ambiguous whether the workload or
  the client is authorized.
- `resource` is required (`invalid_target`; WAG -02 §5 permits this).
- `scope` is optional:

  | Request `scope` | WAG `scope` claim | Granted |
  | --- | --- | --- |
  | present | absent | the requested scopes; each must be permitted by a matching entry |
  | present | present | the requested scopes; each must be in the claim **and** permitted |
  | absent | present | the claim's scopes that are permitted; none permitted is an error |
  | absent | absent | the `defaultScopes` of the matching entries; none is an error |

- The response never contains a refresh token or an ID token.

| Error | Cause |
| --- | --- |
| `invalid_grant` | verification failed; untrusted issuer or tenant; `cnf`, `act`, `authorization_details` or `aud_tenant` in the WAG; already redeemed; no workload grant matches ("An administrator of this authorization server must grant access.") |
| `invalid_scope` | scope beyond the WAG's `scope` claim or the entitlement; nothing left; nothing requested and no default |
| `invalid_target` | `resource` missing, repeated or unknown |
| `invalid_request` | `assertion` missing, or client credentials sent |
| `server_error` | replay storage unavailable (fails closed) |
| `503 temporarily_unavailable` | the issuer's key endpoint is failing and no cached key verifies; `Retry-After: 30` |

The token is an RFC 9068 access token for the resource. Its `sub` is the
WAG's `sub` encoded in a synthetic namespace of issuer and tenant (Dex's
usual subject encoding), there is no `client_id` and no `azp`, and an
`assertion` claim records `iss`, `tenant` and `profile: wag`. Its lifetime
is `min(resource accessTokenLifetime, 5 minutes)`: WAG -02 §5 says the token
should not significantly outlive the assertion, and an agent obtains a new
WAG per token.

Introspection reports a workload token to callers that list its resource in
`accessTokenResources`, with `sub`, `aud`, `scope`, `exp` and the
`assertion` object and without `client_id`; it is inactive once the resource
is deleted. A workload token is refused at the UserInfo endpoint and as the
subject token of a token exchange ("Workload tokens cannot be exchanged.").

### Implementation Details/Notes/Constraints

#### Assertion trust (`server/assertion`)

`trust.go` holds the configuration (`Config`, `TrustedIssuer`), profile
specifications and routing; `verify.go` the verification. A profile is a
fixed `ProfileSpec`: name, required `typ`, principal kind, client
requirement and replay policy. Operators configure only trust:

| Profile | `typ` | Principal | Client | Replay |
| --- | --- | --- | --- | --- |
| `wag` | `oauth-wag+jwt` | workload | none (clientless) | single use |
| `id_jag` (separate proposal) | `oauth-id-jag+jwt` | human | authenticated client | reuse permitted; `singleUse: true` per issuer |

Verification order: size limit (16 KiB) and compact JWS with an allowed
algorithm; protected `typ`; the **unverified** `iss` and tenant claim only
select exactly one trust entry; signature with that entry's keys (`kid`,
`alg` and `use` must match when present); then, from the **verified**
payload, exact `iss`, expected `aud`, required `sub` and `jti` (strings of
at most 256 bytes), `iat`, `exp`, `nbf` when present, time checks with one
minute of leeway, the lifetime limit and the tenant value. The payload must
be one JSON object with no duplicate members, and registered claims must
have their registered types. Every rejection is `invalid_grant` with a
stable reason for logs (`untrusted_issuer`, `tenant_mismatch`,
`unexpected_type`, …).

Key URLs use the shared key resolver of `private_key_jwt` client
authentication (`server/clientauth/keys.go`): only the configured `https`
URL, no redirects, 5 seconds, bounded size and key count, cached, an unknown
`kid` refetches at most every 30 seconds, and cached keys survive a failing
endpoint for a while.

**Principals.** Subjects live in a synthetic namespace `<kind>:<digest>`,
where the digest covers a length-prefixed encoding of kind, issuer and
tenant (`assertion.PrincipalNamespace`). The namespace plays the role of the
connector ID in Dex's subject encoding, so existing subject handling treats
assertion principals unchanged.

#### Grant pipeline

In `server/grants/grants.go`, a grant whose client identification depends
on the request implements `ProfileGrant`. Its `SelectProfile` decides,
before the shared phases run and reading only bounded routing hints, whether
the request is clientless (`ProfileClientless`); otherwise
(`ProfileClientAuth`) the grant's `RequiresClientAuth` applies as for every
other grant, and an unknown value fails closed. A clientless request sets
`Request.Clientless`; the pipeline then refuses client credentials,
cross-client scopes and connectors explicitly instead of running them
against an empty client.

The JWT bearer grant (`server/grants/jwtbearer.go`) routes by the
assertion's `typ` and refuses every type but `oauth-wag+jwt`;
`server/grants/wag.go` implements the WAG profile: verification through the
trust store, `aud` exactly Dex's issuer (a string or a one-element array;
the token endpoint URL and second audiences are refused), `cnf`, `act`,
`authorization_details` and `aud_tenant` refused, `nickname` never used.
Then the resource's workload grants and the scopes, and last the replay
consumption, so a request refused for any reason consumes nothing and the
platform may retry the same WAG.

#### Replay

WAGs are single use through `server/replay` (`ProfileWAG`): `Prepare` is
stateless during verification, `Consume` is one atomic insert into storage
at the end of the authorized operation, keyed by a digest of namespace,
issuer, tenant and `jti`, retained at most one hour. `ErrUnavailable` fails
closed. WAG -02 §9 leaves `jti` replay rejection optional; Dex enforces it.

#### Storage

| Entity | Change |
| --- | --- |
| `Resource` | `Workloads []WorkloadGrant{Issuer, Tenant, Subjects, Scopes, DefaultScopes}` (`storage/workload.go`); SQL column `workloads bytea` on `oauth_resource` (nullable); ent field; JSON member on etcd and Kubernetes (`omitempty`) |

Trust entries are configuration only. Workload grants are validated when
configured: an absolute issuer URL, explicit tenants and subjects (no
`*`), subjects of at most 256 bytes, scopes and default scopes within the
resource's scopes.

#### API, endpoints and discovery

`api/v2/api.proto` adds `WorkloadGrant` to `Resource` (`workloads`). No new
endpoint. With at least one `wag` trust entry and the JWT bearer grant
enabled, discovery lists `urn:ietf:params:oauth:grant-type:jwt-bearer` in
`grant_types_supported` and `urn:ietf:params:oauth:grant-profile:wag` in a
new `authorization_grant_profiles_supported` (WAG -02 §8). Trusted issuers
are never disclosed.

### Backward Compatibility and Upgrade

- Without a `wag` trust entry nothing changes: the JWT bearer grant is not
  served and not advertised.
- `urn:ietf:params:oauth:grant-type:jwt-bearer` is added to the default
  `oauth2.grantTypes`; it is served only when a trust entry enables the
  `wag` profile. Deployments with an explicit `oauth2.grantTypes` list must
  add it.
- The grant pipeline change (`ProfileGrant`, `Request.Clientless`) is
  internal and behavior-neutral for existing grants.
- RFC 9068 access tokens may now lack `client_id`; only workload tokens do,
  and they are told apart by `assertion.profile: wag`.
- The migration is additive (one nullable column).
- On **etcd and Kubernetes** a resource updated by a replica that does not
  know `workloads` loses them, and old replicas cannot redeem WAGs at all.
  Stop old replicas before new ones start and do not roll back once workload
  grants exist. On SQL and ent an old replica updates only its known
  columns.
- Trust changes need a restart, like connector changes in the
  configuration file.

### Security Considerations

- **No profile confusion.** `typ` selects the profile and must match the
  trust entry's profiles; an issuer trusted for another profile cannot
  submit a WAG, even with a valid signature.
- **No key injection.** Keys come only from configuration; `jku`, `x5u` and
  `jwk` headers are ignored.
- **No tenant crossover.** The unverified tenant claim only routes; the
  verified value must equal the entry's. A shared issuer must be partitioned
  per tenant; an unpartitioned entry treats all its WAGs as one namespace,
  so the same `sub` from two customers would be one principal.
- **No client ambiguity.** Client credentials on a WAG redemption are
  refused rather than ignored, so a token never carries authority of a
  client and a workload at once.
- **Replay.** Single use across replicas and restarts, atomically in shared
  storage; outages fail closed.
- **A platform that keeps signing.** Short assertions alone do not stop it.
  Removing the agent from `subjects`, the workload grant or the trust entry
  stops new tokens at once; issued tokens stay valid at a resource server
  that validates them locally for at most five minutes. Per-agent controls
  are a follow-up.
- **Unauthenticated work.** Clientless requests trigger signature checks and
  key fetches; size limits, the refetch rate limit per URL and the key
  cache bound them.
- **Bearer WAG.** A WAG stolen before redemption is usable once within its
  lifetime by whoever redeems it first. Issuers should keep lifetimes short;
  `maxLifetime` enforces a bound.

The issuer is expected to use an `https` issuer identifier (WAG -02 §5.1),
give each workload a unique subject that is never reassigned within the
issuer and tenant, sign WAGs only for workloads it has authenticated, with
`aud` set to this Dex issuer, a fresh `jti` and a short lifetime, and
rotate keys by publishing a new key before using it.

### Testing

- `server/assertion/assertion_test.go`, `statickeys_test.go`: profile
  separation, tenants, principal separation, algorithms, key parameters
  (prerequisite commit).
- `server/grants/profile_test.go`: profile selection and client
  requirements in the pipeline, clientless requests refusing credentials,
  cross-client scopes and connectors.
- `storage/workload_test.go` (`TestResourceWorkloadsValidate`,
  `TestWorkloadGrantMatches`), `cmd/dex/config_test.go`
  (`TestConfigWorkloads`), `server/apiserver/resources_test.go`
  (`TestResourceAPI`), and storage conformance (`ResourceCRUD`) on every
  backend.
- `server/server_wag_test.go`: `TestWAG` (local platform with inline JWKS,
  remote issuer with a JWKS URL, tenants of a shared issuer, lifetime cap,
  introspection, UserInfo and exchange refusal), `TestWAGRejections`,
  `TestWAGDiscovery`, `TestWAGKeysUnavailable` and
  `TestWAGSingleUseAcrossInstances` (eight concurrent redemptions of one
  WAG on two servers sharing storage yield exactly one token).

### Pull Request Plan

1. **Replay storage** (`server/replay`, `ReplayEntry` in all backends).
2. **Shared client authentication** with the JWKS key resolver
   (`server/clientauth`).
3. **Resource registry** ([Resource Registry DEP](resource-registry-2026-12-10.md)).
4. **Assertion trust**: `assertionTrust` configuration, validation,
   `server/assertion` verification and principal resolution. No grant uses
   it yet, nothing is advertised.
5. **WAG redemption** (this change): `ProfileGrant` and clientless
   requests in the pipeline, the JWT bearer grant with the
   `wag` profile, workload grants on resources (storage, configuration,
   gRPC), replay consumption, the workload token, introspection and
   discovery.

The pull request for step 5 is based on step 3, whose branch already carries
steps 1 and 2 and the fixes they need, and carries the commit of step 4
(adapted only where it meets step 3 in `server/server.go`).

Follow-ups, each its own proposal or pull request:

- **Authorization controls**: disable one agent, a tenant or an issuer while
  the platform keeps signing, checked against the WAG's `iat` before the
  `jti` is consumed, and reported at introspection.
- **DPoP output binding** of the workload token, once DPoP is merged.
- **ID-JAG redemption** (#5182) on steps 4 and 5.

### Risks and Mitigations

- **Individual draft.** WAG -02 may change its type, claims or discovery
  value. The profile pins `typ` and `-02`, is opt-in, and lives behind a
  `ProfileSpec`, so a later revision is a new spec rather than a change of
  the trust layer.
- **Provider-specific claims.** Platforms may add claims (accounts,
  workspaces); Dex ignores claims it does not define, except `aud_tenant`,
  which would select an account and is refused until account mapping is
  specified.
- **Scope of dependencies.** Replay storage, client authentication and the
  resource registry must land first. Each has value on its own.
- **Operator mistakes.** Ambiguous trust, unknown issuers in static
  workload grants and wildcards are configuration errors, not runtime
  surprises.

### Alternatives

- **Trusted issuers as connectors** (the option raised in #5182). Connectors
  model interactive user login and map users into the connector's
  namespace. Workloads are not users, a connector has no notion of profiles
  or tenants, and a connector entry would let an issuer that is trusted for
  login also assert API access, or the reverse.
- **Platform client plus a claim.** Authenticating the platform as one
  OAuth client and reading the agent from a claim loses per-agent
  attribution in Dex's client model and makes a compromised platform secret
  equivalent to every agent.
- **Generic JWT bearer grant without profiles.** RFC 7523 alone does not
  say what a subject means or whether a client is needed; treating every
  signed JWT alike is how profile confusion happens.
- **Trust in storage with gRPC management.** Possible later; configuration
  keeps the trust anchor under the operator's deployment control and
  matches how connectors with static configuration are handled.
- **Do nothing.** Agents use shared secrets or a separate authorization
  server in front of Dex.

## Future Improvements

- Authorization controls for issuers, tenants and individual workloads (see
  the Pull Request Plan).
- Account mapping (`aud_tenant`) and conditions on other verified claims
  in workload grants, once their semantics are specified beyond a single
  provider.
- ID-JAG redemption (`id_jag` profile, #5182), reusing this trust layer.
- Bound WAGs and a JWT-DPoP WAG profile, if the draft defines them.
- Delegated access: a user's token plus an agent's WAG as the `actor_token`
  of an RFC 8693 token exchange, issuing a token whose `sub` is the user,
  `client_id` the application and `act` the agent (nested `act` for longer
  chains). RFC 8693 defines the parameters and the `act` claim but leaves
  the decision whether an actor may act for a subject to the authorization
  server; its only in-protocol signal is the `may_act` claim (§4.4). The
  agent-specific proposals are still individual drafts and differ: user
  consent to a named agent during authorization (`requested_actor`,
  draft-oauth-ai-agents-on-behalf-of-user), claim conventions for agents
  acting for users (draft-mcguinness-oauth-actor-profile) and attenuated
  delegation chains (draft-asor-wimse-agent-delegation-chain). Dex should
  take this up once a working group adopts an approach, rather than define
  its own delegation policy now.
- OpenID discovery of issuer keys from the issuer's metadata.
- Trust entries managed through the gRPC API.
- CEL conditions on workload grants.
