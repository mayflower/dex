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
   its subjects become Dex principals (**identity binding**). Verification is
   strict and profile-typed, so trusting an issuer for one kind of assertion
   never lets it assert another.
2. **The Workload Authorization Grant** ([draft-carleton-workload-authz-grant-02],
   WAG) as the first profile on top of it: an agent platform (a Workload
   Identity Provider) signs a short, single-use assertion for one agent, and
   Dex redeems it **without an OAuth client** for an access token to one
   registered resource, under workload grants the operator configured on that
   resource.

Agents run by a local platform or hosted by another provider can then call
Dex-protected APIs without an OAuth client registration per agent, while each
agent keeps its own identity, entitlements and kill switch. The fork
`mayflower/dex` implements both on upstream
[`c38a23cb`](https://github.com/dexidp/dex/commit/c38a23cb687da4bbd5db3496ecdc521e53821146).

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
- The [Anthropic WAG acceptance guide](https://platform.claude.com/docs/en/managed-agents/accept-workload-authorization-grants)
  is a concrete provider profile (beta). Everything provider-specific in it
  is expressed as configuration here.
- Fork documentation: [assertion-trust.md], [wag.md], [replay-protection.md],
  [lifecycle.md], [interop.md]. Tracking issues: [mayflower/dex#4] (trust),
  [mayflower/dex#11] (WAG); plan in [mayflower/dex#1].

[assertion-trust.md]: https://github.com/mayflower/dex/blob/master/docs/agent-identity/assertion-trust.md
[wag.md]: https://github.com/mayflower/dex/blob/master/docs/agent-identity/wag.md
[replay-protection.md]: https://github.com/mayflower/dex/blob/master/docs/agent-identity/replay-protection.md
[lifecycle.md]: https://github.com/mayflower/dex/blob/master/docs/agent-identity/lifecycle.md
[interop.md]: https://github.com/mayflower/dex/blob/master/docs/agent-identity/interop.md
[mayflower/dex#1]: https://github.com/mayflower/dex/issues/1
[mayflower/dex#4]: https://github.com/mayflower/dex/issues/4
[mayflower/dex#11]: https://github.com/mayflower/dex/issues/11

## Motivation

### Goals/Pain

Upstream Dex at `c38a23cb` has no JWT bearer grant. Its token pipeline
(`server/grants/grants.go`) asks each grant `RequiresClientAuth() bool` and
then runs client authentication, scope checks and connector policy before
the grant sees the request. An agent therefore has two ways to reach a
Dex-protected API:

- **One OAuth client per agent.** Agents are created and retired by a
  platform at a rate that does not fit static configuration, and each needs
  a secret.
- **One shared platform client.** Every agent gets the platform's
  authority; Dex cannot tell agents apart, scope one of them down or stop
  one without stopping all.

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
  kind is always a different principal; a human subject maps to a connector
  user only through an explicit claim mapping, never by email.
- A grant pipeline in which the selected profile declares its client
  requirement **before** the shared checks, and in which "no client" is an
  explicit state, not an empty client.
- WAG redemption without client authentication, for one resource, with
  entitlements on the resource (issuer, tenant, account, subjects, claim
  conditions, scopes), single use across replicas, and a per-agent kill
  switch that works while the platform keeps signing.

### Non-goals

- Dex issuing WAGs, scheduling agents or keeping an agent directory.
- ID-JAG redemption (the `id_jag` profile). It reuses this trust layer and
  is a separate proposal (#5182).
- Bound WAGs (`cnf` in the WAG), `act` in a WAG, and
  `authorization_details` with WAGs: all are refused.
- Refresh tokens or ID tokens for workloads (WAG -02 §6).
- Automatic OpenID discovery of issuer keys; operators configure `jwksURI`
  or inline `jwks`.
- Storing trust entries in storage or managing them through gRPC.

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
      tenant: {claim: org, value: acme}             # the verified claim must equal the value
```

A human-profile entry (for ID-JAG, proposed separately) may add
`identityBinding: {mode: connector, connectorID: ldap, subjectClaim: uid}` to
map a named claim to a connector's user ID deliberately; the default
(`federated`) keeps such subjects in the issuer's own namespace.

Configuration validation rejects non-`https` issuers (plain HTTP only on a
loopback host), unknown profiles, principal kinds that do not fit the
profile, symmetric algorithms and `none`, zero or two key sources,
non-`https` key URLs, lifetimes above the profile's replay retention,
incomplete bindings, a connector bound by more than one issuer or tenant, and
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
      - issuer: https://identity.anthropic.com/issuers/iss_abcdefghijklmnopqrstuv
        audienceTenant: acme-prod                     # the WAG's aud_tenant: the account at this Dex
        claims:
          - name: workspace
            values: [wrkspc_01]
        scopes: [orders.read]
```

A trusted issuer without a workload grant on the requested resource obtains
nothing. Entries match on exact issuer and tenant, exact `aud_tenant` (empty
matches only a WAG without one), listed subjects and listed claim conditions;
the scopes of all matching entries add up. There are no wildcards. Static
workload grants whose issuer and tenant have no `wag` trust entry stop Dex
from starting.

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

- No client authentication. Client credentials are refused
  (`invalid_request`), not ignored.
- `resource` is required (`invalid_target`). `scope` is optional: a
  requested scope must be permitted and, when the WAG carries `scope`, within
  it; without a requested scope the WAG's permitted scopes, or the
  `defaultScopes`, are granted.
- The response never contains a refresh token or an ID token.

| Error | Cause |
| --- | --- |
| `invalid_grant` | verification failed; issuer, tenant or workload disabled; already redeemed; no workload grant matches |
| `invalid_scope` | scope beyond the WAG's `scope` claim or the entitlement; nothing left; nothing requested and no default |
| `invalid_target` | `resource` missing or unknown |
| `invalid_request` | client credentials or `authorization_details` sent |
| `server_error` | replay storage unavailable (fails closed) |
| `503 temporarily_unavailable` | the issuer's key endpoint is failing and no cached key verifies; `Retry-After: 30` |

The token is an RFC 9068 access token for the resource: `sub` is the WAG's
`sub` encoded in a synthetic namespace of issuer and tenant (Dex's usual
subject encoding), there is no `client_id` and no `azp`, and an `assertion`
claim records `iss`, `tenant`, `profile: wag` and `aud_tenant`. Its lifetime is
`min(resource accessTokenLifetime, 5 minutes)`.

#### Stopping an agent

```json
{"target": {"scope": "principal", "principal_kind": "workload",
            "issuer": "https://shared.example.com", "tenant": "acme", "subject": "agent-1"},
 "action": "AUTHORIZATION_ACTION_DISABLE"}
```

sent with `UpdateAuthorizationControl` stops one agent: fresh WAGs are
refused and its tokens introspect as inactive; other agents of the platform
are unaffected. Disabling the issuer stops every agent of the platform.

### Implementation Details/Notes/Constraints

#### Assertion trust (`server/assertion`)

`trust.go` holds the configuration (`Config`, `TrustedIssuer`), profile
specifications and routing; `verify.go` the verification. A profile is a
fixed `ProfileSpec`: name, required `typ`, principal kind, client
requirement and replay policy. Operators configure only trust:

| Profile | `typ` | Principal | Client | Replay |
| --- | --- | --- | --- | --- |
| `wag` | `oauth-wag+jwt` | workload | none (clientless) | single use |
| `id_jag` | `oauth-id-jag+jwt` | human | authenticated client | reuse permitted; `singleUse: true` per issuer |

Verification order: size limit (16 KiB) and compact JWS with an allowed
algorithm; protected `typ`; the **unverified** `iss` and tenant claim only
select exactly one trust entry; signature with that entry's keys (`kid`,
`alg` and `use` must match when present); then, from the **verified**
payload, exact `iss`, expected `aud`, required `sub`, `jti`, `iat`, `exp`,
time checks with one minute of leeway, the lifetime limit and the tenant
value. The payload must be one JSON object with no duplicate members, and
registered claims must have their registered types. Every rejection is
`invalid_grant` with a stable reason for logs and audit
(`untrusted_issuer`, `tenant_mismatch`, `unexpected_type`, …).

Key URLs use the shared key resolver of client authentication
(`server/clientauth/keys.go`): only the configured `https` URL, no redirects,
5 seconds, at most 64 KiB and 1 to 16 public keys, cached for 10 minutes, an
unknown `kid` refetches at most every 30 seconds, and cached keys survive a
failing endpoint for up to 30 minutes.

**Principals.** Unbound subjects live in a synthetic namespace
`<kind>:<digest>`, where the digest covers a length-prefixed encoding of
kind, issuer and tenant (`assertion.PrincipalNamespace`). The namespace plays
the role of the connector ID in Dex's subject encoding, so existing subject,
audit and lifecycle code handles assertion principals unchanged.

#### Grant pipeline

Upstream's `RequiresClientAuth() bool` becomes `ClientAuth() ClientAuthPolicy`
in `server/grants/grants.go` (introduced by the fork's shared client
authentication, mayflower/dex#18), with `ClientAuthNone` (device code),
`ClientAuthPublicAllowed`, `ClientAuthRequired`, `ClientAuthClientless` and
(for DPoP-bound ID-JAGs) `ClientAuthBoundAssertion`. A grant whose
requirement depends on the request implements `ProfileGrant` and selects the
policy with `SelectProfile` before the shared phases run, reading only
bounded routing hints. A clientless request sets `Request.Clientless`; the
pipeline then refuses client credentials, cross-client scopes and connectors
explicitly instead of running them against an empty client.

The JWT bearer grant (`server/grants/jwtbearer.go`) routes by the
assertion's `typ`; `server/grants/wag.go` implements the WAG profile:
verification through the trust store, `aud` exactly Dex's issuer (a string
or a one-element array; the token endpoint URL and second audiences are
refused), `sub` and `jti` strings of at most 256 bytes, `nbf` when present,
`cnf`, `act` and `authorization_details` refused, `nickname` never used.
Then the resource's workload grants, the authorization controls, and last
the replay consumption, so a request refused for any reason consumes
nothing and the platform may retry the same WAG.

#### Replay and lifecycle

WAGs are single use through `server/replay`: `Prepare` is stateless during
verification, `Consume` is one atomic insert into storage at the end of the
authorized operation, keyed by a SHA-256 digest of namespace, issuer, tenant
and `jti`, retained at most one hour. `ErrUnavailable` fails closed. Before
consumption, `server/lifecycle` checks authorization controls for the issuer,
the tenant and the workload principal against the WAG's `iat`.

Replay storage (mayflower/dex#5) and authorization controls (mayflower/dex#8)
are generic primitives the fork also uses for client assertions, DPoP and
client revocation. They are prerequisites of this DEP, proposed as their
own pull requests.

#### Storage

| Entity | Change |
| --- | --- |
| `Resource` | `Workloads []WorkloadGrant{Issuer, Tenant, AudienceTenant, Subjects, Claims, Scopes, DefaultScopes}` (`storage/workload.go`); SQL column `workloads bytea` on `oauth_resource` (nullable); ent field; optional JSON member on etcd and Kubernetes |
| `ReplayEntry` (prerequisite) | SQL table `replay_entry (id, expiry)` with an expiry index; ent schema; etcd prefix `replay_entry/`; Kubernetes CRD; removed by garbage collection |
| `AuthorizationControl` (prerequisite) | SQL table `authorization_control (id, data)`; ent schema; etcd prefix `authz_control/`; Kubernetes CRD |

Trust entries are configuration only. Workload grants are validated when
configured: an absolute issuer URL, explicit tenants and subjects (no
`*`), values of at most 256 bytes, no reserved claim as a condition
(`iss`, `sub`, `aud`, `exp`, `iat`, `nbf`, `jti`, `scope`, `nickname`,
`aud_tenant`, `cnf`, `act`), scopes and default scopes within the
resource's scopes.

#### API, endpoints and discovery

`api/v2/api.proto` adds `WorkloadGrant` and `WorkloadClaim` to `Resource`
(`workloads`), and `principal_kind` to `AuthorizationTarget`. No new
endpoint. With at least one `wag` trust entry and the JWT bearer grant
enabled, discovery lists `urn:ietf:params:oauth:grant-type:jwt-bearer` in
`grant_types_supported` and `urn:ietf:params:oauth:grant-profile:wag` in a
new `authorization_grant_profiles_supported` (WAG -02 §8). Trusted issuers
are never disclosed. Introspection reports workload tokens, with their
`assertion` object and without a client, to callers that list the resource
in `accessTokenResources`.

### Backward Compatibility and Upgrade

- Without `assertionTrust` nothing changes: the JWT bearer grant is not
  served and not advertised.
- The fork adds `urn:ietf:params:oauth:grant-type:jwt-bearer` to the default
  `oauth2.grantTypes`; it is served only when a trust entry enables a
  profile. Deployments with an explicit `oauth2.grantTypes` list must add it.
- The grant pipeline change (`ClientAuthPolicy`, `ProfileGrant`) is
  internal. `ClientAuthPolicy` itself arrives with the fork's shared client
  authentication (mayflower/dex#18); this DEP adds only the clientless and
  profile-selection parts.
- Migrations are additive (one nullable column, plus the prerequisite
  tables).
- On **etcd and Kubernetes** a resource updated by a replica that does not
  know `workloads` loses them, and old replicas cannot redeem WAGs at all.
  Stop old replicas before new ones start and do not roll back once workload
  grants exist. On SQL and ent an old replica updates only its known
  columns.
- Trust changes need a restart, like connector changes in the
  configuration file.

### Security Considerations

- **No profile confusion.** `typ` selects the profile and must match the
  trust entry's profiles; a WAG-only issuer cannot submit an ID-JAG even with
  a valid signature.
- **No key injection.** Keys come only from configuration; `jku`, `x5u` and
  `jwk` headers are ignored.
- **No tenant crossover.** The unverified tenant claim only routes; the
  verified value must equal the entry's. A shared issuer must be partitioned
  per tenant; an unpartitioned entry treats all its WAGs as one namespace.
- **Account selection.** `tenant` (source partition at the issuer) and
  `aud_tenant` (recipient account at Dex) are separate; a WAG naming an
  account matches no entry without that account.
- **Replay.** Single use across replicas and restarts, atomically in shared
  storage; outages fail closed.
- **A platform that keeps signing.** Short assertions do not stop it;
  authorization controls do, per agent, tenant or issuer.
- **Revocation latency.** A resource validating JWTs locally accepts a
  workload token for at most five minutes after a disablement; introspection
  reports it inactive at once.
- **Unauthenticated work.** Clientless requests trigger signature checks and
  key fetches; size limits, the refetch rate limit per URL and the key
  cache bound them.
- **Bearer WAG.** A WAG stolen before redemption is usable once within its
  lifetime by whoever redeems it first. Issuers should keep lifetimes short
  (Anthropic: 45 seconds); `maxLifetime` enforces a bound.

### Testing

- `server/assertion/assertion_test.go`, `statickeys_test.go`: profile
  separation, tenants, principal separation, identity binding, algorithms,
  key parameters.
- `server/grants/profile_test.go`: profile selection and client
  requirements in the pipeline.
- `storage/workload_test.go` (`TestResourceWorkloadsValidate`,
  `TestWorkloadGrantMatches`), `cmd/dex/config_test.go`
  (`TestConfigWorkloads`), `server/apiserver/resources_test.go`
  (`TestResourceAPI`), and storage conformance (`ResourceCRUD`,
  `ReplayEntry`, `ReplayEntryConcurrentCreate`) on every backend.
- `server/server_wag_test.go`: `TestWAG` (local platform with inline JWKS,
  remote provider with a JWKS URL, Anthropic-shaped WAG), `TestWAGRejections`,
  `TestWAGLifecycle`, `TestWAGDPoP`, `TestWAGDiscovery`,
  `TestWAGKeysUnavailable` and `TestInteropWAGAcrossReplicas` (eight
  concurrent redemptions of one WAG on two replicas yield exactly one token;
  a restarted instance refuses it).
- [interop.md] records these rows. The Anthropic profile is tested with
  recorded-shape fixtures (`server/testdata/agent-identity/`) only; no run
  against real beta access has been recorded.

### Pull Request Plan

1. **Replay storage** (`server/replay`, `ReplayEntry` in all backends), if
   not already merged as its own proposal.
2. **Shared JWKS key resolver** (`server/clientauth/keys.go`), if
   `private_key_jwt` client authentication has not brought it.
3. **Assertion trust**: `assertionTrust` configuration, validation,
   `server/assertion` verification and principal resolution. Tests only; no
   grant uses it yet, nothing is advertised.
4. **Pipeline profiles**: `ProfileGrant`, `ClientAuthClientless`,
   `Request.Clientless`, on top of the `ClientAuthPolicy` that the shared
   client authentication change introduces. Behavior-neutral for existing
   grants.
5. **WAG redemption**: the JWT bearer grant with the `wag` profile,
   workload grants on resources (storage, configuration, gRPC), replay
   consumption, the workload token, introspection and discovery. Requires
   the [Resource Registry DEP](resource-registry-2026-12-10.md).
6. **Lifecycle checks** once authorization controls are merged. Until then,
   removing the workload grant or the trust entry is the only way to stop an
   agent; maintainers may prefer to wait for this step before advertising
   the profile.
7. **DPoP output binding** (`requireDPoP` resources) once DPoP is merged.

ID-JAG redemption (#5182) can then be a small follow-up on steps 3 and 4.

### Risks and Mitigations

- **Individual draft.** WAG -02 may change its type, claims or discovery
  value. The profile pins `typ` and `-02`, is opt-in, and lives behind a
  `ProfileSpec`, so a later revision is a new spec rather than a change of
  the trust layer.
- **Provider drift.** The Anthropic rules are configuration, not code; no
  provider detail is a requirement for other issuers.
- **Scope of dependencies.** Replay storage, authorization controls and the
  resource registry must land first. Each has value on its own.
- **Operator mistakes.** Ambiguous trust, unknown issuers in static
  workload grants and reserved claims are configuration errors, not runtime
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

- ID-JAG redemption (`id_jag` profile, #5182), reusing this trust layer.
- Bound WAGs and a JWT-DPoP WAG profile, if the draft defines them.
- Delegated access: a user's token plus an agent's WAG as the `actor_token`
  of an RFC 8693 token exchange (the fork implements a local profile with
  delegation records). RFC 8693 leaves the actor authorization to the
  server (`may_act`, §4.4, is its only signal) and the agent-specific
  proposals are still individual drafts, so this waits until a working
  group adopts an approach.
- OpenID discovery of issuer keys from the issuer's metadata.
- Trust entries managed through the gRPC API.
- CEL conditions on workload grants.
