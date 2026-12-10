# Workload authorization grants (WAG)

Tracking: [mayflower/dex#1](https://github.com/mayflower/dex/issues/1) · Implemented in
[mayflower/dex#11](https://github.com/mayflower/dex/issues/11).

Agents run by a local platform or hosted by another provider can obtain
access tokens for Dex resources without an OAuth client registration per
agent. The platform, a **Workload Identity Provider (WIP)**, signs a short
assertion for one agent: a Workload Authorization Grant. Dex verifies it
against explicit trust, applies local policy and issues an access token for
one resource. Dex creates no client, user or directory record for the agent.

The platform creates, authenticates and retires its workload identities.
Dex decides which of them may obtain which tokens.

## Supported revision

- [draft-carleton-workload-authz-grant-02](https://datatracker.ietf.org/doc/html/draft-carleton-workload-authz-grant-02),
  an individual draft. Dex implements this revision only. A later revision
  may change the type, claims or discovery value and needs a new review.
- Anthropic's beta acceptance rules for managed agents
  ([accept workload authorization grants](https://platform.claude.com/docs/en/managed-agents/accept-workload-authorization-grants))
  as one **provider profile**: everything provider-specific is configuration
  (issuer, algorithms, lifetime, account, claim conditions). No provider
  detail is a requirement for other issuers.

## Request

A WAG is redeemed with the JWT bearer grant (RFC 7523) **without client
authentication**:

```http
POST /token HTTP/1.1
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
&assertion=eyJ0eXAiOiJvYXV0aC13YWcrand0Ii...
&resource=https://orders.example.com/api
&scope=orders.read
```

```json
{"access_token": "eyJ...", "token_type": "Bearer", "expires_in": 300, "scope": "orders.read"}
```

- The protected header `typ` is `oauth-wag+jwt`. It selects the WAG profile;
  the same grant type also serves ID-JAGs (`oauth-id-jag+jwt`), which need a
  client ([id-jag-acceptance.md](id-jag-acceptance.md)).
- Client credentials are **refused** (`invalid_request`), not ignored: a WAG
  has no client, and Dex never manufactures a platform client.
- `resource` is required (`invalid_target` otherwise; WAG -02 permits an AS
  to require it). It names one Dex resource.
- `scope` is optional, see [Scopes](#scopes).
- Responses never contain a refresh token or an ID token (WAG -02 §6).
- The JWT-DPoP grant does not serve WAGs (`invalid_grant`): there is no
  bound-WAG profile.

## Validation

Assertion trust ([assertion-trust.md](assertion-trust.md)) and the WAG
profile check, in this order:

1. Size limit, compact JWS, an algorithm the trust entry allows (asymmetric
   only), `typ` `oauth-wag+jwt`.
2. Exactly one trust entry for the unverified `iss` and partition claim,
   trusted for the `wag` profile and the `workload` principal kind. There is
   no fallback to another tenant or issuer.
3. Signature with the entry's keys: an inline `jwks` or a configured
   `jwksURI` ([key sets](assertion-trust.md#key-sets)). A `jku`, `x5u` or
   `jwk` header is never used.
4. A strictly parsed payload: no member named twice, registered claims by
   their exact names. Required claims with types and size limits: `iss`, `sub` (string, at most
   256 bytes), `aud`, `exp`, `iat`, `jti` (string, at most 256 bytes).
   `nbf` is enforced when present. The lifetime `exp - iat` is bounded by
   the entry's `maxLifetime`, with the shared clock skew.
5. `aud` is Dex's issuer URL exactly, as a string or a one-element array. A
   second audience or the token endpoint URL is refused.
6. `aud_tenant`, when present, is a string of 1 to 256 bytes; `scope`, when
   present, is a string. A trust entry's `audienceTenant` is an ID-JAG
   setting: it is refused on an entry trusted only for `wag`, and ignored for
   WAGs on an entry trusted for both profiles. WAG accounts are mapped per
   resource, below.
7. `cnf`, `act` and `authorization_details` are refused: Dex implements no
   bound-WAG or delegation profile and does not serve such a grant as if it
   were unconstrained. An `authorization_details` request parameter is
   refused as well. WAG self-tokens carry scopes only; an agent acting for a
   user can obtain details through a delegated exchange ([rar.md](rar.md)). A WAG with `client_id` is bound to a client as the
   actor token of a delegated exchange ([delegation.md](delegation.md)) and
   is not redeemable.
8. `nickname` is display text. It is never matched, logged or used for
   identity or authorization.

## Errors

Errors carry a description that says who must act:

| Error | Cause |
| --- | --- |
| `invalid_grant` | the WAG fails validation, its issuer, tenant or workload is disabled, it was already redeemed, no workload grant matches, a `requireDPoP` resource gets no proof |
| `invalid_scope` | a requested scope exceeds the WAG's `scope` claim or the entitlement; no permitted scope remains; nothing requested and no default (RFC 6749 §3.3) |
| `invalid_target` | `resource` missing or not a Dex resource |
| `invalid_request` | client credentials, an `authorization_details` parameter, or a DPoP header while DPoP is disabled |
| `invalid_dpop_proof`, `use_dpop_nonce` | the DPoP proof is invalid or needs the server nonce |
| `server_error` | replay protection or storage unavailable (fails closed) |
| `503 temporarily_unavailable` | the issuer's key endpoint is unreachable or failing and no cached key verifies the WAG; retry after `Retry-After` (30 s) |

## Local authorization

Trust says whose signatures Dex verifies. **Workload grants** on a resource
say what verified workloads may obtain. A trusted issuer without a workload
grant on the requested resource obtains nothing.

```yaml
resources:
  - id: https://orders.example.com/api
    scopes: [orders.read, orders.write]
    workloads:
      # Every agent of the local platform; orders.read when nothing is asked for.
      - issuer: https://platform.internal.example
        scopes: [orders.read, orders.write]
        defaultScopes: [orders.read]
      # One customer of a hosted provider, for its account at this server and
      # one of its workspaces.
      - issuer: https://identity.anthropic.com/issuers/iss_abcdefghijklmnopqrstuv
        audienceTenant: acme-prod
        claims:
          - name: workspace
            values: [wrkspc_01]
        scopes: [orders.read]
      # Two named agents of one tenant of a shared issuer.
      - issuer: https://shared.example.com
        tenant: acme
        subjects: [agent-1, agent-2]
        scopes: [orders.read]
```

The same list is managed through the gRPC API (`Resource.workloads`) and
stored by every backend.

A WAG matches an entry when all of these hold:

| Field | Rule |
| --- | --- |
| `issuer` | equals the verified `iss` exactly |
| `tenant` | equals the tenant of the matched trust entry (empty: an entry without a tenant partition only, never every tenant; unlike an issuer authorization control, where an empty tenant covers all tenants, [lifecycle.md](lifecycle.md#authorization-controls)) |
| `audienceTenant` | equals the WAG's `aud_tenant`; empty matches only a WAG **without** `aud_tenant` |
| `subjects` | when listed, contains `sub` |
| `claims` | when listed, each named claim is a string equal to one of its values |

- The scopes of all matching entries add up. No match is `invalid_grant`:
  "An administrator of this authorization server must grant access."
- `tenant` and `audienceTenant` are different things. `tenant` is the
  **source** partition at the issuer (for example the provider's customer
  organization). `aud_tenant` is the **recipient** account at Dex the
  customer asks for. An entry names the one account it grants; a caller
  cannot choose another customer's account, and a WAG that names an account
  matches no entry without one.
- Claim conditions are per entry and therefore per issuer. Similarly named
  claims of different issuers are unrelated. Registered claims, `scope`,
  `aud_tenant`, `cnf`, `act` and `nickname` cannot be conditions.
- Wildcards are not supported anywhere.
- A **shared issuer** that signs for several customers must be trusted with
  one `tenant` partition per customer ([assertion-trust.md](assertion-trust.md)).
  An entry without a partition treats every WAG of the issuer as one
  namespace: the same `sub` from two customers is then one principal, with
  one control, one replay context and the same entitlements. Use it only
  for an issuer that serves a single customer, such as Anthropic's
  per-organization issuers.
- With a static configuration (`resources` in the config file), every
  workload grant needs a trust entry for exactly its issuer and tenant that
  is trusted for `wag`; otherwise Dex refuses to start.

### Scopes

| Request `scope` | WAG `scope` claim | Granted |
| --- | --- | --- |
| present | absent | the requested scopes; each must be permitted by a matching entry |
| present | present | the requested scopes; each must be in the claim **and** permitted |
| absent | present | the claim's scopes that are permitted; none permitted is an error |
| absent | absent | the `defaultScopes` of the matching entries; none is an error |

The signed `scope` claim is a ceiling the request cannot exceed. Every
violation is `invalid_scope`.

## Issued token

An RFC 9068 access token for the resource:

```json
{
  "iss": "https://dex.example.com",
  "sub": "<namespaced workload subject>",
  "aud": "https://orders.example.com/api",
  "scope": "orders.read",
  "jti": "...", "iat": 1765360000, "exp": 1765360300,
  "assertion": {"iss": "https://identity.anthropic.com/issuers/iss_...", "profile": "wag", "aud_tenant": "acme-prod"}
}
```

- `sub` encodes the WIP's `sub` in the namespace of the issuer and tenant
  (`assertion.PrincipalNamespace`, kind `workload`). The same `sub` from two
  issuers, or from two tenants of one issuer, is two different principals
  with separate controls and entitlements.
- There is no `client_id` and no `azp`. The token is marked as a workload
  token by `assertion.profile: wag`. Dex refuses to sign a clientless token
  for any other profile, a workload token naming a client, or a workload
  token that claims exchange provenance.
- Introspection reports `active`, `sub`, `aud`, `scope`, `exp` and the
  `assertion` object, without a client. Every authorized resource server
  can introspect it; no client record is looked up or fabricated.
- A workload token cannot be the subject token of a token exchange
  ("Workload tokens cannot be exchanged."): exchange provenance is recorded
  per client.

### Lifetime

The token lives `min(resource accessTokenLifetime, 5 minutes)`.

WAG -02 §6 recommends that the token not significantly outlive the
assertion. Anthropic's assertions live at most 45 seconds and its example
response has `expires_in: 300`. Five minutes is the documented compromise:

- An agent obtains a new WAG for every token, so a short token costs one
  more signature, not a user interaction.
- The bound is also the revocation bound for a resource server that
  validates the JWT locally: after an agent, tenant or issuer is disabled,
  such a resource server accepts its tokens for at most five minutes.
  Introspection reports them inactive at once (see below).
- A deployment cannot extend it. A longer bound would need its own
  justification and its own revocation story.

## Replay

WAGs are **single use**. The `wag` replay profile
([replay-protection.md](replay-protection.md)) records the `jti` in the
shared storage, keyed by issuer and tenant, for at most one hour. The
first successful redemption consumes it, atomically across replicas and
across restarts. A request refused for any reason (scope, resource,
entitlement, controls, DPoP) consumes nothing, so the platform may retry
the same WAG after fixing the request.

## Lifecycle and the issuer contract

Short assertions alone cannot stop a platform that keeps signing for an
agent. Before the `jti` is consumed, Dex checks the authorization controls
([lifecycle.md](lifecycle.md)) for the issuer, the tenant and the workload
principal against the WAG's `iat`:

```json
{"target": {"scope": "principal", "principal_kind": "workload",
            "issuer": "https://shared.example.com", "tenant": "acme", "subject": "agent-1"},
 "action": "AUTHORIZATION_ACTION_DISABLE"}
```

A disabled workload obtains no token, however fresh its WAG; other agents
of the same platform are unaffected. Introspection reports the workload's
issued tokens inactive. Disabling the issuer stops every agent of the
platform. Deleting the resource retires its tokens.

A Workload Identity Provider that Dex trusts must:

- use an `https` issuer identifier without query or fragment (§5.1); the
  trust configuration refuses any other (plain HTTP only on loopback, for
  local development);
- give each workload a **unique subject that is never reassigned**, within
  the issuer and tenant;
- sign WAGs only for workloads it has **authenticated**, with `aud` set to
  this Dex issuer, a fresh `jti`, and a short lifetime;
- publish its keys at the configured location and **rotate** them by
  publishing the new key before using it (Dex refetches a `jwksURI` when a
  signature does not verify with the cached keys, at most every 30 seconds);
- **stop issuing** WAGs for an agent it retires. Dex's control stops
  redemption independently; the operator should apply both.

## DPoP output binding

DPoP ([dpop.md](dpop.md)) is optional on a WAG redemption:

- With a valid `DPoP` proof the token is bound (`cnf.jkt`, `token_type:
  DPoP`), and introspection reports `cnf`.
- A resource with `requireDPoP: true` refuses a redemption without a proof:
  `invalid_grant`, "Sender-constrained tokens required for this resource
  server". The token is never downgraded to bearer.
- Proof and nonce are checked before the WAG's `jti` is consumed. A
  `use_dpop_nonce` challenge leaves the WAG unconsumed: the agent retries
  the **same** WAG with a fresh proof carrying the nonce.
- A resource that permits bearer tokens gets one when no proof is sent.

This binds the **access token**, not the WAG. A WAG stolen before its
redemption is still a bearer credential for its short lifetime. It is not a
standardized bound-WAG or JWT-DPoP WAG profile.

## Discovery

With at least one issuer trusted for `wag` and the JWT bearer grant
enabled, the metadata lists `urn:ietf:params:oauth:grant-type:jwt-bearer`
in `grant_types_supported` and `urn:ietf:params:oauth:grant-profile:wag` in
`authorization_grant_profiles_supported` (WAG -02 §8). Trusted issuers are
never disclosed. `jwt-dpop` is advertised only for ID-JAG acceptance.

## Audit

A redemption records the `token` event with action
`urn:ietf:params:oauth:grant-type:jwt-bearer`, the
verified `assertion_issuer` and `assertion_tenant`, the workload principal
(`subject`, namespaced `connector`), the resource and the outcome. There is
no `client`. The WAG, the access token and the `nickname` are never
recorded ([audit.md](audit.md)).

## Provider profile: Anthropic managed agents (beta)

| Item | Anthropic | Dex configuration |
| --- | --- | --- |
| Issuer | `https://identity.anthropic.com/issuers/iss_...`, one per customer organization | `assertionTrust` entry with exactly that issuer, `profiles: [wag]`, `principalKinds: [workload]` |
| Keys | OpenID discovery under the issuer, `jwks_uri` | `jwksURI`: the `jwks_uri` of the issuer's discovery document. Dex does not fetch discovery itself; check that its `issuer` equals the configured issuer |
| Algorithm | ES256 | `algorithms: [ES256]` |
| Lifetime | at most 45 s, `nbf` set | `maxLifetime: 1m` |
| Audience | one-element array | accepted |
| Subject | `wimse://identity.anthropic.com/issuers/iss_.../agent/agent_...` | used as the workload's subject |
| `workspace`, `agent_id`, `platform` | claims | `claims` conditions of a workload grant |
| `tenant` | the organization's issuer ID | identical for all grants of the issuer; a `tenant` partition is not needed |
| `aud_tenant` | the account the customer configured | `audienceTenant` of the workload grant |
| `scope` | optional | ceiling; without request or claim scope, `defaultScopes` |
| Replay | the receiver rejects a repeated `jti` | always single use |
| Response | `Bearer`, `expires_in`, no refresh token | as specified |

```yaml
assertionTrust:
  issuers:
    - issuer: https://identity.anthropic.com/issuers/iss_abcdefghijklmnopqrstuv
      profiles: [wag]
      principalKinds: [workload]
      algorithms: [ES256]
      jwksURI: https://identity.anthropic.com/issuers/iss_abcdefghijklmnopqrstuv/jwks  # from discovery
      maxLifetime: 1m
```

This profile is tested with recorded-shape fixtures only. No run against
real beta access has been recorded ([interop.md](interop.md)).

## Not included

- Dex does not issue WAGs and is no workload scheduler, ownership
  directory or SCIM service.
- No bound WAG (`cnf` in the WAG), no `act` in a WAG (a WAG can be the
  actor token of a delegation, [delegation.md](delegation.md)), no rich
  authorization requests: `authorization_details` is refused
  ([rar.md](rar.md), #16). WAG tokens carry no `acr` or `amr`
  ([step-up.md](step-up.md#tokens), #17).
- No automatic OpenID discovery of issuer keys; configure `jwksURI`.

## Upstream proposal

The generic part is a candidate for an upstream Dex proposal (DEP):
clientless JWT bearer redemption of typed workload assertions, workload
grants on resources, single-use replay and lifecycle checks. The pinned
draft revision, the provider profile and the five-minute bound stay
explicit; upstream acceptance is not assumed.
