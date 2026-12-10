# DPoP-bound ID-JAGs and the JWT-DPoP grant

Tracking: [mayflower/dex#24](https://github.com/mayflower/dex/issues/24) · Part of
[mayflower/dex#1](https://github.com/mayflower/dex/issues/1).

A bearer ID-JAG can be redeemed by anyone who holds it. A **DPoP-bound** ID-JAG
carries the RFC 7638 thumbprint of the client's DPoP key as `cnf.jkt`. Only
the holder of the private key can redeem it, and the access token it yields
is bound to the same key. Dex implements both roles:

- **IdP** (issuance, [id-jag.md](id-jag.md)): token exchange with a `DPoP`
  proof yields an ID-JAG bound to the proof's key.
- **Resource authorization server** (redemption,
  [id-jag-acceptance.md](id-jag-acceptance.md)): the JWT-DPoP grant redeems a
  bound ID-JAG with a proof of its key.

Pinned specifications:

- [draft-ietf-oauth-identity-assertion-authz-grant-06](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-assertion-authz-grant-06)
  §4.4 and §9.11;
- [draft-parecki-oauth-jwt-dpop-grant-02](https://datatracker.ietf.org/doc/html/draft-parecki-oauth-jwt-dpop-grant-02),
  grant type `urn:ietf:params:oauth:grant-type:jwt-dpop`;
- [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449.html) (DPoP proofs, see
  [dpop.md](dpop.md)) and RFC 7800 (`cnf`).

Both drafts are work in progress. Dex implements the versions above; a later
version can change the grant type, claims or error codes.

## Flow

```text
Agent                        Dex (IdP)                     Resource AS (e.g. Dex)
  | token exchange + DPoP proof |                                  |
  |---------------------------->| ID-JAG with cnf.jkt              |
  |<----------------------------|                                  |
  | jwt-dpop grant + ID-JAG + DPoP proof (same key)                |
  |--------------------------------------------------------------->|
  |                        access token with cnf.jkt, token_type DPoP
  |<---------------------------------------------------------------|
```

The agent uses **one DPoP key** for both steps. Its client authentication
key (`private_key_jwt`), if any, is independent and may be a different key.

## Issuing bound ID-JAGs (Dex as IdP)

A target accepts bound ID-JAGs only when its policy says so:

```yaml
staticClients:
  - id: wiki-app
    secret: …
    authorization:
      idJAG:
        targets:
          - audience: https://chat.example/
            scopes: [chat.read]
            dpop: true            # the target redeems DPoP-bound ID-JAGs
```

The gRPC API carries the same flag (`IDJAGTarget.dpop`).

| Request | Result |
| --- | --- |
| No `DPoP` header | an unbound ID-JAG, as before |
| A valid proof (`htm` `POST`, `htu` Dex's token endpoint), target with `dpop: true` | ID-JAG with `cnf: {"jkt": "<proof key thumbprint>"}`; `token_type` stays `N_A` |
| A valid proof, target without `dpop`, or a legacy `idJAGPolicies` audience | `invalid_request`: Dex does not hand out a binding the target may ignore (JWT-DPoP draft-02 §7.1) |
| An invalid proof | `400 invalid_dpop_proof` (or `use_dpop_nonce`), nothing consumed |
| A subject token bound to a DPoP key (an ID token or refresh token from a DPoP flow, [dpop.md](dpop.md)) without a proof | `400 invalid_dpop_proof` |
| Such a subject token with a proof of another key | `invalid_request` |
| Such a subject token with a proof of its key | an ID-JAG bound to the same key; a bound subject never yields a bearer ID-JAG |

Client authentication stays mandatory for issuance; the proof does not
replace it. The proof's `jti` is single use like every DPoP proof at the
token endpoint. It is recorded once the proof, client authentication and the
request's syntax have been checked, before the exchange's own policy runs: a
request refused by the policy (target, subject token, key mismatch) has used
its proof, and a retry needs a fresh one, as every DPoP request does
(RFC 9449 §11.1). A refused proof or a nonce challenge records nothing.

The other branches of the token exchange grant bind their tokens to a proof
as well: an identity exchange (`connector_id`) returns an access or ID token
with `cnf.jkt`, and a resource exchange or delegation a bound access token
for the resource, all with `token_type: DPoP` ([dpop.md](dpop.md#which-grants-bind-tokens)).
Only the ID-JAG branch keeps `token_type: N_A`, since an ID-JAG is a grant,
not an access token.

## Redeeming bound ID-JAGs (Dex as resource AS)

### The JWT-DPoP grant

```http
POST /token
DPoP: eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7…
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:jwt-dpop
&assertion=eyJ0eXAiOiJvYXV0aC1pZC1qYWcrand0Ii…
```

```json
{"access_token": "eyJ…", "token_type": "DPoP", "expires_in": 300, "scope": "orders.read"}
```

Checks, in this order (JWT-DPoP draft-02 §5):

1. The proof: present and valid for `POST` on Dex's token endpoint, with a
   current nonce where nonces are required. Failures are
   `invalid_dpop_proof` or `use_dpop_nonce`, before the assertion is looked
   at.
2. Client authentication, when the client sends credentials (see below).
3. The ID-JAG, exactly as for the JWT bearer grant
   ([id-jag-acceptance.md](id-jag-acceptance.md#validation)), plus:
   `cnf` must be present and contain **exactly one member, `jkt`**, a
   well-formed SHA-256 thumbprint. An ID-JAG without `cnf`, with another or
   an additional confirmation method (`jwk`, `x5t#S256`, …) is
   `invalid_grant`.
4. The proof's key thumbprint equals `cnf.jkt`; otherwise `invalid_grant`.
5. Local entitlement (the resource grant's `idJAG` sources), scopes,
   lifecycle controls.

Without client credentials, steps 3 and 4 come before the client is
identified: an ID-JAG whose key is not proven identifies no client.

The proof's `jti` (and a client assertion's) is recorded after steps 1–4 and
before step 5; a request refused in step 5 has used its proof, and a retry
needs a fresh one, as every DPoP request does. The ID-JAG's `jti`, for
single-use issuers, is recorded only after step 5 passed. A refused proof, a
nonce challenge or a key mismatch consumes nothing; the agent can retry with
a correct proof.

The access token carries `cnf.jkt` of the proof key and is used with
`Authorization: DPoP` ([dpop.md](dpop.md#your-api)). Introspection reports
the `cnf`.

`jwt-dpop` is its own grant type where grant types are listed: in
`oauth2.grantTypes`, in a connector's `grantTypes` (for principals bound to
a connector; `jwt-bearer` and `jwt-dpop` are both accepted there) and as the
audit `action`. The resource entitlement is the exception (see below).

### Bound ID-JAGs are never bearer grants

The JWT bearer grant refuses an ID-JAG with `cnf`, with or without a `DPoP`
header (`invalid_grant`, JWT-DPoP draft-02 §5.2). A stolen bound ID-JAG is
useless without the key.

### Unbound ID-JAGs with a proof

An unbound ID-JAG is redeemed through the JWT bearer grant as before. If the
request carries a valid proof, the access token is bound to its key
(draft-06 §9.11.1.2.3) and `token_type` is `DPoP`. Client authentication is
required as always.

### Client authentication

Draft-06 §4.4 lets the proof of a bound ID-JAG's key stand in for client
authentication. Dex allows this **only per ID-JAG source**:

```yaml
resources:
  - id: https://orders.example.com/api
    scopes: [orders.read]
    requireDPoP: true
    grants:
      - clientID: crm-agent
        grantTypes: ["urn:ietf:params:oauth:grant-type:jwt-bearer"]
        scopes: [orders.read]
        idJAG:
          - issuer: https://idp.example.com
            scopes: [orders.read]
            bindingAuthenticatesClient: true   # bound ID-JAGs need no client credentials
```

| JWT-DPoP request | Result |
| --- | --- |
| Client credentials (secret, `private_key_jwt`) | authenticated as always; the ID-JAG's `client_id` must be that client |
| No credentials, bound ID-JAG, source with `bindingAuthenticatesClient` | the client is identified by the verified ID-JAG's `client_id` (a registered client), not authenticated; a `client_id` parameter, if sent, must match |
| No credentials, bound ID-JAG, source without the flag | `401 invalid_client` |
| No credentials, unbound ID-JAG | `401 invalid_client` (draft-06 §4.4) |
| No credentials, `client_id` of an unknown client | `401 invalid_client` |
| No credentials, client with an explicit `authentication.methods` policy ([client-authentication.md](client-authentication.md)) | `401 invalid_client`: the client must use one of its methods |

The resource grant entry for the JWT bearer grant type covers both grant
types; there is no separate entitlement for `jwt-dpop`. The flag is
available in the configuration file and through gRPC
(`IDJAGSource.binding_authenticates_client`). Audit records such a client
with `authenticated: false` and `auth_method: dpop_bound_assertion`.

Without client authentication, anyone holding the agent's DPoP private key
and a bound ID-JAG can redeem it. Enable the flag only where the DPoP key is
protected at least as well as a client credential would be.

### Resources that require DPoP

For a resource with `requireDPoP: true`, an ID-JAG redemption without a
proof is refused with `invalid_grant` and the description
`Sender-constrained tokens required for this resource server`
(draft-06 §9.11.1.2.4). With a proof (bound or unbound ID-JAG), the token is
bound.

### Error codes

| Situation | JWT-DPoP grant | JWT bearer grant |
| --- | --- | --- |
| No proof | `invalid_dpop_proof` | bearer token (or `invalid_grant` for a `requireDPoP` resource) |
| Invalid proof, replayed proof | `invalid_dpop_proof` | `invalid_dpop_proof` |
| Nonce required | `use_dpop_nonce` with `DPoP-Nonce` | same |
| ID-JAG bound, proof of another key | `invalid_grant` | `invalid_grant` (bound ID-JAG) |
| ID-JAG without `cnf` | `invalid_grant` | served |
| Unsupported or additional `cnf` member | `invalid_grant` | `invalid_grant` |

Draft-06 §9.11.1.2.2 describes a missing proof for a bound ID-JAG as
`invalid_grant` "Proof of possession required for this authorization grant".
That case arises only under the JWT bearer grant, where Dex answers
`invalid_grant` (bound ID-JAG). The JWT-DPoP grant requires a proof by
definition and answers its absence with `invalid_dpop_proof`, as JWT-DPoP
draft-02 §5 step 1 prescribes.

## Replay policy

Each DPoP proof is accepted once across all replicas (profile `dpop`). An
ID-JAG may by default be redeemed again within its lifetime, each time with a
fresh proof (draft-06 §4.4.4). To accept each ID-JAG of an issuer only once,
set `singleUse` on its trust entry:

```yaml
assertionTrust:
  issuers:
    - issuer: https://idp.example.com
      profiles: [id_jag]
      singleUse: true          # each ID-JAG once, on every replica
      …
```

A single-use ID-JAG's `jti` is recorded only after every other check passed,
together with the proof's `jti`. The setting applies to bound and unbound
ID-JAGs of the issuer. Both records are kept a grace period beyond their
acceptance window, so garbage collection on a replica whose clock runs ahead
cannot re-admit them on a slower one; replica clocks must differ by less than
that grace ([replay-protection.md](replay-protection.md#clock-assumption)).

## Discovery

With DPoP enabled (the default) and an issuer trusted for `id_jag`,
discovery lists `urn:ietf:params:oauth:grant-type:jwt-dpop` in
`grant_types_supported`. With `oauth2.dpop.disabled`, the grant is neither
advertised nor served (`unsupported_grant_type`), and the configuration
check rejects targets with `dpop: true` and sources with
`bindingAuthenticatesClient`. While DPoP is disabled, a `DPoP` header on an
ID-JAG exchange or a JWT bearer redemption is refused with `invalid_request`
rather than ignored: the client asked for a binding it would not get.

Without `oauth2.grantTypes`, `dex serve` enables both JWT grant types by
default; they are still served only with trust for `id_jag`. An explicit
`oauth2.grantTypes` list must name
`urn:ietf:params:oauth:grant-type:jwt-dpop` (and `jwt-bearer`) to serve
them.

## Boundaries

- Only `cnf.jkt` (DPoP) is supported as a confirmation method; mTLS-bound
  (`x5t#S256`) and `jwk` confirmations are refused.
- A target's `dpop` flag is Dex's record of what the target accepts; Dex
  cannot verify it. A target that ignores `cnf` would accept a bound ID-JAG
  as a bearer grant.
- [Metadata clients](client-metadata.md) cannot be identified from a
  bound ID-JAG; they must authenticate.
- WAG output binding: [wag.md](wag.md#dpop-output-binding).
