# Assertion trust and principal resolution

Tracking: [mayflower/dex#1](https://github.com/mayflower/dex/issues/1) · Implemented in
[mayflower/dex#4](https://github.com/mayflower/dex/issues/4).

ID-JAGs and workload authorization grants (WAG) both arrive through the JWT
bearer grant, but they establish different kinds of authority. `server/assertion`
verifies such assertions against explicit trust and resolves the verified
subject to a stable principal. The configuration file section is
`assertionTrust`. The ID-JAG profile is accepted by the JWT bearer grant
([id-jag-acceptance.md](id-jag-acceptance.md), #10), the WAG profile
without an OAuth client ([wag.md](wag.md), #11).

## Trust configuration

Each trust entry is keyed by its **exact issuer**, the **profiles** it may
assert and an optional **tenant**:

```yaml
issuers:
  - issuer: https://idp.example.com           # compared exactly with the verified iss
    profiles: [id_jag]                         # enabling one profile never enables another
    principalKinds: [human]
    algorithms: [ES256]                        # asymmetric only; HS*/none are rejected
    jwksURI: https://idp.example.com/jwks      # or an inline `jwks`; never a URL from the token
    maxLifetime: 10m                           # default 10m, at most 1h
    # singleUse: true                          # accept each ID-JAG once (replay-protection.md)
    identityBinding:                           # optional, see below
      mode: connector
      connectorID: ldap
      subjectClaim: uid
  - issuer: https://agents.example.com
    profiles: [wag]
    principalKinds: [workload]
    algorithms: [ES256]
    jwksURI: https://agents.example.com/jwks
    tenant: {claim: org, value: org-a}         # the verified claim must equal the value
```

Configuration validation rejects:

- an issuer that is not an `https` URL, or that has a query, a fragment or
  user information (RFC 8414 §2; for WAG
  draft-carleton-workload-authz-grant-02 §5.1). Plain HTTP is accepted only
  on a loopback host, for local development and the examples;
- unknown profiles, and principal kinds that do not match a profile;
- symmetric algorithms and `none`;
- two key sources at once, or none at all; non-HTTPS key URLs (plain HTTP only on loopback);
- a `maxLifetime` that is too long or longer than the profile's replay retention;
- incomplete or unknown identity bindings, and a connector bound by more
  than one issuer or tenant: they would share the connector's users, so one
  could assert the other's;
- **ambiguous trust**: two entries for the same issuer and profile are allowed
  only when both are tenant-scoped on the same claim with different values.

## Verification

1. Size limit (16 KiB) and compact JWS form. The algorithm must be one of the
   allowed asymmetric algorithms, otherwise the token is not parsed at all.
2. The protected `typ` must equal the profile's type (ID-JAG: `oauth-id-jag+jwt`,
   WAG: `oauth-wag+jwt`; case and an `application/` prefix are ignored).
3. `iss` and the tenant claim from the **unverified** payload only select the one
   trust entry. Without an exact match the assertion is rejected; there is no
   fallback to another tenant or issuer.
4. The entry's algorithm allowlist and its configured keys verify the
   signature. A key's `kid`, `alg` and `use` must match when present, for
   inline `jwks` as for `jwksURI`. Key URLs in the token (`jku`, `x5u`,
   `jwk`) are never used.
5. From the **verified** payload: exact `iss`, `aud` containing an expected
   audience, required `sub`/`jti`/`iat`/`exp`, time checks with one minute
   of leeway, the lifetime limit and the tenant value.
6. Principal resolution, then replay preparation. Verification consumes no
   replay state; the authorized operation consumes it last (see
   [replay-protection.md](replay-protection.md)).

The payload is parsed strictly, the unverified routing hints as well as
the verified claims: it must be one JSON object, no object in it may name a
member twice (RFC 7519 §4), and the registered claims are read by their exact
names and must have their registered types. `SUB` is an unregistered claim,
never `sub`. A member named twice is `malformed_assertion`.

Every rejection is `invalid_grant`; a rejected actor token of a delegated
exchange is `invalid_request` ([delegation.md](delegation.md#errors)). The
audit event's `reason` is that OAuth error code ([audit.md](audit.md)). The detailed reason goes only to the
log line of the grant (`ID-JAG rejected`, `WAG rejected`, or `delegated
token exchange refused` with the prefix `actor_`): `untrusted_issuer`,
`tenant_mismatch`, `unexpected_type`, `disallowed_algorithm`,
`invalid_signature`, `invalid_audience`, `expired`, `not_yet_valid`,
`lifetime_too_long`, `missing_claim`, `unmapped_subject`,
`malformed_assertion` and `unsupported_profile` (a profile this Dex does
not serve). Two outages are not rejections:

- unavailable replay protection (reason `replay_unavailable`) fails closed
  with `server_error`;
- an outage of the issuer's key endpoint (reason `keys_unavailable`) is
  `503 temporarily_unavailable` with `Retry-After: 30`. `invalid_grant`
  would tell an ID-JAG client to give up (draft-06 §4.4.3) although the
  assertion may be valid. The audit `reason` is `temporarily_unavailable`.

## Key sets

A `jwksURI` is fetched by the same key resolver as client `jwks_uri`s
([client-authentication.md](client-authentication.md)):

- only the configured URL, `https` (plain HTTP only on loopback); redirects
  are not followed. The environment's proxy settings (`HTTP_PROXY`,
  `HTTPS_PROXY`, `NO_PROXY`) apply, as for Dex's other requests to identity
  providers: the URL and the proxy are both the operator's configuration;
- a five-second timeout and a response of at most 64 KiB holding 1 to 16
  valid public keys;
- cached for ten minutes. An assertion signed with an unknown key triggers at
  most one refetch per URL every 30 seconds, so unauthenticated requests
  (WAG, the JWT-DPoP grant) cannot drive traffic to the issuer;
- while refetches fail, the cached keys keep verifying for up to 30 minutes
  after the last successful fetch; then they are dropped and every assertion
  of the issuer gets `keys_unavailable` until the endpoint answers again. An
  unknown key during a failure is `keys_unavailable` too: it may be a new key
  that could not be fetched.

## Principals

| Kind | Resolution | Namespace |
| --- | --- | --- |
| Human, federated (default) | `sub` within the issuer | Synthetic namespace `human:<digest(issuer)>`; never a connector |
| Human, `identityBinding.mode: connector` | The configured claim becomes the user ID of the named connector | The connector, deliberately bound |
| Workload | `sub` within issuer **and tenant** | Synthetic namespace `workload:<digest(issuer, tenant)>` |

The namespace digest is computed over a length-prefixed encoding of kind,
issuer and tenant. The same textual subject under another issuer, tenant or
principal kind is therefore always a different principal.

**Identity binding.** A connector may map users by a claim other than `sub`
(for example the OIDC connector's `userIDKey`), and an issuer may use pairwise
subjects. Dex therefore never assumes that an assertion's `sub` equals a
connector user ID. The operator names the claim that does. If the claim is
missing, the assertion is rejected (`unmapped_subject`). Email addresses are
never used to link identities.

## Client authentication per profile

The JWT bearer grant serves several profiles with different client
requirements. A grant implementing `grants.ProfileGrant` declares the
requirement of the selected profile **before** the shared phases run:

- ID-JAG: an authenticated confidential client is required. The shared client
  authentication (#18), scope validation and connector authorization
  (`allowedConnectors`, connector `grantTypes`) run before the grant sees the
  request; there is no second, later authentication path.
- WAG: the request is explicitly **clientless** (`ClientAuthClientless`, with
  `Request.Clientless` set). Client credentials are rejected as ambiguous,
  cross-client scopes are refused, and a connector cannot be used. The
  resource's workload grants authorize the request ([wag.md](wag.md)).
