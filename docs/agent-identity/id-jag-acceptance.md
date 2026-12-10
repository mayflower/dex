# Redeeming ID-JAGs: Dex as Resource Authorization Server

Dex accepts Identity Assertion JWT Authorization Grants (ID-JAG,
[draft-ietf-oauth-identity-assertion-authz-grant-06](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-assertion-authz-grant-06)
§4.4) issued by trusted enterprise IdPs, through the
[RFC 7523](https://www.rfc-editor.org/rfc/rfc7523.html) JWT bearer grant. A
client presents an ID-JAG its user's IdP issued for Dex. Dex then issues an
[RFC 9068](https://www.rfc-editor.org/rfc/rfc9068.html) access token for
one of its registered resources ([resources.md](resources.md)).

Dex itself can also be that IdP; see [id-jag.md](id-jag.md) for the issuing
side.

Acceptance rests on two separate decisions. Neither implies the other:

- **Cryptographic trust:** whose signatures Dex verifies for the `id_jag`
  profile, and how their subjects map to Dex principals. This is configured
  in `assertionTrust` ([assertion-trust.md](assertion-trust.md)). Trusting an
  issuer for WAG, or an SSO connector to the same IdP, confers nothing here.
- **Local entitlement:** which client may redeem which issuer's ID-JAGs, for
  which resource and scopes. This is configured on the resource grant
  (`idJAG` sources), in the configuration file or through gRPC.

## Configuration

```yaml
assertionTrust:
  issuers:
    - issuer: https://idp.example.com          # compared exactly with iss
      profiles: [id_jag]
      principalKinds: [human]
      algorithms: [RS256, ES256]                # RS256 is the draft's baseline
      jwksURI: https://idp.example.com/jwks     # or an inline jwks
      maxLifetime: 10m
      # audienceTenant: dex-acme                # Dex's tenant at this IdP (aud_tenant)
      # tenant: {claim: tenant, value: acme}    # a multi-tenant IdP: one entry per tenant
      identityBinding:                          # optional: map to the SSO user
        mode: connector
        connectorID: corp                       # the OIDC connector to the same IdP
        subjectClaim: sub                       # the claim that connector uses as user ID

resources:
  - id: https://orders.example.com/api
    scopes: [orders.read, orders.write]
    grants:
      - clientID: crm-agent                     # the client's registration at Dex
        grantTypes: ["urn:ietf:params:oauth:grant-type:jwt-bearer"]
        scopes: [orders.read, orders.write]
        idJAG:
          - issuer: https://idp.example.com
            scopes: [orders.read]               # the most its ID-JAGs yield
          # - issuer: https://tenants.example.com
          #   tenant: acme                      # this tenant of a tenant-scoped issuer;
          #   scopes: [orders.read]             # one source per tenant, none covers them all
```

A connector may be bound by only one issuer and tenant, since the bound
partitions would share its users. When you copy an entry once per tenant,
give each copy its own connector or no `identityBinding`: Dex refuses to
start when two partitions bind one connector.

An `idJAG` source without `tenant` admits only an issuer whose trust has no
tenant partition. An issuer authorization control is the opposite: there an
empty tenant covers all of the issuer's tenants
([lifecycle.md](lifecycle.md#authorization-controls)).

The JWT bearer grant is served, and advertised in discovery, when an issuer
is trusted for `id_jag` and the grant type is not excluded by
`oauth2.grantTypes`. Without that setting `dex serve` enables it by default;
an explicit list must name it. A connector's `grantTypes` may list it too.

Validation rejects:

- `idJAG` sources without the JWT bearer grant type, and that grant type
  without sources;
- relative issuers, `*` tenants, duplicate sources;
- sources without scopes, or yielding scopes the grant does not permit;
- in the configuration file, a source naming an issuer that
  `assertionTrust` does not trust for `id_jag`, a tenant for which it has
  no tenant-scoped entry, or no tenant for an issuer whose entries are all
  tenant-scoped;
- `audienceTenant` on an entry without the `id_jag` profile.

The rules of [assertion-trust.md](assertion-trust.md) apply as well: exact
issuers, asymmetric algorithms only, one key source, no ambiguous entries.

## Request

```http
POST /token
Authorization: Basic Y3JtLWFnZW50OnNlY3JldA==
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
&assertion=eyJ0eXAiOiJvYXV0aC1pZC1qYWcrand0Ii…
```

```json
{"access_token": "eyJ…", "token_type": "Bearer", "expires_in": 300, "scope": "orders.read"}
```

Optional parameters:

- `scope` narrows the granted scopes.
- `resource` selects one of the ID-JAG's resources, or names the resource
  when the ID-JAG has none.

No refresh token and no ID token are issued.

### Client

The client must authenticate, with its secret or `private_key_jwt`
([client-authentication.md](client-authentication.md)), as the client the
ID-JAG names. The ID-JAG's `client_id` is the client's registration **at
Dex**; the IdP maps its own client to it, so the two identifiers may differ.
An `act` claim is never client authentication. The only alternative is a
DPoP-bound ID-JAG redeemed through the JWT-DPoP grant, where the resource's
`idJAG` source allows it with `bindingAuthenticatesClient`
([id-jag-dpop.md](id-jag-dpop.md#client-authentication)).

### Validation

Every failure is `invalid_grant` unless stated otherwise; a new ID-JAG from
the IdP may resolve it. The JOSE `typ` routes the request first: it must be
`oauth-id-jag+jwt`, so WAGs, ID tokens, client assertions and untyped tokens
are refused before anything else. Then the token endpoint's shared checks
run: a DPoP proof, if sent, is verified ([id-jag-dpop.md](id-jag-dpop.md));
then client authentication, the syntax of `resource` and `scope`, and the
parsing of an `authorization_details` parameter ([rar.md](rar.md)). The
ID-JAG's own checks follow:

1. **Profile:** the ID-JAG is verified for the `id_jag` profile only.
2. **Assertion trust** ([assertion-trust.md](assertion-trust.md)):
   - exact issuer and tenant routing;
   - the entry's algorithms and keys;
   - a strictly parsed payload: no member named twice, registered claims by
     their exact names;
   - required `iss`, `sub`, `aud`, `jti`, `iat`, `exp`;
   - time bounds with one minute of leeway, and the entry's maximum lifetime.

   An issuer trusted only for WAG is not trusted for ID-JAGs.
3. **Audience:** exactly Dex's issuer, as a string or a one-element array.
   Additional audiences, resource URLs, and variants such as a trailing slash
   are refused.
4. **Client:** `client_id` equals the authenticated client.
5. **Tenants:** with `audienceTenant` configured, `aud_tenant` must equal it.
   Without it, an ID-JAG with an `aud_tenant` claim (even an empty one) is
   refused. An ID-JAG with a `tenant` claim is refused under a trust entry
   without a tenant constraint, which would merge the identical subjects of
   the issuer's tenants: configure one entry per tenant instead.
   `auth_time`, when present, must be a positive integer no later than one
   minute after `iat`.
6. **No unsupported constraints:** an ID-JAG carrying `act` is refused, not
   served as if it were unconstrained. `authorization_details` are enforced
   or refused ([below](#authorization-details)), never dropped. An ID-JAG with `cnf` is DPoP-bound and is redeemed only
   through the JWT-DPoP grant ([id-jag-dpop.md](id-jag-dpop.md)); the JWT
   bearer grant refuses it.
   Then the principal's connector, for a bound principal, is checked against
   the client's `allowedConnectors` and the connector's `grantTypes`.
7. **Resources:**
   - Every resource in the ID-JAG's `resource` claim (a string, or an array
     of unique strings) must be a resource Dex governs.
   - A `resource` parameter must be one of them (`invalid_target`).
   - Without a claim, the parameter is required.
   - Without a parameter, the one claimed resource the client is entitled to
     is chosen. Several give `invalid_target` with a request to select one.
8. **Entitlement:** the client's grant for the resource must allow the JWT
   bearer grant and list an `idJAG` source for exactly the verified issuer
   and tenant. A source without a tenant admits only ID-JAGs of an issuer
   whose trust has no tenant partition, never the tenants of a tenant-scoped
   issuer. Otherwise the result is `access_denied`, which a new ID-JAG does
   not resolve.
9. **Scopes:**
   - The ID-JAG's `scope` is the ceiling: a requested scope beyond it is
     `invalid_scope`. An ID-JAG without `scope` sets no ceiling of its own;
     the source's scopes then bound the grant.
   - The source's `scopes` are the local limit: a requested scope beyond them
     is `invalid_scope`.
   - Without a `scope` parameter, the ID-JAG's scopes are narrowed to the
     local limit. If nothing remains, the result is `access_denied`.
   - Identity scopes are never granted.
10. **Current authorization** ([lifecycle.md](lifecycle.md)): controls on the
    issuer, its tenant, the principal, the principal at this client, and the
    client. A disabled principal is refused however many fresh ID-JAGs its
    IdP signs (`invalid_grant`; a disabled client gets `unauthorized_client`).
    Because an ID-JAG can be redeemed again, it is checked as a credential
    issued at its `iat`: a `REVOKE`, or a disablement later lifted, retires
    the ID-JAGs issued before it. Only ID-JAGs the IdP issues afterwards are
    redeemed.
11. **Replay:** the ID-JAG's replay state is consumed last, after all checks.

### Principals

The subject is resolved as described in
[assertion-trust.md](assertion-trust.md#principals):

- **Federated (default).** `sub` within the issuer's synthetic namespace,
  or within the issuer **and tenant** for a tenant-scoped entry. Identical
  subjects of two tenants are two principals. The principal is never a
  connector user.
- **Connector binding.** The configured claim becomes the user ID of the
  named connector, which is the user that connector signs in. With the OIDC
  connector to the same IdP and `subjectClaim: sub` (that connector's
  default user ID), single sign-on and the ID-JAG resolve to the same Dex
  `sub`. The client's `allowedConnectors` and the connector's `grantTypes`
  apply to such a request, so a connector restricted to other grant types
  refuses its ID-JAGs (`invalid_request`).

No identity is linked by email, and no user is created. Claims such as
`email`, `groups` or roles do not inform authorization.

### Issued token

An RFC 9068 access token for the resource:

| Claim | Value |
| --- | --- |
| `sub` | the resolved principal |
| `aud` | the resource |
| `client_id` | the authenticated client |
| `scope` | the granted scopes |
| `auth_time` | from the ID-JAG |
| `acr`, `amr` | never: they are the issuing IdP's values, which Dex does not map ([step-up.md](step-up.md)) |
| `assertion` | `{"iss": …, "tenant": …}`: the verified issuer partition |
| `cnf` | `{"jkt": …}` when the request carried a DPoP proof ([id-jag-dpop.md](id-jag-dpop.md)) |
| `authorization_details` | the enforced details ([below](#authorization-details)) |

The lifetime is the resource's access-token lifetime. Introspection
([introspection.md](introspection.md)) reports the same subject, resource and
scopes. A token is active while its resource and client exist and no control
covers it.

Because the token records its issuer partition, an `issuer` control retires
tokens already issued on that issuer's ID-JAGs, not only new redemptions.
This also holds for tokens exchanged from them
([token-exchange.md](token-exchange.md)). The resource server can read the
issuer from the `assertion` claim.

### Authorization details

An ID-JAG may carry RFC 9396 `authorization_details` (draft-06 §3.1). Dex
enforces them under the resource's contract (§4.4.1, [rar.md](rar.md)) only
when both sides of the mapping are configured:

```yaml
resources:
  - id: https://orders.example.com/api
    scopes: [orders.read, orders.write]
    authorizationDetailTypes:
      - type: https://orders.example.com/order
        scope: orders.write                    # an order detail narrows orders.write
        actions: [read, cancel]
    grants:
      - clientID: crm-agent
        grantTypes: ["urn:ietf:params:oauth:grant-type:jwt-bearer"]
        scopes: [orders.read, orders.write]
        idJAG:
          - issuer: https://idp.example.com
            scopes: [orders.read, orders.write]
            authorizationDetailTypes: [https://orders.example.com/order]
```

The claim must parse under the [object actions profile](rar.md#the-profile)
and validate under the resource's contract. Each type must be one that the
source lists, and the source's `scopes` must include the scope that the type
narrows. Validation rejects a source type that the resource does not define,
or whose scope the source does not yield. If any of this fails, the ID-JAG
is refused (`invalid_grant`). Details are never dropped, since a dropped
detail would widen the grant. Without a request `scope`, the default scopes
exclude the scopes that the details narrow, so the token carries the narrow
grant rather than the broad one. An ID-JAG with details but no `scope`
claim grants the details and no scope; a requested scope is refused
(`invalid_scope`). An `authorization_details` parameter may
narrow the ID-JAG's details further. A parameter that exceeds them, or a
request for a narrowed scope together with its details, is refused
(`invalid_authorization_details`). The token response, the access token and
introspection report the enforced details.

## Replay policy

An ID-JAG may be redeemed **more than once within its lifetime**
(`replay.ProfileIDJAG`). Draft-06 permits either choice and does not require
single use. The lifetime is bounded by the trust entry's `maxLifetime`
(default 10 minutes, at most one hour). Each redemption is checked against
the current authorization, including revocations (see above). The policy is
a property of the profile and the trust entry, so every replica applies the
same one; no replay state is stored for reusable ID-JAGs.

`singleUse: true` on a trust entry accepts each of the issuer's ID-JAGs once,
across all replicas ([replay-protection.md](replay-protection.md)). The
`jti` is recorded only after every other check of the request passed.

## Discovery

With acceptance enabled, discovery adds:

- `urn:ietf:params:oauth:grant-type:jwt-bearer` to `grant_types_supported`,
  and `urn:ietf:params:oauth:grant-type:jwt-dpop` while DPoP is enabled
  ([id-jag-dpop.md](id-jag-dpop.md#discovery));
- `authorization_grant_profiles_supported: ["urn:ietf:params:oauth:grant-profile:id-jag"]`
  (draft-06 §7.2).

Trusted issuers are never disclosed. Without trust for `id_jag`, neither field
is advertised and the grant type is `unsupported_grant_type`.

## Errors

| Situation | Result |
| --- | --- |
| Missing or failed client authentication | `401 invalid_client` |
| Missing `assertion` | `invalid_request` |
| An `authorization_details` parameter that is malformed, exceeds the ID-JAG's details, or comes with the scope that its details narrow | `invalid_authorization_details` |
| Invalid DPoP proof; nonce required | `invalid_dpop_proof`; `use_dpop_nonce` ([id-jag-dpop.md](id-jag-dpop.md#error-codes)) |
| Not an ID-JAG, untrusted issuer or tenant, bad signature or algorithm, wrong audience, other `client_id`, wrong recipient tenant, a `tenant` claim under an entry without tenants, invalid `auth_time`, expired or too long-lived, missing claims, `cnf` (a DPoP-bound ID-JAG) or `act` claims, `authorization_details` that the resource cannot enforce, a resource Dex does not govern, no resource at all, a single-use ID-JAG already redeemed | `invalid_grant` |
| No proof for a resource with `requireDPoP` | `invalid_grant` ("Sender-constrained tokens required for this resource server") |
| `resource` parameter outside the ID-JAG, several entitled resources without a selection | `invalid_target` |
| Scope beyond the ID-JAG or the entitlement, identity scope | `invalid_scope` |
| Client not entitled for the issuer, tenant and resource; none of the ID-JAG's scopes permitted | `access_denied` |
| Disabled issuer, tenant or principal; ID-JAG issued before a revocation | `invalid_grant` |
| Disabled client | `unauthorized_client` |
| Connector of a bound principal not allowed for the client | `invalid_grant` |
| Connector of a bound principal not allowing the grant | `invalid_request` |
| The IdP's key endpoint (`jwksURI`) unreachable or failing, and no cached key verifies the ID-JAG ([assertion-trust.md](assertion-trust.md#key-sets)) | `503 temporarily_unavailable`, `Retry-After: 30`; never `invalid_grant`, which would tell the client to give up (§4.4.3) |

## Audit

Each request is one `token` event with action
`urn:ietf:params:oauth:grant-type:jwt-bearer` (or `jwt-dpop`). It records:

- the client;
- the verified `assertion_issuer` and `assertion_tenant`;
- the principal;
- the resource;
- the requested and granted scopes;
- the OAuth error code on failure.

Assertions, issued tokens and client secrets are never logged
([audit.md](audit.md)).

## Boundaries

- WAG ([wag.md](wag.md)), delegation ([delegation.md](delegation.md)) and RAR
  ([rar.md](rar.md)) are described separately. An ID-JAG with `act` stays refused: no trust contract
  for externally asserted actors exists
  ([delegation.md](delegation.md#external-actors)).
  Their constraints are refused until then, never dropped. DPoP-bound
  ID-JAGs are described in [id-jag-dpop.md](id-jag-dpop.md) (#24).
- SAML subject identifiers (`sub_id`) are not supported: the principal is
  always taken from `sub` (or the bound claim), and `sub_id` is ignored.
- With `maxLifetime: 1h`, an IdP clock ahead of Dex's can push `exp` past
  the replay retention, and the ID-JAG is refused as too long-lived. Keep
  `maxLifetime` below the hour or the clocks in sync.
- Dex is a single-tenant authorization server. `audienceTenant` names its
  tenant at an IdP that models it as one tenant of a multi-tenant resource
  AS.
- Tokens issued on an ID-JAG are bound to exactly one resource. An ID-JAG for
  several resources is redeemed once per resource.
