# Issuing ID-JAGs for other authorization servers

Dex issues Identity Assertion JWT Authorization Grants (ID-JAG,
[draft-ietf-oauth-identity-assertion-authz-grant-06](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-assertion-authz-grant-06))
through RFC 8693 token exchange. Dex is the enterprise IdP. A client that
signed a user in through Dex exchanges the user's Dex ID token (or its own
Dex refresh token) for an ID-JAG, and redeems the ID-JAG at another
authorization server (the Resource Authorization Server) with the RFC 7523
JWT bearer grant. The ID-JAG says who the user is, which client asks, and for
which resources and scopes. The resource server's authorization server makes
the final decision.

This extends the upstream ID-JAG issuer (`server/grants/idjag.go`), which is
still the only issuer. Its design is upstream's
[ID-JAG DEP](../enhancements/id-jag-2026-03-02%234600.md); this fork's
extensions ([#9](https://github.com/mayflower/dex/issues/9)) build on it.
Implemented revision: **draft-06**.

## Policy

ID-JAG issuance is enabled by listing the token type:

```yaml
oauth2:
  tokenExchange:
    tokenTypes:
      - urn:ietf:params:oauth:token-type:id-jag
```

A client may obtain ID-JAGs only when its policy permits it. The policy is
stored with the client as `authorization.idJAG`, in the configuration file
or through the gRPC API (`ClientAuthorization.id_jag`). Both are enforced the
same way (one difference in error codes, under Errors).

```yaml
staticClients:
  - id: wiki-app
    secret: wiki-secret
    name: Wiki
    authorization:
      idJAG:
        refreshTokenSubjects: true        # also accept the client's refresh tokens
        targets:
          - audience: https://chat.example/          # the Resource AS issuer
            clientID: f53f191f9311af35               # wiki-app's client ID there
            audienceTenant: acme                     # aud_tenant, for a multi-tenant AS
            resources: [https://chat.example/api]    # that AS's resources
            scopes: [chat.read]
            claims: [name, groups]                   # extra identity claims
          - audience: https://calendar.example/
            scopes: [cal.read]
```

Every permission belongs to one **target**, one Resource Authorization
Server. A scope or resource listed for one target never counts for another,
even when another target uses the same scope string. Its resources belong to
that authorization server and are not Dex resources
([resources.md](resources.md)). Within one target, scopes and resources are
independent lists: any permitted scope may be requested with any permitted
resource. Use separate authorization servers (targets) where that is too
coarse; the Resource AS still decides what it grants.

Rules for a request:

| Target lists | Request | Result |
| --- | --- | --- |
| `resources` | names one or more of them (repeated `resource`) | those resources |
| `resources` | names none | `invalid_target` |
| any | names a resource the target does not list | `invalid_target` |
| no `resources` | names a resource | `invalid_target` |
| `scopes` | requests scopes | the requested scopes the target lists, `scope` returned when narrowed; none left → `invalid_scope` |
| `scopes` | requests none | `invalid_scope` |
| no `scopes` | requests a scope | `invalid_scope` |

A target must list resources, scopes or both. Validation also rejects:

- a policy without targets;
- an empty or `*` audience, or the same audience twice;
- a `*` client ID or tenant;
- malformed resources, invalid or duplicate scopes;
- unsupported or duplicate claims;
- `authorizationDetailTypes` on a target without `resources`, malformed or
  duplicate types, types without actions, or duplicate actions;
- an `idJAG` policy on a public client.

The configuration file additionally rejects an `idJAG` policy when ID-JAG
issuance is not enabled, and a client with both `authorization.idJAG` and
the legacy `idJAGPolicies`.

### Legacy `idJAGPolicies`

The upstream form is still accepted:

```yaml
idJAGPolicies:
  allowedAudiences: ["https://chat.example/"]
  allowedScopes: ["chat.read"]
  audienceClientIDs: {"https://chat.example/": "f53f191f9311af35"}
```

It behaves as before, with two differences below. Because its scope list
applies to every audience, a legacy policy with several `allowedAudiences`
and `allowedScopes` is **rejected at startup**: it would grant each audience
the scopes meant for the others. Move such clients to
`authorization.idJAG.targets`.

- **Scopes.** With `allowedScopes`, a request must name at least one of
  them, as for a target with `scopes`: no scope, or none of them, is
  `invalid_scope`. An ID-JAG without a `scope` claim sets no ceiling at the
  recipient (Dex as Resource AS treats it so,
  [id-jag-acceptance.md](id-jag-acceptance.md)), so issuing one would drop
  the IdP's limit. Without `allowedScopes`, the policy sets no scope limit:
  a request without scope gets an ID-JAG without `scope`, and a request
  with scopes is `invalid_scope`.
- **Resources (deviation).** One optional `resource` is forwarded
  **unchecked**. Draft-06 §4.3.3 says the IdP SHOULD refuse a resource the
  client may not use with `invalid_target`, but a legacy policy lists no
  resources, so Dex has nothing to check it against; the Resource AS decides.
  Use `authorization.idJAG.targets` with `resources` to have Dex check them.

## Request

```http
POST /token
Authorization: Basic d2lraS1hcHA6d2lraS1zZWNyZXQ=
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:token-exchange
&requested_token_type=urn:ietf:params:oauth:token-type:id-jag
&subject_token=eyJ…&subject_token_type=urn:ietf:params:oauth:token-type:id_token
&audience=https%3A%2F%2Fchat.example%2F
&resource=https%3A%2F%2Fchat.example%2Fapi
&scope=chat.read
```

```json
{"access_token": "eyJ…", "issued_token_type": "urn:ietf:params:oauth:token-type:id-jag",
 "token_type": "N_A", "expires_in": 300}
```

- The client must **authenticate**: with its secret or with `private_key_jwt`
  ([client-authentication.md](client-authentication.md)). A secret is not
  required; an asymmetric-key client works the same way.
- Exactly one `audience`.
- No refresh token is issued. `actor_token` is refused.
- `connector_id` is optional. Without it, the connector is the one named in
  the subject of the client's own Dex ID token (or that of its refresh
  token), so standard ID-JAG clients such as the MCP SEP-990 client of the
  MCP Go SDK need no Dex-specific parameter. When given, it must be the
  subject token's connector. The client's `allowedConnectors` and the
  connector's `grantTypes` apply to that connector either way.

### Subject tokens

| `subject_token_type` | Accepted when |
| --- | --- |
| `…:id_token` | a Dex ID token issued to this client for a user who signed in through a connector (`connector_id`, when given), unexpired, typed `JWT` (below); for a client bound to its session, the session is alive |
| `…:refresh_token` | the policy sets `refreshTokenSubjects` and sessions are enabled; the client's own current Dex refresh token, validated like at the refresh grant (below) |
| anything else, including Dex access tokens and ID-JAGs | refused, `invalid_request` |

**Only users are subjects.** An ID token from the `client_credentials` grant
describes the client itself, not a user; Dex issued it for another purpose,
so it is no Identity Assertion (draft-06 §4.3.3) and is refused
(`invalid_request`), with or without `connector_id`. So is a refresh token
without a connector.

**ID tokens are typed.** Dex signs every ID token with the JOSE header
`typ: JWT`. Access tokens and back-channel logout tokens are never typed
`JWT` (they are untyped, `dex-access+jwt` or `at+jwt`), and ID-JAGs have
their own type. An ID-JAG subject must carry `typ: JWT`. So no access token
is accepted as an identity assertion, whenever it was issued and whatever
its claims. This closes the upstream window in which an untyped access token
of a client issued before it had a policy passed as an ID token.

The ordinary access tokens of a client with a legacy `idJAGPolicies` entry
are typed `dex-access+jwt`, so that no verifier of ID tokens in Dex accepts
them. They are not typed `at+jwt`: they carry ID token claims, with the
client as `aud` and no `client_id`, so they are no RFC 9068 access tokens
(§2.1, §2.2), and Dex's own RFC 9068 validator refuses them. Earlier
versions typed them `at+jwt`; UserInfo and introspection accept both until
those tokens expire. Clients with a stored `authorization.idJAG` policy, like
every other client, keep untyped access tokens; the ID token type is the
defence. RFC 9068 tokens are the resource-bound tokens of
[resources.md](resources.md).

The upgrade is the activation boundary. ID tokens signed before it carry no
`typ` and are refused as subjects. A client obtains a new one by signing in
or refreshing. Relying parties are unaffected: `JWT` is the RFC 7519 default
type.

**Refresh tokens** are accepted only with sessions enabled
(`DEX_SESSIONS_ENABLED`). Without sessions the refresh grant re-reads the
identity from the upstream provider on every use, so a user removed upstream
can no longer refresh. An exchange cannot do that without rotating the token
and storing new connector data, and accepting the token on the claims stored
with it would let it outlive the upstream revocation. Without sessions,
refresh token subjects are refused (`invalid_request`). With sessions, they
are validated like at the refresh grant:

- issued to this client and client source;
- the current token of its chain (an obsolete token in the reuse window is
  refused);
- unexpired;
- the session of a session-bound client alive;
- the user not locked, and a stored identity present;
- not bound to a Dex API resource;
- refreshable: the refresh grant enabled on the server and on the token's
  connector (`grantTypes`).

The token is **neither consumed nor rotated**: the ID-JAG response has no
place for a replacement. `connector_id` may be omitted. When given, it must
be the token's connector. The client's `allowedConnectors` and the
connector's `grantTypes` apply to the token's connector either way. Identity
claims come from the stored identity of the last login, as the refresh grant
issues them, and only for the scopes the token was approved for (`email`,
`profile`, `groups`). `auth_time`, `acr` and `amr` are those of the login
that granted the token ([step-up.md](step-up.md)), `auth_time` only if it
was evidenced; a token from before Dex stored them reports neither.

## Issued ID-JAG

Header `typ: oauth-id-jag+jwt`, signed with Dex's keys (`jwks_uri`).

| Claim | Value |
| --- | --- |
| `iss`, `jti`, `iat`, `exp` | Dex; lifetime `expiry.idJAGTokens` (default 5m) |
| `sub` | the subject's Dex `sub`, the one the user has in Dex ID tokens (the SSO identifier at the target relying party) |
| `aud` | the target |
| `client_id` | the target's `clientID`, else the Dex client ID |
| `resource` | the granted resource; an array of unique strings for several |
| `scope` | the granted scopes |
| `aud_tenant` | the target's `audienceTenant` |
| `email` | only when verified |
| `name`, `preferred_username`, `groups` | only when the target lists them |
| `auth_time` | from the ID token, only beside its `acr` or `amr` (an ID token may state an unevidenced login time, see [step-up.md](step-up.md#tokens)); for a refresh token, the login that granted it, only if evidenced |
| `acr`, `amr` | the subject's verified authentication context, as above ([step-up.md](step-up.md)); absent when none was established |
| `cnf` | `{"jkt": …}`, the key of the request's DPoP proof, for targets with `dpop: true` ([id-jag-dpop.md](id-jag-dpop.md)) |
| `authorization_details` | the granted details, for targets with `authorizationDetailTypes` ([below](#authorization-details)) |

Dex is a single-tenant issuer and sets no `tenant` claim.

### Authorization details

A target may permit RFC 9396 authorization details
([rar.md](rar.md)) for its resources (ID-JAG draft-06 §3.1, §4.3):

```yaml
          - audience: https://tasks.example/
            resources: [https://tasks.example.com/api]
            scopes: [tasks.read]
            authorizationDetailTypes:
              - type: https://tasks.example.com/task
                actions: [read, update]
```

The client sends `authorization_details` with the token exchange request.
Dex checks it against the [object actions profile](rar.md#the-profile):

- every type and action must be listed for the target;
- the request must name exactly one resource, and `locations`, if given,
  must be that resource;
- each object may be named only once.

Dex then puts the details in the ID-JAG and repeats them in the response's
`authorization_details` (§4.3.4). `locations` is always set to that resource.
A request with details requires a client policy (`authorization.idJAG`);
the legacy `idJAGPolicies` do not permit details. As the IdP, Dex knows only
this permission, not the recipient's contract. The recipient validates the
details again and refuses them if it cannot enforce them
([id-jag-acceptance.md](id-jag-acceptance.md#authorization-details)).
Details do not replace a scope: a target that lists scopes still requires
one, so the ID-JAG always states its scope ceiling. Without
`authorizationDetailTypes`, a request with details is refused.
Audit records only the types.

## Errors

| Request | Result |
| --- | --- |
| Missing or wrong client authentication, public client | `401 invalid_client` |
| Audience that neither the configuration file's policies nor the client's own policy name | `invalid_target` |
| Audience another client may use, but not this one; client without a policy | `access_denied` |
| Resource outside the target, missing where required, or malformed | `invalid_target` |
| Scope outside the target, or no scope where required (also for a legacy policy with `allowedScopes`) | `invalid_scope` |
| Subject token invalid: another client's, expired, not typed as an ID token, an access token or ID-JAG, a `client_credentials` ID token or a refresh token without connector (no user), rotated away, resource-bound, from another connector, session ended, user locked; a refresh token without sessions or whose connector does not allow refresh | `invalid_request` |
| Subject or client disabled or revoked ([lifecycle.md](lifecycle.md)) | `invalid_grant`; `unauthorized_client` for a disabled client |
| Connector not allowed for the client | `invalid_grant` |
| More than one audience, `actor_token`, unsupported `subject_token_type` | `invalid_request` |
| `authorization_details` that are malformed or that the target does not permit, or with other than exactly one resource ([rar.md](rar.md)) | `invalid_authorization_details` |
| A `DPoP` proof for a target without `dpop: true`; a DPoP-bound subject token with a proof of another key | `invalid_request` ([id-jag-dpop.md](id-jag-dpop.md)) |
| An invalid proof; a DPoP-bound subject token without a proof | `invalid_dpop_proof` |

An audience that only gRPC-managed policies of *other* clients name is
`invalid_target` rather than `access_denied`: Dex does not scan all clients'
policies per request. Either way nothing is issued.

## Current authorization

Each exchange applies the authorization in effect at that moment:

- the client's stored policy, read from storage (a gRPC change applies on
  every replica at the next exchange);
- the lifecycle controls for the subject and the client, checked against
  the subject token's issue time (the refresh token's original grant);
- the session, for session-bound clients.

Dex holds no state for issued ID-JAGs. They are short-lived; replay
protection for them is the Resource AS's (draft-06 §5.1, `jti`).

## Audit

Each request is one `token` event with action
`urn:ietf:params:oauth:grant-type:token-exchange`. It records:

- the client and the principal;
- the `audience` and requested `resources`;
- the requested and granted scopes;
- the OAuth error code on failure.

Subject tokens, issued ID-JAGs and client secrets are never logged
([audit.md](audit.md)).

## Metrics

The upstream issuer's Prometheus counters:

| Metric | Labels | Counts |
| --- | --- | --- |
| `dex_id_jag_requests_total` | `result`: `issued`, `denied` (by policy), `rejected` (any other failure) | ID-JAG token exchange requests |
| `dex_id_jag_policy_rejections_total` | `reason` | policy denials, by reason |
| `dex_id_jag_scope_modifications_total` | none | issuances whose scopes the policy reduced |

Upstream's `reason` values are `unknown_audience`, `client_has_no_policy`,
`audience_not_allowed` and `no_scope_allowed`. This fork adds:

| Reason | Cause |
| --- | --- |
| `resource_not_allowed` | a resource outside the target |
| `resource_required` | no resource where the target requires one |
| `dpop_unsupported_by_target` | a DPoP proof for a target without `dpop: true`, or under a legacy policy |
| `authorization_details_not_allowed` | `authorization_details` that are malformed or that the target does not permit |

The log lines `ID-JAG token exchange denied by policy` and `ID-JAG token
exchange rejected` carry the same reason.

## Upgrading

The ID-JAG-specific changes are below; [upgrading.md](upgrading.md)
collects the behavior changes and storage notes of all features.

- ID tokens now carry `typ: JWT`. ID tokens issued before the upgrade are no
  longer accepted as ID-JAG subjects.
- A legacy `idJAGPolicies` entry with several audiences and scopes is
  rejected at startup; use `authorization.idJAG`.
- A request under a legacy policy with `allowedScopes` and no `scope` is
  `invalid_scope`; it used to get an ID-JAG without `scope`.
- `client_credentials` ID tokens are no longer accepted as subjects.
- The access tokens of clients with a legacy policy are typed
  `dex-access+jwt` instead of `at+jwt`. A resource server that validated
  them as RFC 9068 tokens must use UserInfo or introspection, or a
  resource-bound token ([resources.md](resources.md)).
- `authorization.idJAG` is stored in the client's authorization (JSON in every
  backend); no migration is needed. Earlier versions do not know the field:
  a client with only that policy cannot obtain ID-JAGs from them.

## Boundaries

- Two Dex clients may map to the same `clientID` at a target; Dex does not
  check registrations at other authorization servers. The Resource AS
  authenticates the client that redeems the ID-JAG as that `client_id`
  (draft-06 §4.4.1), so keep the mapping one-to-one.
- Dex as Resource AS, accepting ID-JAGs from other IdPs, is described in [id-jag-acceptance.md](id-jag-acceptance.md) (#10).
- No SAML assertions as subject tokens, no external refresh tokens.
- Authorization details (#16) are described above and in [rar.md](rar.md),
  the subject's `acr` and `amr` (#17) in [step-up.md](step-up.md#tokens).
  DPoP-bound ID-JAGs are described in [id-jag-dpop.md](id-jag-dpop.md) (#24).
