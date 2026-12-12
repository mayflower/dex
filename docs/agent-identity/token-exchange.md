# Token exchange for API resources

Dex implements [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693.html) token
exchange for the resource-bound access tokens of [resources.md](resources.md).
A client exchanges a subject token for an
[RFC 9068](https://www.rfc-editor.org/rfc/rfc9068.html) access token for one
registered resource, named with an
[RFC 8707](https://www.rfc-editor.org/rfc/rfc8707.html) `resource` indicator.
A typical use is an API gateway or a backend that received a token for its
own API and needs a narrower token for a downstream API, for the same
subject.

Exchange is **default-deny** and never a path around a token's audience,
scopes or client policy:

- The resource grant must list the client, the token-exchange grant type and
  an explicit **exchange source** for the subject token.
- The subject token's authority is a **ceiling**. What it yields for the
  target is mapped explicitly; scope names are never matched.
- **Identity evidence** (an upstream ID token) proves who the subject is and
  grants API scopes only through an explicit rule, whatever its `openid`,
  `profile` or group claims say.
- The **subject** of the issued token is the subject token's. It cannot be
  changed or added to (no delegation).
- The issued token does not outlive the subject token.

## Branches

The token-exchange grant (`urn:ietf:params:oauth:grant-type:token-exchange`)
has three distinct branches. The request selects one; a refused request is
never retried as another.

| Request | Branch | Issues |
| --- | --- | --- |
| `requested_token_type=urn:ietf:params:oauth:token-type:id-jag` (ID-JAG issuance enabled) | ID-JAG issuance ([id-jag.md](id-jag.md)); `resource` names the target's resources | an ID-JAG for another authorization server |
| `resource` present | **resource exchange** (this document) | an RFC 9068 access token for the resource |
| neither | identity exchange (upstream feature): a token verified by `connector_id` | a Dex ID or access token for the client |

## Configuration

Exchange is configured on the target resource's grant for the client, in the
configuration file or through the gRPC API (`ResourceGrant.token_exchange`):

```yaml
resources:
  - id: https://ledger.example.com/api
    scopes: [ledger.read, ledger.write]
    grants:
      - clientID: gateway
        grantTypes: ["urn:ietf:params:oauth:grant-type:token-exchange"]
        scopes: [ledger.read, ledger.write]   # the most any exchange yields
        tokenExchange:
          # Dex access tokens for the frontend API. Listing it trusts the
          # gateway as a recipient of those tokens.
          - resource: https://frontend.example.com/api
            scopeMappings:
              - source: fe.orders            # a scope of the subject token
                target: [ledger.read]        # what it yields here
          # Identity evidence: upstream ID tokens the corp connector verifies,
          # issued to the gateway's upstream client.
          - connectorID: corp
            audiences: [gateway-upstream]
            scopes: [ledger.read]
```

Validation rejects:

- the token-exchange grant type without `tokenExchange` sources, and sources
  without the grant type;
- a source naming both or neither of `resource` and `connectorID`;
- a resource source without `scopeMappings`, or with `audiences`/`scopes`;
  duplicate or empty mappings;
- a connector source without `audiences` (explicit values; no `*`) or
  `scopes`, or with `scopeMappings`;
- target scopes outside the grant's `scopes`; duplicate sources.

## Request

```http
POST /token
Authorization: Basic Z2F0ZXdheTpzZWNyZXQ=
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:token-exchange
&subject_token=eyJ…&subject_token_type=urn:ietf:params:oauth:token-type:access_token
&resource=https%3A%2F%2Fledger.example.com%2Fapi&scope=ledger.read
```

```json
{"access_token": "eyJ…", "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
 "token_type": "Bearer", "expires_in": 300, "scope": "ledger.read"}
```

For identity evidence, add `connector_id=corp` and send the upstream ID token
with `subject_token_type=urn:ietf:params:oauth:token-type:id_token`.

- The client must **authenticate** (secret or `private_key_jwt`): it is
  trusted as a recipient of other tokens. Public clients get
  `unauthorized_client` before the subject token is examined.
- `scope` lists only resource scopes. It is required unless the request
  carries `authorization_details` ([rar.md](rar.md)): a request with details
  and no scope gets a token with only those details.
- `requested_token_type` is omitted or `…:access_token`.
- `audience`, if sent, must equal `resource`.
- `actor_token` selects the local delegation profile: an agent's WAG acting
  for the user of a Dex access token, under a recorded delegation
  ([delegation.md](delegation.md)). With `connector_id`, and in the
  identity-exchange and ID-JAG branches, actor tokens are refused
  (`invalid_request`): ignoring the actor would issue the token as if the
  subject had acted alone. A delegated subject token (one with `act`) is
  exchanged only with an actor token.
- No refresh token and no ID token are issued.

## Rules

**Dex access token as subject** (no `connector_id`). The token must be an
RFC 9068 access token this Dex issued: signature, issuer, `typ: at+jwt`,
expiry. It must still be **active**, as introspection would report it: its
resource and client exist, and no authorization control retired it
([lifecycle.md](lifecycle.md)). Its audience selects the exchange source.
Each of its scopes yields the target scopes of its mapping; a scope without a
mapping yields nothing, even when the target defines a scope of the same name.
The subject's connector, taken from the token's `sub`, is resolved: the
client's `allowedConnectors` and the connector's `grantTypes` apply, as for
every exchange. A `client_credentials` token, whose subject is a client and
not a user, may be exchanged too: the issued token keeps that subject and
its kind, so nothing claims a user where there is none. It cannot be the
subject of a delegated exchange, since no user delegated anything
([delegation.md](delegation.md)). A token issued on an accepted ID-JAG for a federated
principal ([id-jag-acceptance.md](id-jag-acceptance.md#principals)) has no
connector; the exchanged token keeps its issuer partition, so `issuer`
controls retire it too.

**Identity evidence** (`connector_id`). The connector verifies the upstream
token and reports its audience, authorized party (`azp`) and expiry. The
token must be issued to one of the source's `audiences`: its `azp` when it has
one (and `azp` must be among its audiences), otherwise its single audience. A
token for several audiences without `azp`, or issued to another relying party
that also lists a trusted one, is refused. Providers that set `azp` to a
party outside `aud` (some mobile sign-in flows) are refused even when `aud`
is trusted; list the `azp` client as a trusted audience only if its tokens
should count. It
yields exactly the source's `scopes`. Only connectors that can verify the
recipient accept identity evidence: the OIDC connector for ID tokens.
Upstream access tokens, verified through UserInfo, carry no verifiable
recipient and are refused.

**Issued token.** `sub` is the subject token's subject (for identity evidence,
the Dex subject of the upstream user through that connector). `aud` is the
resource, `client_id` the exchanging client, `scope` the requested scopes.
The lifetime is the resource's access-token lifetime, cut to the subject
token's remaining lifetime. A Dex `auth_time`, `acr` and `amr` are carried
over: an exchange is not an authentication ([step-up.md](step-up.md)). Authorization
controls for the subject and the exchanging client apply at issuance.

**Authorization details.** For a target resource with
`authorizationDetailTypes` ([rar.md](rar.md)), the request may carry
`authorization_details`. Each detail must be covered by one of these:

- one of the subject token's own details for the same resource (same type,
  identifier and location, a subset of its actions);
- a scope that the exchange could grant and that the detail's type narrows.

A detail never becomes the broad scope. The subject token's details never
pass to another resource. An exchange to a different resource issues the
mapped scopes, plus only those requested details that narrow one of them.
Without the parameter, an exchange carries none of the subject token's
details.

**Provenance.** A token exchanged from a Dex access token records it in the
`exchanged_from` claim: the client, resource (`aud`) and `iat` of the subject
token and of every token that one was itself exchanged from (at most four
hops). The resource server introspects the token like any resource token
([introspection.md](introspection.md)). It is active while its resource and
the exchanging client exist, no control retired it, **and every recorded
source is still active**. Revoking the original client's tokens, disabling
the subject for it, or deleting the source resource or client retires the
tokens exchanged from them, at introspection and for further exchanges.
Identity evidence leaves no provenance: Dex holds no state for an upstream
token. The target resource server can read `exchanged_from`, and so learns
the client IDs and resources earlier in the chain.

## Supported token types

| `subject_token_type` | `connector_id` | Resource exchange |
| --- | --- | --- |
| `…:access_token`, an RFC 9068 token from this Dex | — | supported, with a `resource` source and scope mappings |
| `…:access_token`, any other (legacy Dex access token, foreign token) | — | `invalid_request` |
| `…:id_token` (also Dex ID tokens) | — | `invalid_request`: a Dex ID token is no API authority |
| `…:id_token` | OIDC connector | supported, with a `connectorID` source; audience must match |
| `…:access_token` | OIDC connector | `invalid_request` (no verifiable recipient) |
| any | connector without recipient verification (GitLab, …) | `invalid_request` |
| `…:refresh_token`, `…:saml1`, `…:saml2`, `…:jwt`, `…:id-jag` | any | `invalid_request` |

| `requested_token_type` | Resource exchange |
| --- | --- |
| omitted, `…:access_token` | RFC 9068 access token |
| `…:id_token`, others | `invalid_request` |
| `…:id-jag` | ID-JAG branch, not a resource exchange |

## Errors

| Request | Result |
| --- | --- |
| Unknown resource, or no token-exchange grant for the client | `invalid_target` |
| Scope outside the client's grant, identity scope, or neither scope nor `authorization_details` | `invalid_scope` |
| Scope beyond the subject token's ceiling (unmapped, or not in the connector source's scopes) | `invalid_scope` |
| `authorization_details` that are malformed, unknown to the target resource, or beyond the subject token's details and ceiling ([rar.md](rar.md)) | `invalid_authorization_details` |
| No exchange source for the subject token's resource or connector (forbidden transition) | `invalid_request` |
| Subject token invalid: wrong issuer, bad signature (a changed subject), expired, not an RFC 9068 token | `invalid_request` |
| Subject token, or a token it was exchanged from, no longer active: its resource or client deleted, the subject or its client disabled or revoked by a control | `invalid_request` |
| Exchange chain longer than four hops | `invalid_request` |
| Identity evidence issued to another relying party (see `azp` above), or expired | `invalid_request` |
| Connector not allowed for the client, or not allowing token exchange | `invalid_grant`, `invalid_request` |
| Exchanging client disabled; for identity evidence, the subject disabled ([lifecycle.md](lifecycle.md)) | `unauthorized_client`; `invalid_grant` |
| Public client | `unauthorized_client` |
| Missing or wrong client credentials | `401 invalid_client` |
| `actor_token` with `connector_id` or a delegated subject token without one (delegation errors: [delegation.md](delegation.md#errors)), `requested_token_type` other than access token | `invalid_request` |
| `audience` other than the resource, more than one `resource` | `invalid_target` |

## Audit

Each request is one `token` event with action
`urn:ietf:params:oauth:grant-type:token-exchange`. It records the client, the
resource, the requested and granted scopes, the principal and the OAuth error
code on failure. Subject tokens, actor tokens, issued tokens and client
secrets are never logged ([audit.md](audit.md)).

## Upgrading

The token-exchange changes are below; [upgrading.md](upgrading.md) collects
the behavior changes and storage notes of all features.

- A `resource` on a token-exchange request was rejected with `invalid_target`;
  it now selects the resource exchange.
- The identity-exchange and ID-JAG branches now refuse `actor_token`, which
  they ignored.
- The identity exchange returns `400 invalid_request` for a subject token
  the connector rejects (was `401 access_denied`) and for an unsupported
  `requested_token_type` (was `request_not_supported`), `invalid_target` for
  an `audience` other than the client (was ignored), and `token_type: N_A`
  for an issued ID token (was `bearer`).
- `tokenExchange` is stored with the resource grant (JSON in every backend);
  no migration is needed. Earlier versions do not accept the token-exchange
  grant type in a resource grant, so finish the upgrade before configuring
  it.
- Connectors gain the optional `connector.TokenEvidenceConnector` interface.

## Identity exchange

Without `resource` (and without `requested_token_type` id-jag), a subject
token verified by `connector_id` is exchanged for a Dex ID or access token
for the requesting client (the upstream feature). Its errors and response
follow RFC 8693:

| Request | Result |
| --- | --- |
| Subject token the connector does not accept (invalid, expired, unsupported) | `400 invalid_request` (§2.2.2) |
| `requested_token_type` other than `…:id_token` or `…:access_token` | `400 invalid_request` (§2.2.2) |
| `audience` other than the requesting client's own client ID | `400 invalid_target` (§2.2.2) |
| `subject_token_type` other than `…:id_token` or `…:access_token`, missing `subject_token`, `actor_token` | `400 invalid_request` |
| The connector's upstream unavailable | `503 server_error`, `Retry-After: 30` |

The issued token is always for the requesting client: its `aud` is the
client, widened only by cross-client `audience:server:client_id:…` scopes.
`audience` therefore may only name the client itself; any other value is a
target this branch cannot issue for and is refused rather than ignored.

`token_type` is `bearer` for an access token (`DPoP` when the request
carried a DPoP proof, which binds it, see [dpop.md](dpop.md)) and `N_A` for
an ID token, bound or not, which is not usable as an access token (§2.2.1).

## Boundaries

- **Identity exchange** keeps the upstream trust model. Without
  `resource`, it still accepts public clients and the
  connector's own verification: the OIDC connector accepts upstream ID tokens
  issued to any relying party of the upstream issuer, and access tokens
  verified through UserInfo. It issues Dex ID and access tokens for the
  client, never API resource tokens. Operators who must not accept such
  tokens restrict the connector's `grantTypes` or the clients'
  `allowedConnectors`. Dex ID tokens from that branch as ID-JAG subjects are
  governed by the ID-JAG policy ([id-jag.md](id-jag.md)).
- Delegation (`act`, actor tokens) is [delegation.md](delegation.md); ID-JAG
  acceptance and workload assertions are separate issues. Exchange does not add a policy engine:
  every rule is a resource grant.
