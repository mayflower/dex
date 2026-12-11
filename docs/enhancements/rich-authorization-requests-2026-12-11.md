# Dex Enhancement Proposal (DEP) - 2026-12-11 - Rich Authorization Requests for API Resources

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

Scopes grant a permission on every object of an API: `orders.write` lets a
client change any order. [RFC 9396] (OAuth 2.0 Rich Authorization Requests,
RAR) lets a client ask for something narrower, such as "cancel order 4711",
with structured `authorization_details`.

This DEP proposes RAR for the API resources of the
[resource registry DEP](resource-registry-2026-12-10.md). A resource
declares the authorization details types it accepts. Each type narrows one
of the resource's scopes to a fixed set of actions on one identified
object. A client may request details only where it could request the scope
they narrow, a request for the scope together with a detail of its type is
refused, and details are always shown to the user for approval. The
granted details appear in the token response, the [RFC 9068] access token
and introspection, are kept as the ceiling of refresh tokens, and are
re-checked against the resource's current contract at every use. Without
`authorization_details` nothing changes.

The proposal comes with an implementation in one pull request on top of
the resource registry pull requests.

[RFC 9396]: https://www.rfc-editor.org/rfc/rfc9396.html
[RFC 9068]: https://www.rfc-editor.org/rfc/rfc9068.html
[RFC 8707]: https://www.rfc-editor.org/rfc/rfc8707.html

## Context

- [Resource Registry DEP](resource-registry-2026-12-10.md) introduces
  registered API resources, [RFC 8707] resource indicators, RFC 9068
  access tokens, per-resource consent, resource-bound refresh tokens,
  device codes and token exchange. It lists RAR as a non-goal and as its
  first future improvement. This DEP depends on it entirely: details are
  only accepted for a registered resource, under its grants, through its
  shared policy (`server/resources`), and are stored next to its fields.
- [DEP #2812 Token Exchange](token-exchange-2023-02-03-%232812.md) and
  [DEP #4600 ID-JAG](id-jag-2026-03-02%234600.md): token exchange for a
  resource accepts details within the subject token's authority; ID-JAG
  requests refuse them.
- [RFC 9396] §2 (the `authorization_details` parameter and its common
  fields), §5 (`invalid_authorization_details`), §6 (token requests may
  narrow details), §7 (token response), §9 (token and introspection
  content) and §10 (`authorization_details_types_supported`).

## Motivation

### Goals/Pain

Dex today behaves as follows (`upstream/master`, and with the resource
registry applied):

- **`authorization_details` is ignored.** Neither `/auth`
  (`server/authflow/request.go`) nor `/token` (`server/grants/grants.go`)
  reads it. A client asking for "cancel order 4711" receives a token with
  whatever scopes it asked for, and cannot tell that its restriction was
  dropped.
- **Scopes are the only unit of permission.** A task that touches one
  object needs a scope that covers all of them. The user approves
  "change orders" when the client only needs to cancel one.
- **Consent is per scope.** Even with per-resource consent, a remembered
  approval of a scope covers every later request for it.

Goals:

- A per-resource contract for details (`authorizationDetailTypes`) in the
  configuration file, the gRPC API and every storage backend, validated
  like the rest of the resource.
- A strict, bounded RAR profile: `type`, `locations`, `actions` and
  `identifier`, nothing else.
- Details at the authorization endpoint, with an approval page that shows
  each one, and at the token endpoint for the authorization code, refresh,
  client credentials and resource token exchange grants.
- Details never broaden a grant: they narrow a scope the client may
  obtain, never come together with that scope, can be narrowed at the
  token endpoint but never extended, and never pass to another resource.
- The granted details in the token response, the RFC 9068 access token and
  introspection; the types in discovery.

### Non-goals

- **RFC 9396's other common fields** (`datatypes`, `privileges`) and
  type-specific fields. They are refused, not carried unchecked.
- **Details without a resource**, and details for Dex's own endpoints.
- **Details for several resources in one request** (the resource registry
  serves one resource per token).
- **The device flow.** `/device/code`, and authorization requests
  redirected to the device callback, refuse details.
- **Details in ID-JAGs** and in ID tokens.
- **Remembered consent for details.** They are approved per request.
- **A policy language** for details; contracts are static lists.

## Proposal

### User Experience

#### Declaring a contract

```yaml
resources:
  - id: https://orders.example.com/api
    name: Orders API
    scopes: [orders.read, orders.write]
    # An order detail grants actions on one order and narrows orders.write.
    authorizationDetailTypes:
      - type: https://orders.example.com/order
        description: Order            # shown on the approval page
        scope: orders.write           # the scope the type narrows
        actions: [read, cancel]       # the actions a detail may name
    grants:
      - clientID: orders-web
        grantTypes: [authorization_code]
        scopes: [orders.read, orders.write]
```

Validation (`storage.Resource.Validate`) requires unique type identifiers
(printable, no whitespace, at most 256 bytes), a `scope` that is one of the
resource's scopes, and 1 to 16 distinct actions (printable, no whitespace,
at most 64 bytes). The gRPC API carries the same contract as
`Resource.authorization_detail_types` (`AuthorizationDetailType{type,
description, scope, actions}`).

#### Requesting details

```http
GET /auth?response_type=code&client_id=orders-web&redirect_uri=…
   &resource=https%3A%2F%2Forders.example.com%2Fapi
   &scope=openid%20orders.read
   &authorization_details=%5B%7B%22type%22%3A%22https%3A%2F%2Forders.example.com%2Forder%22%2C%22actions%22%3A%5B%22cancel%22%5D%2C%22identifier%22%3A%22order-4711%22%7D%5D
   &code_challenge=…&code_challenge_method=S256&state=…
```

with `authorization_details` decoded:

```json
[{"type": "https://orders.example.com/order", "actions": ["cancel"], "identifier": "order-4711"}]
```

The profile accepts exactly these members:

| Member | Rule |
| --- | --- |
| `type` | required; one of the resource's types |
| `actions` | required, non-empty; each among the type's actions, each once |
| `identifier` | required; printable, no whitespace, at most 256 bytes |
| `locations` | optional; if present, non-empty and naming only the requested resource. Dex sets it to `[resource]` |

The parameter must be sent once, be at most 8 KiB of valid UTF-8, and be a
JSON array of 1 to 16 objects. Unknown or duplicate members (matched
exactly, not case-insensitively), deeper nesting, trailing data, U+FFFD
(which JSON decoding substitutes for invalid escapes), two details for the
same type and identifier, and details for another resource are refused
with `invalid_authorization_details`.

A detail is accepted only if the client's grant permits the scope its type
narrows. A request for that scope together with a detail of its type is
refused: the scope would authorize every object the detail restricts. A
resource request needs a scope or a detail; details alone are enough.

#### Approval

A request with details always shows the approval page, even with
`skipApprovalScreen` and even if the user approved the broad scope before.
Each detail appears as:

> cancel on Order “order-4711” only

Approving records the scopes approved with the details as remembered
consent (added to, not replacing, earlier consent); the details themselves
are never remembered.

#### Token endpoint

```json
{
  "access_token": "eyJ…", "token_type": "Bearer", "expires_in": 300, "scope": "orders.read",
  "refresh_token": "…", "id_token": "eyJ…",
  "authorization_details": [{"type": "https://orders.example.com/order",
    "locations": ["https://orders.example.com/api"], "actions": ["cancel"], "identifier": "order-4711"}]
}
```

| Grant | Details |
| --- | --- |
| `authorization_code` | the code fixes the approved details; the request may repeat or narrow them (each requested detail must lie within an approved one: same type, identifier and location, subset of actions) |
| `refresh_token` | the refresh token keeps the approved details as its ceiling; each refresh applies the resource's current contract and grant (a removed type, scope or action is dropped) and may narrow further |
| `client_credentials` with `resource` | details narrow a scope the client's grant permits |
| token exchange with `resource` | each detail must lie within the subject token's own details for the same resource, or within a scope of the subject's authority that the type narrows |
| any other grant, a request without `resource`, ID-JAG requests | refused with `invalid_authorization_details` |

A code whose details the resource's contract no longer accepts unchanged
is refused (`invalid_grant`). A refresh that leaves neither scope nor detail
is `invalid_grant`. Details never pass from one resource to another and
never become a scope.

#### Access token, introspection, discovery

The RFC 9068 access token carries `authorization_details` (RFC 9396 §9.1),
every detail naming the token's audience. Introspection returns them for
access tokens and, for resource-bound refresh tokens, the details a refresh
would grant now. Discovery advertises
`authorization_details_types_supported`, the sorted union of the types of
all registered resources.

### Implementation Details/Notes/Constraints

#### `server/rar`

```go
Parse(raw string) ([]Detail, *oauth2.Error)                  // syntax and bounds only
Validate(res storage.Resource, d []Detail) ([]Detail, *oauth2.Error) // contract; normalizes locations and action order
CheckScopes(res, scopes, details) *oauth2.Error              // scope and its narrowing type together
PermittedBy(res, grantScopes, details) *oauth2.Error         // the narrowed scope must be grantable
Narrow(requested, ceiling []Detail) ([]Detail, *oauth2.Error)
Permitted(res, grantScopes, details) []Detail                // current contract, never adds
Covered(d, ceiling) bool; CoveredByScopes(res, d, scopes) bool; Equal(a, b) bool
Intact(details) bool                                          // stored details are complete
Describe(res, details) []Description                          // approval page
```

`checkShape` walks the JSON tokens before decoding, so member names are
compared exactly (the standard decoder matches them case-insensitively),
duplicates are refused (parsers resolve them differently), nesting is
bounded and trailing data is refused. Authority is compared per field with
fixed semantics; nothing is merged or intersected generically.

#### Shared policy and grants

- `server/resources`: `Target` gains `Details`. `Authorize(…, details)`
  validates them after the resource and grant checks, so unknown and
  not-permitted resources stay indistinguishable (`invalid_target`) and
  details errors reach only permitted clients. `Permitted(…, details)`
  applies the current contract to stored details and drops details whose
  scope the authorization now holds anyway; unreadable details make it
  return nothing.
- `server/grants/grants.go`: a grant opts in through
  `DetailsGrant.HonorsAuthorizationDetails()`. The dispatcher parses
  `authorization_details` (once, non-empty) for such a grant after client
  authentication and refuses it for every other grant. Opted-in grants
  refuse details on paths they cannot honor (no resource, ID-JAG, legacy
  refresh tokens and codes).
- `server/grants/resource.go`: `narrowTarget` applies a token request's
  details to the target's ceiling.
- `server/grants/resourceexchange.go`: `exchangeDetails` checks details
  against the subject token's `aud`, details and scope ceiling.
- `server/authflow/request.go`: details require a resource and are refused
  for the device callback; the normalized details are stored on the auth
  request.
- `server/consent/consent.go`: `Satisfied` is false for requests with
  details; approval merges scopes into remembered consent and never
  records details.
- `server/device/device.go`: `/device/code` refuses the parameter.
- `server/tokens/apitoken.go`: `SignAPIAccessToken` refuses details whose
  `locations` are not exactly the token's resource.
- `server/oauth2`: error code `invalid_authorization_details`.
- `server/templates`: `ApprovalResource.Details []ApprovalDetail`, rendered
  by `web/templates/approval.html`.

#### Discovery

`server/discovery` keeps its cached document and adds the detail types read
through `ListResources` at most every 5 seconds (one storage call at a time
under a mutex). A storage failure is cached like a result and omits the
types, so discovery stays available and advertises nothing it cannot
confirm, and unauthenticated discovery traffic cannot drive storage load.

#### Storage

New types in `storage/authzdetails.go`: `AuthorizationDetail{Type,
Locations, Actions, Identifier}` and `AuthorizationDetailType{Type,
Description, Scope, Actions}`. `Resource` gains
`AuthorizationDetailTypes`; `AuthRequest` (requested, normalized),
`AuthCode` (approved) and `RefreshToken` (approved ceiling, never changed
by a refresh) gain `AuthorizationDetails`.

| Backend | Change |
| --- | --- |
| SQL | `storage/sql/migrate.go`: `authorization_details bytea` (JSON, NULL for none) on `auth_request`, `auth_code` and `refresh_token`; `authorization_detail_types bytea` on `oauth_resource` |
| ent | optional bytes fields on `authrequest`, `authcode`, `refreshtoken` and `oauthresource`; ent creates the columns on startup |
| etcd | optional JSON members `authorization_details` on auth requests, codes and refresh tokens; `authorizationDetailTypes` in the stored resource |
| Kubernetes | optional JSON members `authorizationDetails` and `authorizationDetailTypes` |
| memory | deep copies of the new slices |

A value the ent backend cannot decode yields an incomplete detail, which
`rar.Intact` rejects: such a refresh token is refused and introspects as
inactive, rather than losing its restriction. The conformance suite covers
the new fields.

### Backward Compatibility and Upgrade

- **Requests without `authorization_details`** behave exactly as with the
  resource registry alone; no token, code, refresh token or consent changes
  meaning.
- **`authorization_details` is no longer ignored.** A request that carries
  it is either honored or refused with `invalid_authorization_details`,
  including requests without a resource, for grants that do not honor
  details, and for the device flow. Clients that send the parameter today
  and rely on it being ignored will fail.
- **Approval page**: custom themes must render `.Details` of the resource
  section of `approval.html`, or users approve details they cannot see.
- **Discovery** reads the resource list from storage at most every 5
  seconds; operators with many resources see one list call per interval.
- **Migrations** are additive (nullable columns, optional fields); the
  gRPC change is a new message and a new field. Downgrading leaves unused
  columns behind; a downgraded replica would treat detail-bound refresh
  tokens as plain resource tokens with their stored scopes.
- **Mixed versions** follow the resource registry DEP: old replicas ignore
  details (and would refuse nothing), and on etcd and Kubernetes an old
  replica that rewrites a resource or rotates a refresh token drops the new
  fields. Stop old replicas before new ones start, and do not configure
  `authorizationDetailTypes` until the upgrade is complete.

### Security Considerations

- **Narrowing only.** A detail narrows a scope the client's grant
  permits; it never grants one. A token carries a scope or the details
  that narrow it, never both, so a detail request can never yield the
  broad scope.
- **No widening after approval.** Codes fix their details; token requests
  may narrow them; refresh tokens keep the approved ceiling and apply the
  current contract, so a removed action or type disappears at the next
  refresh. A code whose contract changed is refused.
- **No cross-resource use.** `locations` must name the requested resource,
  details are stored with it, signing refuses any other location, and
  token exchange never moves details to another resource.
- **Consent per request.** Details are always shown and never remembered,
  so earlier consent to a scope cannot approve a task silently.
- **Strict parsing.** Exact member names, no duplicates, no U+FFFD, size,
  count, depth and length bounds; unknown members and RFC 9396 fields
  outside the profile are refused instead of being passed to resource
  servers unchecked.
- **Fail closed on storage damage.** Unreadable stored details grant
  nothing.
- **Enumeration.** Detail errors are reported only after the resource and
  the client's grant are confirmed. Discovery publishes the type
  identifiers of all registered resources; operators should not encode
  secrets in them.

### Testing

- `server/rar`: `TestParse`, `TestValidate`, `TestScopesAndNarrowing`,
  `TestPermitted`, `TestDescribe`.
- `storage`: `TestAuthorizationDetailTypesValidate`,
  `TestDetailTokensRefuseReplacementCharacter`; storage conformance for the
  new fields on every backend.
- `server/discovery`: `TestDocumentDetailTypesCached` (storage read at most
  once per interval).
- `server/server_rar_test.go`: the code flow with approval and refresh
  (`TestRARAuthorizationCode`), consent (`TestRARConsent`), rejections at
  `/auth` and `/token` (`TestRARAuthorizationRejections`), contract changes
  between approval, redemption and refresh (`TestRARContractChange`),
  client credentials, token exchange, discovery and unreadable stored
  details.
- `server/apiserver`, `cmd/dex` (configuration), token parameter
  normalization and ID-JAG refusal tests.

### Pull Request Plan

One pull request after the resource registry pull requests (registry,
client credentials, code flow and consent, refresh tokens, device flow,
token exchange) have landed: `server/rar`, the contract in storage, gRPC
and configuration, the authorization and token endpoint changes, consent
and the approval template, discovery and introspection.

### Open Questions

- **Profile scope.** Is the narrow profile (`type`, `locations`,
  `actions`, `identifier`) the right start, or should `datatypes`,
  `privileges` or declared type-specific fields be supported?
- **Scope and detail together.** Refusing the combination keeps tokens
  unambiguous; should Dex instead drop the scope or the details?
- **Consent.** Details are never remembered. Is per-request approval
  acceptable for clients that repeat the same task, or should remembered
  consent per detail be added?
- **Discovery from storage.** Is a 5-second cache of `ListResources`
  acceptable, or should discovery advertise only types from the
  configuration file?
- **Contract changes before redemption** refuse the code instead of
  narrowing it; is that the preferred trade-off?
- **Device flow.** Should details be supported once the device flow can
  show them on the verification page?

### Risks and Mitigations

- **Complexity of the authorization model.** Mitigated by a fixed
  profile, field-by-field comparison and one shared policy path
  (`server/resources`) used by every endpoint.
- **Custom themes hiding details.** Mitigated by release notes and by the
  default template.
- **Clients sending stray `authorization_details`.** They now receive an
  explicit error instead of a broader token.
- **Discovery storage reads.** Bounded by the cache interval.

### Alternatives

- **Per-object scopes** (`orders.cancel:4711`). Scopes are not meant to be
  parameterized, cannot be validated against a contract, and would flood
  the registry and consent records.
- **Accept any RFC 9396 details and pass them through.** Resource servers
  would receive authority Dex never checked, and Dex could not tell a
  narrowing request from a broadening one.
- **Generic merge/intersection of details.** Hard to reason about and
  easy to get wrong; fixed per-field semantics keep comparisons exact.
- **Policy expressions (CEL)** for details. Possible later
  ([CEL DEP](cel-expressions-2026-02-28.md)); static contracts are
  validated at configuration time.
- **Do nothing.** Clients keep requesting broad scopes for single tasks,
  and users keep approving more than the task needs.

## Future Improvements

- Type-specific fields declared in the contract, and `datatypes` or
  `privileges`.
- Remembered consent per detail, with revocation.
- Details in the device flow.
- CEL conditions on detail types.
- DPoP-bound and step-up-constrained detail tokens, combining this DEP
  with [DPoP](dpop-2026-12-11.md) and
  [step-up authentication](step-up-authentication-2026-12-11.md).
- Details for several resources once tokens can serve more than one.
