# Rich Authorization Requests (RFC 9396)

Tracking: [mayflower/dex#16](https://github.com/mayflower/dex/issues/16).

A resource scope such as `tasks.write` grants an action on every object of an
API. A delegated task often needs less: one action on one object. With
[RFC 9396](https://www.rfc-editor.org/rfc/rfc9396.html) a client asks for
that with `authorization_details`. Dex supports it as an opt-in extension of
the [resource model](resources.md). A resource declares which detail types it
accepts and what each one means. Dex validates, displays, stores, narrows and
issues only those details, and the resource enforces them.

Dex supports one profile, *object actions*. It is a deployment contract for
narrow resource/action/object permissions, not an IETF-defined universal
schema. Dex does not carry arbitrary JSON, has no policy language, and does
not replace the resource server's own authorization.

## The profile

A detail grants some actions on one object of one resource:

```json
{
  "type": "https://tasks.example.com/task",
  "locations": ["https://tasks.example.com/api"],
  "actions": ["read", "update"],
  "identifier": "task-1"
}
```

| Member | Rule |
| --- | --- |
| `type` | Required. One of the resource's configured types, compared exactly. |
| `actions` | Required, non-empty, no duplicates. Each action must be one the type lists. Dex orders them as the type lists them. |
| `identifier` | Required. The object: printable, without whitespace, at most 256 bytes. Dex does not interpret it. |
| `locations` | Optional. If present, it must be exactly the requested resource (RFC 8707 `resource`). Dex always sets it to that resource in what it issues. |
| anything else | Refused, including RFC 9396's `datatypes` and `privileges`: the profile defines no semantics for them. |

The request parameter is a JSON array of 1 to 16 details, at most 8192 bytes
of valid UTF-8, sent once. No string member may contain U+FFFD, written or
escaped: JSON decoding turns every unpaired surrogate escape (`\ud800`,
`\udbff`, …) into it, so different raw identifiers would become the same one. Member names must be spelled exactly as above,
with no case variants. The parameter must contain no duplicate members, no
values nested deeper than the profile needs, and no trailing data. A request may name each
`type`/`identifier` pair only once. Every violation is refused with
`invalid_authorization_details` (RFC 9396 §5). Dex never drops a detail it
cannot enforce.

### Scopes and details

Each type narrows one of the resource's scopes. A task detail narrows
`tasks.write`: the scope grants its actions on every task, the detail grants
them on one task. This defines how the two kinds of permission combine:

- A client may request a detail only where its grant permits the narrowed
  scope. A detail never grants authority that the client could not obtain
  through the scope.
- A request for the narrowed scope together with a detail of its type is
  refused (`invalid_authorization_details`). Otherwise the coarse scope
  would silently authorize every operation that the detail excludes.
  Therefore no access token that Dex issues carries both. An ID-JAG from
  another IdP may carry both, since that IdP does not know the resource's
  contract. When Dex redeems it, the default scopes leave the narrowed scope
  out ([ID-JAG mappings](#id-jag-mappings)).
- Other scopes combine with details normally. A token with `tasks.read` and
  a task detail may read every task and update the one the detail names. The
  [reference resource](#enforcing-details-at-the-resource) implements
  exactly this.

## Configuration

A resource lists its types (configuration file, or `authorization_detail_types`
in the gRPC API):

```yaml
resources:
  - id: https://tasks.example.com/api
    scopes: [tasks.read, tasks.write]
    authorizationDetailTypes:
      - type: https://tasks.example.com/task
        description: Task            # shown on the consent screen
        scope: tasks.write           # the scope a task detail narrows
        actions: [read, update, close]
    grants:
      - clientID: assistant-app
        grantTypes: [authorization_code, refresh_token]
        scopes: [tasks.read, tasks.write]
```

Validation rejects the following, both at startup and in the API:

- a duplicate or malformed type;
- a scope the resource does not define;
- a type without actions;
- more than 16 actions;
- a duplicate or malformed action.

Discovery advertises the types of all registered resources in
`authorization_details_types_supported` (RFC 9396 §10). It reads them from
storage at most every 5 seconds, so a type added through the gRPC API appears
within seconds and without a restart, and unauthenticated discovery requests
cannot drive storage load. With no types configured, or while storage cannot
be read, the member is omitted.

## Where details are accepted

| Flow | Behavior |
| --- | --- |
| Authorization endpoint (code flow) | Details require a `resource` and are validated, then shown on the consent screen. The approved details are stored with the authorization code. |
| `authorization_code` | The stored details must still be valid under the resource's current contract and the client's grant, unchanged. Otherwise the code is refused (`invalid_grant`). The request may narrow them (RFC 9396 §6.1). The refresh token keeps the full approval. |
| `refresh_token` | Issues the stored details minus anything that the contract or the grant no longer permits. Refresh never adds authority. A request may narrow them for this token; the stored approval stays unchanged. |
| `client_credentials` | Details narrow scopes that the client's grant permits. A `resource` is required. |
| Token exchange to a resource ([token-exchange.md](token-exchange.md)) | A requested detail must be covered by the subject token's own details for the same resource, or narrow a scope that the exchange could grant. The subject token's details never pass to another resource. An exchange to a different resource carries only details that narrow a scope the exchange grants there, and only when they are requested. |
| Delegated exchange ([delegation.md](delegation.md)) | As above. In addition, the delegation and the actor WAG's `scope` must carry the scope that each detail narrows. Delegations cannot be changed, so this holds for the token's lifetime. |
| ID-JAG issuance ([id-jag.md](id-jag.md#authorization-details)) | Only for targets that list `authorizationDetailTypes`, and only for exactly one resource. Details do not replace a scope: a target that lists scopes still requires one, so the ID-JAG always states its scope ceiling. |
| ID-JAG redemption ([id-jag-acceptance.md](id-jag-acceptance.md#authorization-details)) | The ID-JAG's details are enforced under the resource's contract, or the ID-JAG is refused. An ID-JAG with details but no `scope` claim grants the details and no scope. |
| Device flow, password, standard token exchange, ID tokens | `authorization_details` is refused with `invalid_authorization_details`, never ignored. |
| WAG redemption | `authorization_details` is refused with `invalid_request` ([wag.md](wag.md)), never ignored. |

## Consent

A request with details is always shown for approval, even with
`skipApprovalScreen` and even if the user earlier consented to the scope that
the details narrow. Remembered consent to a broad scope therefore never
silently approves a narrow task grant. The page lists the requested scopes
and each detail as "*actions* on *description* “*identifier*” only".

Details are approved for that one request and are not remembered as consent.
The approval lives on in the authorization code and the refresh token. Scopes
approved together with details are added to the remembered consent and never
replace it.

## Representation

Dex reports the granted details, normalized, in three places, and they agree:

- the token response's `authorization_details` (RFC 9396 §7);
- the access token's `authorization_details` claim (§9.1, RFC 9068 tokens);
- introspection (§9.2), which also reports the approved ceiling of a
  resource-bound refresh token, under the current resource policy.

Each detail names only the token's resource in `locations`. A token never
carries details of another resource.

## Enforcing details at the resource

Dex issues what was approved. The resource decides what each detail permits.
The reference resource in `server/server_rar_test.go` (`taskServer`)
introspects each token. It permits an action on a task when one of these
holds:

- the token's scope grants the action on every task (`tasks.write` all
  actions, `tasks.read` reading);
- a detail of the task type names this task, this resource in `locations`,
  and this action.

Everything else is `403`. The tests show that an approved action on the
approved task succeeds, while the same action on another task and another
action on the same task are refused.

Without a type it knows, a resource should deny. A token can carry several
details, so check every one of them.

## ID-JAG mappings

Details cross from an IdP to a resource authorization server only through
explicit configuration on both sides:

- The IdP's client policy target lists the types and actions that it may
  carry for that audience (`authorizationDetailTypes: [{type, actions}]`).
  Dex as the IdP knows nothing else of the recipient's contract.
- The recipient's resource defines the type (`authorizationDetailTypes`).
  The grant's ID-JAG source lists the types that it accepts from that issuer
  (`authorizationDetailTypes: [type, …]`). The source's `scopes` must include
  each type's narrowed scope.

`examples/agent-identity` configures both sides. `TestAgentIdentityExamples`
runs two Dex processes: an agent obtains an ID-JAG for one task, redeems it,
and the tasks API sees the detail on introspection.

## Audit

Token and authorization events record only the detail *types*, in
`requested_authorization_details` and `granted_authorization_details`.
Identifiers and actions can name application data, so they are never logged
([audit.md](audit.md)).

## Errors

| Error | Cause |
| --- | --- |
| `invalid_authorization_details` | malformed details (not a JSON array of objects, too large, empty, a detail without type, actions or identifier); a type, action or identifier the resource does not define; `locations` naming another resource; two details for one type and identifier; details without `resource`; details together with the scope they narrow; details narrowing a scope the client's grant does not permit; a request beyond the approved details or the subject token's; details in a flow that refuses them |
| `invalid_grant` | an authorization code whose stored details the resource's contract or the client's grant no longer permit |

## Storage and upgrades

The approved details are stored with authorization requests, authorization
codes and refresh tokens. Resource types and ID-JAG source types are stored
with resources. All backends support this: SQL (SQLite, Postgres, MySQL), ent
(SQLite, Postgres, MySQL), etcd, Kubernetes CRDs and memory. The SQL
migration adds nullable columns. Existing rows mean "no details", so the
upgrade needs no action. A stored value that cannot be read grants nothing.
The SQL, etcd and Kubernetes backends fail the read. With ent, code
redemption and refresh fail, and introspection reports the refresh token
as inactive. The restriction is never lost.

Before downgrading to a release without RAR, revoke the refresh tokens that
carry details. An older Dex ignores the stored details and would refresh
such a token without the restriction. The upgrade notes of all features are
in [upgrading.md](upgrading.md).

## Boundaries

- One profile. Types are configured per resource; there is no generic JSON
  matching, intersection or merging.
- No `datatypes`, `privileges` or other RFC 9396 common members.
- No details in the device flow or in WAG self-tokens.
- Dex does not model tasks or plan agent work. It carries approved
  object/action permissions that the resource enforces.
