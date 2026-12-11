# Dex Enhancement Proposal (DEP) - 2026-12-11 - Authorization Controls: Disable and Revoke Authorizations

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
    - [Risks and Mitigations](#risks-and-mitigations)
    - [Alternatives](#alternatives)
    - [Open Questions](#open-questions)
- [Future Improvements](#future-improvements)

## Summary

Dex has no way to stop an authorization once it is granted. Deleting a
client or a connector account leaves issued refresh tokens usable, a client
recreated under a deleted client's ID inherits them, and a user who must be
cut off keeps refreshing until the refresh token expires.

This DEP proposes **authorization controls**: operator-managed state, kept in
storage, for one of three targets: a **principal** (a user, or a client
acting for itself), a **client**, or a **user at a client**. A control has
two effects:

- `Disabled` stops new authority: no code, token or refresh is issued for a
  covered subject.
- `RevokedBefore` retires existing credentials: a code, refresh token or
  access/ID token issued before it is refused at the token endpoint and
  reported inactive at introspection and invalid at userinfo.

Two new gRPC calls, `UpdateAuthorizationControl` (actions `DISABLE`,
`ENABLE`, `REVOKE`) and `ListAuthorizationControls`, manage them; the gRPC
API version becomes 5. `DeleteClient` revokes the client's control so a
recreated client inherits nothing, and refuses static clients up front. The
connector ID `client_credentials` becomes reserved.

## Context

- [#3319 API: Revoke refreshTokens when updating password](https://github.com/dexidp/dex/issues/3319)
  (open): revoking a local user's tokens today requires the encoded `sub`
  of that user. A principal control takes the connector ID and user ID
  directly, which `ListPasswords` already returns.
- [#1778 revocation_endpoint for tokens](https://github.com/dexidp/dex/issues/1778)
  (open): asks for RFC 7009 token revocation. This DEP does not add RFC 7009,
  but it provides the storage-backed revocation state such an endpoint would
  need (see [Future Improvements](#future-improvements)).
- The [Auth Sessions DEP](auth-sessions-2026-02-18.md) added session
  termination (`TerminateSessionsByUser`, `TerminateSessionsByConnector`).
  Terminating sessions ends browser SSO; it does not stop a client from
  refreshing standalone refresh tokens or a user from signing in again.
- Companion drafts: [Audit Events](audit-events-2026-12-11.md) records every
  `UpdateAuthorizationControl` call as an `admin` event;
  [Protected Introspection](protected-introspection-2026-12-11.md) restricts
  who may ask whether a token is still active.
- No upstream discussion exists yet; one will be opened and its number added
  to this file name.

## Motivation

### Goals/Pain

Upstream Dex today:

- `DeleteClient` (`server/apiserver/clients.go`) deletes the client row only.
  Refresh tokens, offline sessions and authorization codes of that client
  stay in storage. A client created later with the same ID (and a new
  secret) can redeem them. Access tokens stay "active" at
  `/token/introspect` until they expire.
- `DeletePassword` and `DeleteConnector` do not affect issued tokens.
- `RevokeRefresh` deletes one refresh token for one user-client pair. It
  needs the protobuf-encoded `sub` (#3319), does not stop the user from
  signing in again a second later, and does not affect access tokens.
- There is no way to disable a user at the Dex level when the upstream
  identity provider cannot be changed quickly (incident response), or to
  disable a compromised confidential client without deleting it.
- Deleting a static client through the API fails in storage with a generic
  error.

Goals:

- One operator-facing primitive for "stop" and "retire": disable a target
  (stop new authority and retire what exists), re-enable it, or revoke
  without disabling.
- Three target scopes: principal, client, user at a client. A client acting
  for itself through `client_credentials` is a principal too.
- Enforcement on every issuance path and on the online validation endpoints
  (introspection, userinfo).
- Effective across replicas on the next request, with no cache to
  invalidate.
- Credentials retired once stay retired: re-enabling a target or signing in
  again must never revive them.
- Fail closed when the control state cannot be read.
- Make client deletion final: a recreated client ID inherits nothing.

### Non-goals

- RFC 7009 token revocation by clients (#1778). Controls are an operator
  tool behind the gRPC API.
- Revoking individual tokens. Controls retire everything a target was issued
  before a point in time.
- Invalidating JWTs that relying parties validate offline. A signed access
  or ID token remains valid for offline validators until it expires.
- Self-service (users disabling their own clients). The gRPC API is the
  trusted operator boundary.
- Automatic controls on `UpdatePassword`, `DeletePassword` or
  `DeleteConnector` (#3319 proposes this for passwords; see
  [Open Questions](#open-questions)).
- Deleting controls. A control, once written, is permanent by design.

## Proposal

### User Experience

Operators use two new gRPC calls. A target names what the control applies
to; only the fields of its scope may be set:

| `scope` | Fields | Covers |
|---|---|---|
| `principal` | `connector_id`, `subject` | one user of one connector, or (with `connector_id: client_credentials` and `subject` = client ID) a client acting for itself |
| `client` | `client_id` | everything issued to one client |
| `user_client` | `connector_id`, `subject`, `client_id` | one user's relationship with one client |

`subject` is the user ID inside the connector (for the local password
database, the `user_id` that `ListPasswords` returns), not the encoded `sub`
claim.

Actions:

| Action | `disabled` | `revoked_before` |
|---|---|---|
| `AUTHORIZATION_ACTION_DISABLE` | set | moved to now |
| `AUTHORIZATION_ACTION_ENABLE` | cleared | moved to now if the target was disabled, otherwise unchanged |
| `AUTHORIZATION_ACTION_REVOKE` | unchanged | moved to now, and again after a settle window of one second |

`revoked_before` only ever moves forward. Example (from
`examples/grpc-client/client.go`):

```go
target := &api.AuthorizationTarget{Scope: "client", ClientId: "billing-service"}

resp, err := cli.UpdateAuthorizationControl(ctx, &api.UpdateAuthorizationControlReq{
    Target: target,
    Action: api.AuthorizationAction_AUTHORIZATION_ACTION_DISABLE,
    Reason: "key compromise",
})
// resp.Control.Disabled == true, resp.Control.RevokedBefore == now (Unix seconds)

list, err := cli.ListAuthorizationControls(ctx, &api.ListAuthorizationControlsReq{})

_, err = cli.UpdateAuthorizationControl(ctx, &api.UpdateAuthorizationControlReq{
    Target: target,
    Action: api.AuthorizationAction_AUTHORIZATION_ACTION_ENABLE,
    Reason: "key rotated",
})
// The client can obtain new tokens; tokens issued before the DISABLE stay retired.
```

Typical uses:

- **Cut off a user** (account compromise, offboarding): `DISABLE` the
  principal `{connector_id: "ldap", subject: "<user id>"}`. Logins at every
  client, refreshes, password grants and token exchanges are refused; the
  user's existing tokens are inactive at introspection and userinfo.
- **Force a user to sign in again everywhere** (password changed, #3319):
  `REVOKE` the principal. Existing refresh tokens stop working; new logins
  work.
- **Disable a compromised client** without deleting it: `DISABLE` the
  client, rotate its secret, `ENABLE` it.
- **Remove one user's grant at one client**: `REVOKE` or `DISABLE` the
  `user_client` target.
- **Stop a service account** using `client_credentials`: `DISABLE` the
  principal `{connector_id: "client_credentials", subject: "<client id>"}`
  or the client.

What a client sees when a control applies:

| Where | Result |
|---|---|
| Authorization endpoint (code, implicit, hybrid) | redirect with `error=access_denied` ("This authorization has been disabled."); 403 page for out-of-band redirects |
| Token endpoint, client disabled | `400 unauthorized_client` |
| Token endpoint, any other denial | `400 invalid_grant` |
| `/token/introspect` | `200 {"active": false}` |
| `/userinfo` | `401 invalid_token` with `WWW-Authenticate: Bearer error="invalid_token"` |
| Control state unreadable | `500 server_error` (error page at the authorization endpoint) |

`DeleteClient` changes:

- A client from the configuration file is refused with `FailedPrecondition`
  before anything is changed.
- Deleting a stored client revokes its `client` control before the deletion
  and again after it (with the settle window), so a client created later
  with the same ID cannot redeem the old codes or refresh tokens, and the old
  access tokens are inactive. The call therefore takes about one second.
- If the post-deletion revocation failed, retrying `DeleteClient` completes
  it and returns `not_found`.

### Implementation Details/Notes/Constraints

#### Storage (`storage/authorizationcontrol.go`)

```go
type AuthorizationTarget struct {
    Scope       string // "principal", "client", "user_client"
    ConnectorID string
    Subject     string
    ClientID    string
}

type AuthorizationControl struct {
    ID            string // derived from Target
    Target        AuthorizationTarget
    Disabled      bool
    RevokedBefore time.Time
    Reason        string
    UpdatedAt     time.Time
}

// Storage interface additions.
CreateAuthorizationControl(ctx, c AuthorizationControl) error // ErrAlreadyExists for an existing ID
GetAuthorizationControl(ctx, id string) (AuthorizationControl, error)
ListAuthorizationControls(ctx) ([]AuthorizationControl, error)
UpdateAuthorizationControl(ctx, id string, updater func(AuthorizationControl) (AuthorizationControl, error)) error
```

- `AuthorizationTarget.Validate` requires exactly the fields of the scope and
  caps each at 1024 bytes.
- `AuthorizationTarget.ID` is `authz-` plus the hex SHA-256 of a versioned,
  length-prefixed encoding of the scope and fields
  (`dex-authz-control-v1`, scope, two reserved empty parts, connector ID,
  subject, client ID, one reserved empty part). Every target has exactly one
  control, distinct targets cannot collide by concatenation, and the reserved
  parts keep existing IDs stable when scopes with more fields are added.
- The record is stored as one JSON document, so further target scopes need no
  schema migration. There is no delete method.

Per backend:

| Backend | Storage |
|---|---|
| memory | map keyed by ID |
| SQL (SQLite, Postgres, MySQL) | new table `authorization_control (id text primary key, data bytea)`, one migration in `storage/sql/migrate.go` |
| ent | new schema `AuthorizationControl` (`id` text, `data` bytes) |
| etcd | key prefix `authz_control/`, transactional create and update |
| Kubernetes | new CRD `authorizationcontrols.dex.coreos.com` (`scripts/manifests/crds/authorizationcontrols.yaml`); the object name is a hash of the control ID |

The storage conformance suite gains `AuthorizationControlCRUD`.

#### Checker (`server/lifecycle`)

```go
type Subject struct{ ConnectorID, UserID, ClientID string }

type Checker struct {
    Storage storage.Storage
    Logger  *slog.Logger
    Now     func() time.Time
    Settle  time.Duration // Apply waits this long on Revoke before moving RevokedBefore again
}

func (c *Checker) Authorize(ctx, s Subject) error                    // new authority: no covering control disabled
func (c *Checker) Active(ctx, s Subject, issuedAt time.Time) error   // existing credential: not disabled, issuedAt >= RevokedBefore
func (c *Checker) Apply(ctx, target, action Action, reason string) (storage.AuthorizationControl, error)
func GrantError(err error) *oauth2.Error
func ReservedConnectorID(id string) bool
```

- A subject maps to up to three targets: `principal` and `user_client` when
  a user ID is known, and `client` when a client ID is known. An empty
  connector ID (the `client_credentials` principal) is written as
  `client_credentials`.
- Each check reads the covering controls from storage; there is no cache.
  `ErrNotFound` means no control. Any other storage error, or a record whose
  stored target does not match the requested one, returns `ErrUnavailable`:
  the check fails closed.
- Denials are `*Denial{Err: ErrDisabled|ErrRevoked, Control}`. `GrantError`
  maps a disabled `client` control to `unauthorized_client`, any other
  denial to `invalid_grant`, and `ErrUnavailable` to `server_error`.
- A nil `*Checker` allows everything, so components and unit tests that do
  not wire one work unchanged.
- `Apply` writes with `UpdateAuthorizationControl`, falling back to
  `CreateAuthorizationControl` on `ErrNotFound` and retrying the update on
  `ErrAlreadyExists` (up to three times), so concurrent writers converge.

`Apply` semantics:

```go
switch action {
case Disable: ctl.Disabled = true;  advance = true
case Enable:  advance = ctl.Disabled; ctl.Disabled = false
case Revoke:  advance = true
}
if advance && now.After(ctl.RevokedBefore) { ctl.RevokedBefore = now }
// Revoke only: wait Settle, then move RevokedBefore to now again.
```

The **settle window** handles a race: a request whose check ran just before
the revocation was committed may still issue a credential afterwards, with
an issue time after `RevokedBefore`. `Disable` covers such requests through
the disabled flag, which every later check sees. For `Revoke`, `Apply` waits
`Settle` (`DefaultSettle`, one second) and moves `RevokedBefore` again, so
credentials from requests that were in flight are retired as well. `Enable`
of a disabled target moves `RevokedBefore` for the same reason: tokens
issued while the disablement was being written stay retired.

#### Enforcement points

One `lifecycle.Checker` is created in `server.Server.mount` and passed to
every handler:

| Path | Check | Issue time used |
|---|---|---|
| `authflow.writeResponse` (before a code or implicit/hybrid token is minted, before anything is recorded or consumed) | `Authorize` | — |
| `grants.ExchangeAuthCode` (authorization code grant and device callback), before the code is consumed | `Active` | code expiry minus `tokens.AuthCodeLifetime` (30 minutes, now a named constant) |
| refresh grant, before rotation and again after the upstream connector answered | `Active` | refresh token `CreatedAt`, the original grant time kept across rotation |
| password grant, after the connector verified the user | `Authorize` | — |
| client credentials grant (principal `client_credentials`/client ID, and the client) | `Authorize` | — |
| token exchange, after the connector verified the subject token | `Authorize` | — |
| ID-JAG issuance | `Active` | `iat` of the subject ID token |
| `/token/introspect`, access and refresh tokens | `Active` | `iat`, refresh `CreatedAt` |
| `/userinfo` | `Active` | `iat` |

- The second refresh check exists because a refresh may wait for the upstream
  connector longer than the settle window; a revocation committed meanwhile
  is not answered with an active access token
  (`TestRefreshRevokedDuringUpstreamRefresh`).
- Introspection and userinfo decode `sub` with the new
  `tokens.ParseSubject` to get the connector and user IDs; userinfo takes the
  client from `aud`/`azp`.
- The device callback maps a refusal (status below 500) to a user-facing
  "Authorization failed." page instead of a server error.

#### gRPC API

`api/v2/api.proto` adds `AuthorizationTarget` (field numbers 2, 3 and 7 are
kept free for future scope fields), `AuthorizationControl`
(`revoked_before` and `updated_at` in Unix seconds), the
`AuthorizationAction` enum, and:

```proto
rpc UpdateAuthorizationControl(UpdateAuthorizationControlReq) returns (UpdateAuthorizationControlResp) {};
rpc ListAuthorizationControls(ListAuthorizationControlsReq) returns (ListAuthorizationControlsResp) {};
```

`apiVersion` in `server/apiserver/api.go` increases from 4 to 5. Invalid
targets, an unspecified action and a reason over 1024 bytes are
`InvalidArgument`; storage failures are `Internal`.

#### Reserved connector ID

`client_credentials` names the principal namespace of clients acting for
themselves. A connector with that ID would let a control on one of its users
apply to the client of the same ID. `cmd/dex/serve.go` refuses it in the
configuration file and `CreateConnector` refuses it through the API.

### Backward Compatibility and Upgrade

- **No change without controls.** Until an operator writes a control, every
  check finds nothing and allows the request. The only cost is up to three
  storage reads per checked request.
- **gRPC API version 5.** Two new calls; existing calls and messages are
  unchanged. Clients can check `GetVersion` for `api >= 5`.
- **`DeleteClient` behavior changes:**
  - Static clients: `FailedPrecondition` instead of an `Unknown` error from
    the read-only storage wrapper.
  - Deleting a stored client writes a `client` control with
    `revoked_before` set; recreating the client with the same ID starts with
    no inherited codes or tokens. Previously issued refresh tokens of the old
    client stop working, even for a deliberate "delete and recreate" used as
    an update. Use `UpdateClient` for updates.
  - The call takes about one second (settle window).
- **Reserved connector ID.** A deployment with a connector whose ID is
  `client_credentials` fails to start and must rename it.
- **Storage migration.** SQL runs one migration that creates
  `authorization_control`; ent creates the table through its schema
  migration. On Kubernetes with `crdHandling: ensure` (the default) the CRD is
  created at startup; with `check` or `skip`, apply
  `scripts/manifests/crds/authorizationcontrols.yaml` before upgrading.
- **Mixed versions.** An old replica does not read controls. Write controls
  only once every replica runs the new version; otherwise an old replica
  keeps issuing for a disabled target.
- **Rollback.** An older version ignores the new table/keys/CRD. Controls
  lose their effect but are not lost; they apply again after rolling
  forward.

### Security Considerations

- **Fail closed.** An unreadable or inconsistent control refuses the
  request (`server_error`, HTTP 500 at introspection and userinfo, an error
  page at the authorization endpoint). The answer is never "active" without
  the check (`TestAuthorizationControlStorageOutage`,
  `TestStorageFailureFailsClosed`, `TestCorruptControlFailsClosed`).
- **No resurrection.** `RevokedBefore` only moves forward and controls are
  never deleted, so re-enabling a target, signing in again or recreating a
  client never revives a retired credential.
- **Offline validation.** Relying parties that validate JWTs locally cannot
  observe a control. Access and ID tokens remain valid for them until they
  expire. Deployments that need immediate cutoff must use short access token
  lifetimes or online validation (introspection, userinfo).
- **Clock agreement.** `RevokedBefore` is set from the clock of the replica
  serving the gRPC call; issue times come from the issuing replica. Replica
  clocks must agree well within the settle window, or a credential issued
  just before a revocation on a fast-clocked replica may survive it.
- **Second granularity.** Access and ID tokens carry `iat` in whole seconds.
  A token issued in the same second as a revocation, or during the settle
  window after a `REVOKE`, is retired too; a client may have to sign in once
  more right after a revocation.
- **Operator boundary.** Any caller of the gRPC API can change any control.
  The gRPC API must stay restricted (mTLS) to operators; applications never
  get these credentials.
- **Reason field.** Stored verbatim (up to 1024 bytes) and returned by
  `ListAuthorizationControls`. Operators should not put personal data or
  secrets into it.
- **Namespace aliasing.** The reserved connector ID prevents a connector user
  and a `client_credentials` principal from sharing one control.

### Testing

- `storage/authorizationcontrol_test.go`: target validation and ID
  derivation (stable, collision-free by concatenation).
- `storage/conformance`: `AuthorizationControlCRUD` on every backend.
- `server/lifecycle/lifecycle_test.go`: disable blocks new and existing
  authority, revoke retires without disabling, `RevokedBefore` never moves
  back, scope coverage, fail-closed storage errors and corrupt records,
  error mapping, nil checker, validation, concurrent `Apply`, enabling an
  enabled target revokes nothing, the settle step, reserved connector ID.
- `server/apiserver/authorizationcontrols_test.go`:
  `TestAuthorizationControlAPI`, `TestCreateReservedConnector`,
  `TestDeleteStaticClient`.
- `server/server_lifecycle_test.go`, end to end:
  `TestAuthorizationControlLifecycle`, `TestAuthorizationControlScopes`,
  `TestAuthorizationControlRevoke`, `TestDeletedClientDoesNotResurrect`,
  `TestAuthorizationControlPasswordAndExchange`,
  `TestAuthorizationControlDeviceCallback`,
  `TestAuthorizationControlStorageOutage`,
  `TestRefreshRevokedDuringUpstreamRefresh` and
  `TestAuthorizationControlAcrossReplicas` (a control written through one
  replica applies on a second replica sharing the storage).

### Risks and Mitigations

- **Storage load.** Every checked request reads up to three controls. The
  reads are primary-key lookups. A cache was rejected because it would delay
  a disablement on other replicas; if load becomes an issue, a short,
  explicitly bounded cache could be added as an option.
- **Control growth.** Controls are never deleted. Their number is bounded by
  operator actions (and client deletions), not by traffic.
- **Device code polling.** The `device_code` grant returns tokens minted at
  the device callback, which was checked. A disablement between callback and
  poll does not block the poll itself, but `RevokedBefore` retires those
  tokens at refresh, introspection and userinfo.
- **Breaking changes.** `DeleteClient` semantics and the reserved connector
  ID, as described above.

### Alternatives

- **Delete tokens instead of recording state.** Deleting refresh tokens and
  offline sessions does not stop new logins, does not retire access tokens
  at introspection, and cannot be made atomic across all of a principal's
  grants on every backend.
- **A `disabled` flag on clients and passwords.** Covers neither connector
  users (LDAP, OIDC, SAML) nor user-at-client relationships, and offers no
  revocation without disabling.
- **A token deny list (by `jti`).** Grows with traffic, needs every token ID,
  and does not stop new issuance.
- **Cached controls with invalidation.** Faster checks, but replicas would
  disagree for the cache lifetime, which defeats incident response.
- **Do nothing.** Operators keep relying on upstream IdPs and token expiry to
  cut access, and a recreated client keeps inheriting its predecessor's
  grants.

### Open Questions

- Should the settle window be configurable instead of the constant
  `DefaultSettle` of one second?
- Should `UpdatePassword` (#3319), `DeletePassword`, `DeleteConnector` and
  `DeleteUserIdentity` revoke the affected principals automatically, or
  offer a flag to do so?
- Is `unauthorized_client` the right error for a disabled client at the
  token endpoint, or should it be `invalid_client`?
- Does `ListAuthorizationControls` need filtering or pagination?
- Should controls ever be removable (for example after every credential they
  retired has expired), or is permanence the right default?

## Future Improvements

- RFC 7009 token revocation (#1778) on top of `user_client` controls, so a
  client can end its own grant for a user.
- Further target scopes using the reserved ID parts (for example an issuer
  for trusted assertion issuers, or a resource).
- A CLI or admin UI to list, disable and enable targets.
- Audit fields for the control that denied a request, once the
  [Audit Events](audit-events-2026-12-11.md) DEP lands.
- Optional automatic revocation on password change and account deletion.
