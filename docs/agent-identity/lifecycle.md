# Authorization lifecycle: disablement and revocation

Tracking: [mayflower/dex#1](https://github.com/mayflower/dex/issues/1) · Implemented in
[mayflower/dex#8](https://github.com/mayflower/dex/issues/8).

Short-lived assertions limit what one stolen assertion is worth. They do not
stop a provider that keeps signing fresh assertions for an agent that should
be retired. Ending a browser session does not cancel tokens either. This
change gives operators one way to stop new authority and to retire existing
credentials. Every issuance path and introspection enforce it.

## Authorization controls

An **authorization control** is a stored record for one **target**:

| Scope | Target fields | Covers |
| --- | --- | --- |
| `issuer` | `issuer`, optional `tenant` | Every assertion principal of a trusted issuer, or of one tenant of it. An empty tenant covers all of the issuer's tenants. |
| `principal` | `connector_id`, `subject` | One principal, by the stable identity tuple of [assertion-trust.md](assertion-trust.md): a connector user, an assertion principal (bound connector or synthetic namespace), or a client acting for itself (`connector_id: client_credentials`, `subject`: the client ID). |
| `client` | `client_id` | Everything issued to one OAuth client. |
| `user_client` | `connector_id`, `subject`, `client_id` | One principal's relationship with one client: consent withdrawal, "sign this app out". Not for workload principals, which act without a client of their own: the API refuses `principal_kind: workload` here. |
| `delegation` | `delegation` | One delegation reference: the ID of a user-to-agent delegation ([delegation.md](delegation.md), #12). |

An empty tenant means the opposite elsewhere: an `idJAG` source
([id-jag-acceptance.md](id-jag-acceptance.md#configuration)) or a workload
grant ([wag.md](wag.md#local-authorization)) without a tenant admits only an
issuer whose trust has no tenant partition.

A control has two effects:

- **`disabled`** stops new authority. While it is set, Dex redeems no code,
  issues and refreshes no token, releases no device authorization and accepts no
  assertion for anything the target covers.
- **`revoked_before`** retires existing credentials. A credential issued
  before it is inactive, permanently. For a refresh token, "issued" means
  the original grant, which is kept across rotation, so the whole chain is
  retired.

The three actions:

| Action | `disabled` | `revoked_before` |
| --- | --- | --- |
| `DISABLE` | `true` | now |
| `ENABLE` | `false` | now, if the target was disabled; otherwise unchanged |
| `REVOKE` | unchanged | now, and again after a settle window of 1 s |

`revoked_before` only moves forward. **Re-enabling or signing in again never
revives a credential that was retired earlier.** This includes credentials a
replica issued while the disablement was being written: they are inactive
while the target is disabled, and `ENABLE` retires them. Enabling a target
that is not disabled retires nothing, so an "ensure enabled" call is safe to
repeat.

A request whose check ran just before a `REVOKE` was committed can still
issue a credential afterwards, and nothing is disabled to stop it. `REVOKE`
therefore moves `revoked_before` a second time after the settle window. A
credential issued by such an in-flight request is retired too, as long as
the request took less than the settle window between its check and the
issuance. A refresh that waits for the upstream connector, which can take
longer, checks again after the connector answered and before it issues.

Controls are never deleted, because deleting one would revive what it
retired.

No directory of agents is needed: a control is keyed by the target itself
(a SHA-256 digest of the length-prefixed fields), and a principal that never
had a control is simply enabled.

## Administration

The gRPC API is the administration path. The trusted operator or platform
holds its credentials:

```
rpc UpdateAuthorizationControl(UpdateAuthorizationControlReq) returns (UpdateAuthorizationControlResp);
rpc ListAuthorizationControls(ListAuthorizationControlsReq) returns (ListAuthorizationControlsResp);
```

```json
{"target": {"scope": "principal", "connector_id": "ldap", "subject": "alice"},
 "action": "AUTHORIZATION_ACTION_DISABLE", "reason": "left the company"}
```

An unbound assertion principal can be named by its trust context instead of
its synthetic namespace: set `principal_kind` (`human` or `workload`),
`issuer` and optionally `tenant`. Dex derives the namespace the same way
principal resolution does, so the request can only name that tenant's
principal. For an issuer whose trust entry binds human principals to a
connector (`identityBinding.mode: connector`), the API refuses
`principal_kind: human`: those principals are the connector's users, so
name them with `connector_id` and the bound subject.

```json
{"target": {"scope": "principal", "principal_kind": "workload",
            "issuer": "https://wag.example", "tenant": "org-a", "subject": "agent-1"},
 "action": "AUTHORIZATION_ACTION_DISABLE"}
```

Requests with fields outside the target's scope, missing fields or values
longer than 1024 characters are rejected with `InvalidArgument`.

`DeleteClient` revokes the client before it deletes it, and again after the
deletion with the settle window. This retires tokens issued in between or by
requests still in flight. A client created later under the same ID
therefore does not inherit the deleted client's codes, refresh tokens or
access tokens. Other controls on that client ID (a `DISABLE`, `user_client`
controls) stay in place and apply to the recreated client as well. If the
second revocation fails, `DeleteClient` returns an error; a retry finds the
client gone and completes the revocation.

Connector IDs that would alias a principal namespace (`client_credentials`,
and anything starting with `human:` or `workload:`) are rejected in the
configuration file and by `CreateConnector`.

**Boundary.** The gRPC transport trust is operator-wide; it is not
per-tenant application RBAC. Do not hand gRPC credentials to applications.
A self-service path (for example a user withdrawing an agent's delegation,
[delegation.md](delegation.md)) needs its own scoped authorization check in
front of these calls.

Every change emits an `admin` audit event (`action:
UpdateAuthorizationControl`). Refused requests appear as `token` failures
(`invalid_grant`, or `unauthorized_client` for a disabled client) and
`authorize` failures (`access_denied`). See [audit.md](audit.md).

## Enforcement points

One check, `server/lifecycle.Checker`, runs on every path:

| Path | Check | Issue time used |
| --- | --- | --- |
| Authorization response (`/auth`, all response types), before the auth request is consumed | new authority; refused with `access_denied` to the client's redirect URI, with `state` and `iss` (RFC 6749 §4.1.2.1; an error page only for the out-of-band redirect URI); a refused device flow ends with `access_denied` | — |
| Authorization code redemption (token endpoint, including the device poll that redeems the user's approval) | existing credential, before the code is consumed | code issue time |
| Refresh | existing credential, before rotation | original grant time |
| `client_credentials` | new authority; the client is the principal | — |
| Password grant | new authority | — |
| Token exchange (ordinary) | new authority | — |
| Token exchange for a resource | existing credential (a Dex subject access token must still be active), then new authority for the subject and the exchanging client | access token `iat` |
| Token exchange to ID-JAG ([id-jag.md](id-jag.md)) | existing credential (the subject ID token or refresh token), with the client's current outbound policy | ID token `iat`; refresh token original grant time |
| Introspection: refresh tokens, access tokens, resource access tokens, workload (`client_credentials`) tokens | existing credential; a denied token is `{"active": false}` | `CreatedAt` / `iat` |
| UserInfo | existing credential; a denied token is `401 invalid_token` | `iat` |

**Verified-principal contract.** Assertion grants (#10, external ID-JAG,
[id-jag-acceptance.md](id-jag-acceptance.md)), WAG (#11, [wag.md](wag.md)) and the
delegated exchange (#12, [delegation.md](delegation.md)) must call:

```go
lc.Authorize(ctx, lifecycle.FromPrincipal(verified.Principal, client.ID))
```

A grant that accepts an assertion more than once within its lifetime treats
it as an existing credential and calls
`lc.Active(ctx, lifecycle.FromPrincipal(verified.Principal, client.ID), verified.IssuedAt)`
instead. A `REVOKE`, or a disablement later lifted, then retires the
assertions issued before it, and only assertions the issuer signs afterwards
are accepted again. The JWT bearer grant for ID-JAGs does this
(`TestIDJAGAcceptanceRetiresHeldIDJAGs`). Against a compromised issuer key
only `DISABLE` helps, because a forger chooses `iat`.

They must make this call after `assertion.Store.Verify` and **before** they
consume the replay entry or issue anything. If the request rests on
delegation references, pass them in `Subject.Delegations`. The check covers
the principal tuple and the issuer and tenant partitions. A disabled agent
is refused however many fresh assertions its issuer signs. Other agents of
the same issuer, and the same subject in another tenant, are unaffected
(`TestVerifiedPrincipalContract`). These grants own the wire-level
disablement tests for their handlers.

**Effect.** The JWT bearer grant for ID-JAGs (#10) fills `Subject.Issuer`
and `Tenant` from the verified assertion, so `issuer` controls and controls
on assertion principals (`principal` with `principal_kind`) refuse its
redemptions. The delegated exchange (#12) fills `Delegations` with every
delegation reference of the actor chain, and introspection passes a delegated
token's references, so `delegation` controls refuse new exchanges and retire
issued tokens ([delegation.md](delegation.md#cancellation-and-its-bounds)).

Resource access tokens issued on an ID-JAG record the verified partition in
their `assertion` claim (`{"iss", "tenant"}`). Introspection passes it to the
check, so an `issuer` control retires those tokens and tokens exchanged from
them, not only new redemptions (`TestIDJAGAcceptanceLifecycle`,
`TestInteropIDJAGAcceptanceAcrossReplicas`). Other tokens carry no issuer
partition, and `issuer` controls do not apply to them.

## Timing

| Validation mode | When a control takes effect |
| --- | --- |
| New issuance (every path above) | The next request after the control is committed, on every replica sharing the storage. |
| Online introspection and UserInfo | The next call. |
| Cached introspection (resource-server cache) | After the resource server's cache TTL. Dex adds no cache; keep resource-server caches short (≤ 60 s recommended). |
| Offline JWT validation | **Not before the token expires.** The residual lifetime is the token's lifetime: `accessTokenLifetime` of the resource (default 10 min, 1 min–24 h) for resource access tokens, `expiry.idTokens` (default 24 h) for ID tokens and legacy access tokens. |

Choose lifetimes for the strictest resource that validates offline. A
resource that must observe disablement within a minute has to introspect,
or use tokens that live no longer than a minute.

**Ordering across replicas.** Checks read the control from storage on every
call. There is no cache, so propagation is bounded by the storage's commit
visibility.

- A request whose check runs after the commit is refused on every replica.
- A request that was checked just before the commit may still return a
  token. That token is inactive while the target stays disabled, and it
  remains retired after re-enabling.

`TestInteropAuthorizationControlAcrossReplicas` races issuance on two
replicas against a disablement. It runs on memory, Postgres, MySQL, ent and
etcd.

**Clocks.** Issue times come from the issuing replica's clock, and
`revoked_before` comes from the replica that applied the change. Replicas
need synchronized clocks. JWT `iat` has second resolution: a token issued in
the same second as a change counts as issued before it, which fails closed.

A redeemable ID-JAG ([id-jag-acceptance.md](id-jag-acceptance.md)) is
checked by the `iat` its IdP set, so the IdP's clock matters too. Dex
accepts an `iat` up to one minute ahead. An ID-JAG signed shortly before a
`REVOKE` by an IdP whose clock runs ahead by *s* seconds can look issued
after it, if it was signed within those *s* seconds; an IdP running behind
has fresh ID-JAGs refused until its clock passes the revocation. `DISABLE`
does not depend on `iat` and applies at once; use it when the window
matters.

**Storage outage.** If controls cannot be read, every check fails closed:
`server_error` at the token endpoint, HTTP 500 at introspection, and an
error page at `/auth`. A missing control means "enabled"; a failed read
never does.

## Lifecycle matrix

| Event | What to do | New issuance | Existing tokens, online | Existing tokens, offline | Outside Dex |
| --- | --- | --- | --- | --- | --- |
| Platform retires an agent | Platform stops signing assertions for it **and** the operator disables the principal (`DISABLE`). | Refused at once, even for fresh assertions (ID-JAGs, #10; WAGs, #11). | Inactive at once. | Valid until expiry. | The platform must stop issuance. Dex's control blocks redemption independently of it. |
| Local principal disablement (user or agent) | `DISABLE` on `principal` | All paths refused. | Inactive. | Until expiry. | Connector accounts are not changed. |
| Re-enabling | `ENABLE` | Allowed again. | Stay inactive (issued before). | Until expiry. | — |
| Client deletion | `DeleteClient` (writes a `client` revocation) | Client unknown. | Inactive; never revived by recreating the ID. | Until expiry. | — |
| Client suspension | `DISABLE` on `client` | `unauthorized_client`. | Inactive. | Until expiry. | — |
| User signs out / session terminated | Existing session APIs (`DeleteAuthSession`, `TerminateSessionsBy*`, logout) | New login required. | Session-bound clients: inactive (session-aware introspection), except resource tokens (RFC 9068): they carry no session and stay active until expiry; their refresh tokens end with the session. Standalone clients: unchanged, by design. | Until expiry. | Back-channel logout notifies relying parties. |
| "Sign out everywhere" / consent withdrawal for one app | `REVOKE` on `user_client` (and the existing `RevokeRefresh`) | Allowed after new consent. | Inactive. | Until expiry. | — |
| Delegation cancelled | `DeleteDelegation`, or `DISABLE`/`REVOKE` on `delegation` ([delegation.md](delegation.md)). | Refused for that delegation. | Inactive at once, including onward tokens built on it. | Until expiry. | — |
| Issuer key compromise | Disable the `issuer` partition (immediate, no restart). Then remove or replace the key in the issuer's trust entry ([assertion-trust.md](assertion-trust.md), `assertionTrust`). | Refused at once. | Inactive at once for tokens issued on its ID-JAGs (they record the partition). | Until expiry. | The issuer rotates its keys. |
| Planned issuer key rotation | List the old and new key in the issuer's `jwks` during the overlap, then remove the old one. | Unaffected. | Unaffected. | Unaffected. | The issuer publishes the new key first. |

Ordinary per-agent revocation never needs a rotation of Dex's signing keys.
A rotation would invalidate every token of every principal.

**Tokens of other servers.** Dex cannot cancel tokens that another
authorization server issued. This includes tokens an external AS minted
after accepting a Dex ID-JAG, and SaaS tokens obtained by token exchange.
Changing a control in Dex stops Dex from issuing further assertions for that
principal. ID-JAGs live 5 minutes by default. Tokens already issued
elsewhere need that service's own revocation mechanism (RFC 8693 §2.1:
exchange creates no revocation linkage).

## Storage

Controls are stored as JSON documents: the tables `authorization_control`
(SQL) and `authorization_controls` (ent), the prefix `authz_control/` (etcd), and the CRD
`authorizationcontrols.dex.coreos.com` (Kubernetes, see
`scripts/manifests/crds/authorizationcontrols.yaml`). The storage
conformance suite runs on all backends.

Dex itself writes controls for metadata clients
([client-metadata.md](client-metadata.md#changes-and-identity-mismatch)):
an inert one (reason `grants issued`) when the first code is issued to such a
client, and a revocation when its document later names another client.

## Boundaries

- Controls are never deleted, and the list is not paginated.
- Introspection derives the principal from the token's `sub`. A token whose
  `sub` Dex cannot decode is reported inactive.
