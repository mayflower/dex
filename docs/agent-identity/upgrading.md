# Upgrading from upstream Dex

This fork is based on upstream `dexidp/dex` at
[c38a23cb](https://github.com/dexidp/dex/commit/c38a23cb687da4bbd5db3496ecdc521e53821146).
This page lists what an operator must know when replacing upstream Dex, or an
earlier build of this fork, with the current `production` branch.

New features stay off until they are configured. DPoP is the exception: it
is on by default, but only a client that sends a DPoP proof is affected. The
changes below apply without any configuration. Most come from the standards
audit ([#26](https://github.com/mayflower/dex/issues/26)), which made
behavior inherited from upstream conform to the pinned specifications
([interop.md](interop.md#pinned-references)).

## Checklist

Before you switch:

1. **Introspection callers.** Give every component that calls
   `/token/introspect` its own confidential client with an
   `authorization.introspection` policy. Anonymous calls get
   `401 invalid_client` ([below](#introspection-requires-an-authorized-caller)).
2. **Resources.** Register every API whose identifier clients send as
   `resource`, with a grant for each client. MCP clients always send it. A
   `resource` that is not configured is `invalid_target`
   ([below](#resource-indicators)).
3. **Clients without a secret.** Mark a client `public: true` if it has no
   secret. A client with neither `public: true` nor a secret is refused
   ([below](#client-authentication-and-request-parameters)).
4. **Device clients.** Make device clients send their client authentication,
   in the request body, on `/device/code` and on every poll
   ([below](#device-flow)).
5. **Grant types.** If you set `oauth2.grantTypes`, list
   `urn:ietf:params:oauth:grant-type:device_code` to keep the device flow,
   and `urn:ietf:params:oauth:grant-type:jwt-bearer` to accept ID-JAGs or
   WAGs.
6. **Configuration that no longer loads.** Rename connectors with the IDs
   `client_credentials`, `human:…` or `workload:…`. Move legacy
   `idJAGPolicies` with several audiences and scopes to
   `authorization.idJAG` ([below](#configuration-that-no-longer-loads)).
7. **Custom theme.** If you ship your own `approval.html`, add the new
   fields from [templates.md](templates.md). Without them users approve API
   access, device logins and unregistered clients without seeing what they
   approve.
8. **Refresh tokens.** Decide on `expiry.refreshTokens.reuseInterval`. The
   default is now `3s`; upstream had none. Reuse of a replaced refresh token
   now ends the grant ([below](#authorization-codes-and-refresh-tokens)).
9. **Proxies.** Behind a reverse proxy, set `web.clientRemoteIP` so that the
   device user-code limits apply per user, not per proxy
   ([device-flow.md](device-flow.md#user-code-entry-limits)).
10. **Kubernetes.** With `crdHandling: check`, apply the four new CRDs first.
    With the default `ensure`, Dex needs RBAC permission to create them
    ([below](#kubernetes)).
11. **Rollout plan.** On etcd and Kubernetes, stop all old replicas before
    the first new one starts ([below](#mixed-versions-during-a-rollout)).
12. **Clocks.** Synchronize replica clocks (NTP). Replay protection assumes
    less than 5 minutes of skew
    ([replay-protection.md](replay-protection.md#clock-assumption)).
13. **Audit logs.** Audit events are written at `info`. With
    `logger.level: warn` or higher they are dropped
    ([audit.md](audit.md#delivery-retention-and-failure-semantics)).

## Behavior changes

### Introspection requires an authorized caller

`/token/introspect` no longer answers anonymous callers. A caller must
authenticate as a confidential client and hold
`authorization.introspection.enabled: true`, and it sees only the tokens of
the clients or resources it lists. Without credentials the answer is
`401 invalid_client`; without permission `403 unauthorized_client`; a token
it may not see is `{"active":false}`. A storage or signing-key failure is
`500 server_error`, never `active: false`. An empty `token=` is
`400 invalid_request`. There is no opt-out. Steps:
[introspection.md](introspection.md#upgrade-steps).

### Client authentication and request parameters

At the token, device authorization and introspection endpoints
([client-authentication.md](client-authentication.md#behavior-changes)):

- A client registered without `public: true` and without a secret is
  `401 invalid_client`. It was accepted with an empty secret.
- Basic credentials together with `client_secret`, two different client IDs,
  a malformed Basic header, a `client_assertion` beside a secret, and a
  `client_assertion` from a client without a `private_key_jwt` registration
  are refused (`400 invalid_request` or `401 invalid_client`).
- Every `401 invalid_client` carries `WWW-Authenticate: Basic realm="dex"`.
- A parameter may appear once. Only `resource` and `audience` may repeat.
  A repeated parameter is `400 invalid_request`.
- An empty parameter counts as omitted. A missing `grant_type` is
  `invalid_request`, not `unsupported_grant_type`, and a `client_assertion`
  without `client_assertion_type` is `invalid_request`, not
  `invalid_client`.
- `authorization_details` on a grant that does not support it is
  `invalid_authorization_details`.

A public client may still send `Authorization: Basic` with an empty
password, as `golang.org/x/oauth2` does with `AuthStyleInHeader`. Like
`client_id` alone, it identifies the client.

### Authorization endpoint

- `id_token_hint` is enforced on every request: another signed-in user gets
  `login_required` ([step-up.md](step-up.md#requests)).
- `prompt=none` never shows a page, also without sessions. If no session
  signs the user in silently, the answer is `login_required`.
- `prompt=login` and `max_age` are forwarded to upstream OIDC connectors, so
  the upstream provider may ask the user to log in again
  ([step-up.md](step-up.md#upstream-providers)).
- `max_age` must be a non-negative decimal integer. Anything else is
  `invalid_request`.
- `request_uri` is refused with `request_uri_not_supported`. Upstream
  ignored it. Discovery states `request_uri_parameter_supported: false`.
- A denied consent redirects `access_denied` to the client, with `state` and
  `iss`. Earlier versions showed an error page
  ([resources.md](resources.md#interactive-authorization)).
- Every authorization response carries `iss` (RFC 9207). Redirected errors
  use the request's response mode: the fragment for response types that
  return a token from the authorization endpoint.

### Consent

- `skipApprovalScreen` no longer skips the approval of an API resource and
  its permissions. A remembered consent for the resource still does, and
  Dex remembers consent only with sessions enabled
  ([resources.md](resources.md#interactive-authorization)).
- A device authorization always shows the approval page, with a warning,
  whatever `skipApprovalScreen` and remembered consent say
  ([device-flow.md](device-flow.md#phishing)).
- Clients identified by a Client ID Metadata Document are always asked
  unless the user approved this document version before
  ([client-metadata.md](client-metadata.md#consent)).

A custom `approval.html` must show the new fields; see
[templates.md](templates.md).

### Authorization codes and refresh tokens

- Authorization codes are valid for 10 minutes instead of 30. Codes issued
  before the upgrade keep their 30-minute expiry. During the first 30
  minutes after the upgrade, an authorization control may therefore treat
  such a code as issued after a revocation
  ([resources.md](resources.md#authorization-codes)).
- A `redirect_uri` that does not match at the token endpoint is
  `invalid_grant`.
- A replayed authorization code revokes the refresh token issued from it.
- Refresh tokens of public clients always rotate, whatever
  `expiry.refreshTokens.disableRotation` says. `disableRotation` now affects
  only confidential clients ([resources.md](resources.md#rotation-and-reuse)).
- Presenting a refresh token that rotation replaced, after `reuseInterval`,
  revokes the grant and answers `invalid_grant`. Dex logs
  `refresh token reuse detected, grant revoked`. Upstream refused the token
  but kept the grant.
- `reuseInterval` defaults to `3s`. Upstream used `0`. Set `0s` to turn it
  off, at the risk that a client that refreshes concurrently loses its grant.
- A refresh that asks for scopes beyond the original grant is
  `invalid_scope`.
- Server errors of the refresh grant are `server_error`, not
  `invalid_request` with status 500.

### Resource indicators

Upstream ignored the `resource` parameter (RFC 8707). Dex now honors or
refuses it. A value that is not a configured resource, or that the client
has no grant for, is `invalid_target` at `/auth` and at the token endpoint,
also when no resources are configured. Clients that always send `resource`,
such as MCP clients, need their resource configured
([resources.md](resources.md#registering-a-resource)). An empty `resource=`
counts as omitted.

Refresh tokens issued before the upgrade have no resource. They keep their
OIDC behavior and never become resource grants
([resources.md](resources.md#authorization-codes)).

### Device flow

([device-flow.md](device-flow.md#upgrading))

- `/device/code` reads parameters from the body only. Client credentials in
  the query are `400 invalid_request`; a method other than `POST` is `405`.
- The client authenticates at `/device/code` and on every poll. A poll
  without `client_id`, or a confidential client without its credentials, is
  `401 invalid_client`. Another client's poll is `invalid_grant`.
- Without the device code grant in `oauth2.grantTypes`, discovery omits
  `device_authorization_endpoint` and `/device/code` answers
  `unauthorized_client`.
- The approval is bound to the browser that entered the user code. Entries
  from other sites are `403`. Failed user-code entries are limited per
  client address and in total (`429` with `Retry-After`), in memory per
  replica ([device-flow.md](device-flow.md#user-code-entry-limits)).
- A refusal on the approval page makes the next poll answer
  `access_denied`.
- Tokens are minted when the device polls, not at the callback. The device
  callback no longer takes client credentials, and the client secret is no
  longer stored with the device request.
- Device requests written by earlier versions are never released: the
  device gets `expired_token` and starts again. They expire with their
  device code and are removed by garbage collection, which also removes any
  client secret an earlier version stored.
- `/device/code` writes `device_authorization` audit events
  ([device-flow.md](device-flow.md#audit)).

### Token exchange and ID-JAG

- The identity token exchange (no `resource`) returns RFC 8693 errors: a
  subject token the connector rejects and an unsupported
  `requested_token_type` are `400 invalid_request`, an `audience` other
  than the client is `invalid_target`, and an issued ID token has
  `token_type: N_A`. It and the ID-JAG branch refuse `actor_token`
  ([token-exchange.md](token-exchange.md#upgrading)).
- A `resource` on a token exchange selects the resource exchange instead of
  being `invalid_target`.
- ID tokens carry the JOSE header `typ: JWT`. ID tokens issued before the
  upgrade are not accepted as ID-JAG subjects; `client_credentials` ID
  tokens never are ([id-jag.md](id-jag.md#upgrading)).
- Under a legacy `idJAGPolicies` entry with `allowedScopes`, a request
  without `scope` is `invalid_scope`.
- Access tokens of clients with a legacy `idJAGPolicies` entry are typed
  `dex-access+jwt`, not `at+jwt`. UserInfo and introspection accept both, so
  tokens issued before the upgrade work until they expire. A resource server
  that validated them as RFC 9068 tokens must use introspection, UserInfo or
  a resource-bound token ([id-jag.md](id-jag.md#subject-tokens)).
- Earlier versions do not know `authorization.idJAG` or a resource grant's
  `tokenExchange` sources. Configure them only after the upgrade has
  finished ([below](#mixed-versions-during-a-rollout)).
- Connectors gain the optional `connector.TokenEvidenceConnector` interface.
  Existing connectors need no change.

### DPoP

DPoP is on by default ([dpop.md](dpop.md#configuration)). A client that sends
a `DPoP` proof to the token endpoint now gets tokens bound to its key, with
`token_type: DPoP`, for every grant
([dpop.md](dpop.md#which-grants-bind-tokens)). An invalid proof is
`invalid_dpop_proof`. Clients that send no proof get bearer tokens as
before. Set `oauth2.dpop.disabled: true` to ignore proofs.

A gRPC client built against an earlier version of this fork's API, before
the DPoP fields existed, clears `dpop.required` when it replaces a client's
`authorization` and `require_dpop` when it updates a resource. Bearer tokens issued for a resource before it
switched to `requireDPoP` stay valid until they expire
([dpop.md](dpop.md#boundaries)).

### Authentication time and context

Tokens state `auth_time` only when Dex can vouch for it: a credential check
Dex made, a verified upstream `auth_time`, or Dex's MFA. Logins without such
evidence (for example an upstream login without a verified `auth_time`)
put no `auth_time` in access tokens or at introspection. ID tokens still
carry one for requests with `max_age`. Refresh no longer falls back to the
user's last login ([step-up.md](step-up.md#tokens)).

Refresh tokens issued before the upgrade have no stored context. Their
refreshes reissue no `auth_time` and no `acr`
([step-up.md](step-up.md#storage-and-upgrades)).

### Other endpoints

- The password grant answers wrong credentials with `invalid_grant` and a
  connector failure with `server_error`.
- UserInfo without a token answers `401` with a challenge and no error code.
  Several `Authorization` headers are `400 invalid_request`. A failure to
  read the signing keys is `500 server_error` at UserInfo and
  introspection.
- `/logout` honors `post_logout_redirect_uris` of Client ID Metadata
  Document clients ([client-metadata.md](client-metadata.md#consent)).
- `DeleteClient` refuses a client from the configuration file. For other
  clients it revokes their grants before it deletes them
  ([lifecycle.md](lifecycle.md#administration)).
- Audit events are new `info` log records with the message `audit`
  ([audit.md](audit.md)).

### Configuration that no longer loads

Dex refuses to start with:

- a connector whose ID is `client_credentials` or starts with `human:` or
  `workload:`. These name principal namespaces of authorization controls
  ([lifecycle.md](lifecycle.md#administration)). `CreateConnector` refuses
  them too;
- a legacy `idJAGPolicies` entry with several `allowedAudiences` and
  `allowedScopes`, and a client with both `idJAGPolicies` and
  `authorization.idJAG` ([id-jag.md](id-jag.md#legacy-idjagpolicies));
- a static client or resource that requires DPoP while
  `oauth2.dpop.disabled` is set.

### Changes between builds of this fork

If you run an earlier build of this fork, these changes also apply:

- An `idJAG` source on a resource grant without `tenant` admits only an
  issuer without tenant partitions. It used to admit every tenant. Name one
  source per tenant ([id-jag-acceptance.md](id-jag-acceptance.md#configuration)).
- A connector may be bound by only one issuer and tenant
  (`identityBinding`). Two trust entries binding one connector stop Dex at
  startup ([assertion-trust.md](assertion-trust.md#trust-configuration)).
- Trust entry issuers must be `https` URLs without query, fragment or user
  information. Plain `http` is accepted only on loopback.
- Keys of an inline `jwks` verify only for their declared `kid`, `alg` and
  `use`, as keys from a `jwksURI` do
  ([assertion-trust.md](assertion-trust.md#verification)).
- A key endpoint outage of a trusted issuer is
  `503 temporarily_unavailable` with `Retry-After: 30`, not `invalid_grant`
  ([assertion-trust.md](assertion-trust.md#key-sets)).
- Client ID Metadata Document URLs are limited to 384 characters. The
  approval form posts `client_version`; a custom approval template without
  it can no longer approve metadata clients
  ([client-metadata.md](client-metadata.md#consent)).
- A `user_client` authorization control for a workload principal is refused
  by the API ([lifecycle.md](lifecycle.md#authorization-controls)).
- Refresh-token introspection reports the scopes that a refresh would grant
  under the current resource policy
  ([resources.md](resources.md#authorization-codes)).

## Storage

Every new field is optional. Existing clients, tokens and sessions keep
working. The schema changes run when Dex opens the storage at startup.

### SQL (SQLite, Postgres, MySQL)

The migrations in `storage/sql/migrate.go` add:

- tables `replay_entry` (with an index on `expiry`), `oauth_resource`,
  `authorization_control` and `delegation`;
- columns on `client` (`client_authorization`, `client_authentication`),
  `auth_request` and `auth_code` (`resource`, `client_source`, `dpop_jkt`,
  `authorization_details`, `auth_context`), `refresh_token` (the same, plus
  `resource_grant_type`), `user_identity` (`resource_consents`),
  `device_request` (`resource`), `device_token` (`binding`) and
  `oauth_resource` (`require_dpop`, `workloads`,
  `authorization_detail_types`).

New columns are nullable or have empty defaults, so existing rows mean "no
resource, no binding, no details". No column is dropped.
`device_request.client_secret` is no longer written. On MySQL a later
migration gives `oauth_resource.id` the binary collation `utf8mb4_bin`, so
resource IDs are compared byte for byte as on the other backends.

### ent (SQLite, Postgres, MySQL)

Dex creates the new tables and columns with ent's schema migration at
startup, like the SQL migrations above.

### etcd

New objects use the key prefixes `replay_entry/`, `resource/`,
`authz_control/` and `delegation/`. New fields of existing objects are
optional JSON. No migration runs.

### Kubernetes

Dex needs four new custom resource definitions in the `dex.coreos.com`
group: `replayentries`, `oauthresources`, `authorizationcontrols` and
`delegations`. With `crdHandling: ensure` (the default) Dex creates them at
startup; its role needs `create` on `customresourcedefinitions`, as for the
existing CRDs. With `crdHandling: check`, apply
`scripts/manifests/crds/{replayentries,oauthresources,authorizationcontrols,delegations}.yaml`
before you upgrade. Otherwise Dex logs `storage is not initialized, CRDs are
not created` and operations on the missing kinds fail. New fields of
existing objects are optional JSON. A resource whose ID would give an
object name above Kubernetes' 253 characters (IDs longer than about 150
bytes) is stored under a name derived from the ID's SHA-256 digest.

## Mixed versions during a rollout

**etcd and Kubernetes: do not run old and new replicas together.** These
backends store whole objects. An old replica that updates an object writes
it back without the fields it does not know:

- a refresh token rotated by an old replica loses its DPoP binding,
  resource, authorization details and authentication context;
- a client updated by an old replica loses `authorization` (introspection,
  ID-JAG and DPoP policies) and `authentication`;
- a resource updated by an earlier build of this fork loses the fields that
  build does not know, such as token-exchange sources.

Stop the old replicas before the new ones start, for example with the
Kubernetes `Recreate` deployment strategy.

**SQL and ent** update only the columns a replica knows, so a rolling
upgrade keeps the new fields. Until the rollout ends, old replicas still
behave as before. Upstream replicas, for example, answer anonymous
introspection, mint device tokens at the device callback and ignore
authorization controls. Device flows started during
the rollout may have to be restarted
([device-flow.md](device-flow.md#upgrading)).

## Rolling back

Plan for no rollback once the new features are in use.

- An older version ignores what it does not know. It does not enforce
  authorization controls, DPoP bindings, resource bindings or the
  restriction of authorization details. Before you go back, revoke the
  refresh tokens that carry such restrictions
  ([rar.md](rar.md#storage-and-upgrades)).
- On etcd and Kubernetes, an older version erases the new fields of every
  object it updates (above).
- The SQL migrations are not reversed. An older version starts on the newer
  schema, because it skips migration numbers beyond its own. For the same
  reason, a later upstream release whose own new migrations reuse those
  numbers would skip them. Moving from this fork to a later upstream
  release is not a supported path.

## ID token signing algorithm

Dex signs every ID token with its signer's single key and algorithm. With
an ES256 signer (`signer.config.algorithm: ES256`, or a Vault EC key), RS256
is missing from `id_token_signing_alg_values_supported`, which OIDC
Discovery 1.0 §3 requires, and relying parties that verify only RS256
cannot verify Dex's ID tokens. Signing with RS256 alongside would need a
second signing key in every key storage backend and in Vault, so Dex logs a
warning at startup instead. Keep the default RS256 signer unless all
relying parties accept ES256.
