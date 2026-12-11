# Upstream pull request drafts

These are PR descriptions for the `upstream/NN-name` branches. They follow
the dexidp/dex [pull request template](https://github.com/dexidp/dex/blob/master/.github/PULL_REQUEST_TEMPLATE.md).
Each section below the horizontal rule can be pasted as is into the PR. The
"Before opening" notes are for us and are not pasted.

Every branch starts from upstream `master`. Prerequisite commits are carried
unchanged, so a branch rebases cleanly once its prerequisites are merged.
Reviewers are asked to review only the branch's own commits.

## Submission order and process

1. **Small fixes first.** They are not part of these branches; each would
   be its own PR:
   - the timing in `TestHandleIntrospect`;
   - RFC 9207 `iss` in authorization responses;
   - the RFC 8252 loopback port for registered redirect URIs (#4836);
   - paging every kind in the Kubernetes garbage collection.
2. **Independent features:**
   - `03-clientauth` (contains `01-replay`; offer `01` alone if maintainers
     prefer);
   - `02-audit`;
   - `06-step-up`;
   - `08-lifecycle`;
   - `05-dpop`.
3. **Features on top of client authentication:** `04-introspection`,
   `07-assertion-trust`, `11-cimd`.
4. **Resources:** `09-resources` as six PRs, one per commit. Then
   `10-rar`, `14-wag`, `13-id-jag` (as three PRs).

The DEP-first process applies:

- For every feature with a DEP, open a discussion (category Ideas) first.
- Rename the DEP file with the discussion or issue number, then submit the
  DEP as its own PR before the implementation PR.
- Issues to comment on and claim: #2872 (DPoP), #5182 (ID-JAG acceptance),
  #4836 (loopback ports), #352, #2417 and #2504 (step-up). For #5101
  (actor_token/may_act), explain why generic actor processing waits.

After each merge, rebase the remaining branches. Independent branches
collide on SQL migration order, proto field numbers, `apiVersion` (5 in
`08` and `09`) and `config.yaml.dist`.

## upstream/01-replay

**Before opening:** usually submitted as part of `03-clientauth` or
`05-dpop`, because the primitive has no consumer on its own.

---

#### Overview

Adds an atomic, replica-safe replay protection primitive to storage: "record
this key once until it expires; a second record fails". It works on every
storage backend.

#### What this PR does / why we need it

Several OAuth mechanisms need to accept an identifier only once across all
replicas: `jti` of RFC 7523 client assertions, DPoP proofs (RFC 9449 §11.1),
and single-use JWT bearer assertions. This PR adds:

- `storage.ReplayEntry` and `CreateReplayEntry`, where a duplicate gives
  `ErrAlreadyExists`, implemented in memory, SQL (`replay_entry` table and
  migration), ent, etcd and Kubernetes (`replayentries` CRD);
- garbage collection of expired entries; on Kubernetes it reads in pages;
- `server/replay`: profiles with namespace, single-use or reusable,
  retention and clock skew; the `dex_replay_checks_total{namespace,result}`
  metric;
- conformance tests including concurrent creates, and a multi-instance race
  test against real databases.

Consumers follow in separate PRs: private_key_jwt, DPoP and assertion grants.

#### Special notes for your reviewer

- The profiles of the future consumers are defined here so their PRs don't
  touch this package. They can move into each consumer's PR if preferred.
- The etcd conformance watchdog is raised from 10s to 1 minute. Under
  `-race` the suite already takes about 13s.

## upstream/02-audit

**Before opening:** discussion and DEP `audit-events-2026-12-11.md`.

---

#### Overview

Structured audit events and Prometheus metrics for authorization decisions.

#### What this PR does / why we need it

Operators need a reliable record of who obtained which tokens, who was
refused and why, and who changed configuration through the API. Today this
can only be pieced together from debug logs. This PR adds:

- the `server/audit` package: event schema, emitter, and the metrics
  `dex_audit_events_total`, `dex_authorization_decision_duration_seconds`
  and `dex_audit_events_dropped_total`;
- label values that never take caller input; unknown values become `other`;
- bounded values with control characters stripped;
- events for:
  - the token endpoint, one per request including early failures;
  - login, authorization responses and redirected errors;
  - consent approve and deny;
  - device request and approval;
  - logout;
  - gRPC mutations. An interceptor covers them, and the mTLS subject is
    recorded as the actor.

Delivery is synchronous. An event that cannot be written is counted as
dropped and never changes the decision.

#### Special notes for your reviewer

Open questions:

- Should the device_code poll look up its device request so the event names
  the client? Upstream does not authenticate the poll.
- Should the device callback record the client as authenticated?
- Is a digest of the config file an acceptable `policy_revision`?
- Introspection events are left out until introspection authenticates its
  callers (see the protected-introspection PR).

## upstream/03-clientauth

**Before opening:** discussion. No DEP, because the change is standard
mechanics, but explain the breaking changes there. Contains `01-replay`.

---

#### Overview

One shared client authenticator for the token and device authorization
endpoints, plus `private_key_jwt` (RFC 7523, as updated by RFC 10070).

#### What this PR does / why we need it

Client authentication is implemented per endpoint today, and only with
client secrets. This PR adds:

- `server/clientauth`: parses credentials for `none`,
  `client_secret_basic`, `client_secret_post` and `private_key_jwt`.
  - Every failure is a 401 `invalid_client` with a `WWW-Authenticate`
    challenge.
  - Assertion checks follow RFC 10070: the issuer as sole audience, and the
    `typ` rules.
  - Each assertion is consumed once through the replay primitive.
- A key resolver for inline `jwks` and `jwks_uri`:
  - cached, with refetch limits and a maximum staleness;
  - a bound on concurrent fetches;
  - no redirects and no keys from the token.
- `Client.Authentication` (method, keys, algorithms) in every storage
  backend, the gRPC API (`authentication` and `clear_authentication`), and
  config.
- Discovery: `token_endpoint_auth_methods_supported` and
  `token_endpoint_auth_signing_alg_values_supported`.
- RFC 6749 parameter handling at the token endpoint.
- `client_credentials` and ID-JAG issuance require an authenticated
  client.

#### Special notes for your reviewer

**Breaking changes (release-note/breaking-change):**

- A confidential client can no longer authenticate with an empty secret.
- Repeated parameters and ambiguous credentials give 400.
- A malformed Basic header gives 401 instead of 400.
- A missing `grant_type` gives `invalid_request`.
- Basic with an empty password from a public client is still accepted.

Device polling does not yet require client authentication; the device-flow
binding follows in the resources series. Proto fields use the next free
numbers.

## upstream/04-introspection

**Before opening:** discussion and DEP `protected-introspection-2026-12-11.md`.
Contains `01` and `03`.

---

#### Overview

The introspection endpoint answers only authenticated callers that hold an
introspection permission (RFC 7662 §2.1).

#### What this PR does / why we need it

RFC 7662 requires protecting the endpoint so that it cannot be used to scan
tokens. Today anyone can introspect any token. The new behavior:

- Unauthenticated callers and public clients get 401.
- Authenticated callers without the permission get 403.
- A token the caller may not see gets the same `{"active":false}` as an
  unknown one.

The permission is the client policy `authorization.introspection`:
`enabled`, `accessTokenClients` and `refreshTokenClients`. It is stored in
every backend and exposed in the gRPC API; an update without it keeps the
current policy. Discovery advertises the introspection auth methods and
algorithms. Every response carries `Cache-Control: no-store`.

#### Special notes for your reviewer

**Breaking change:** anonymous introspection is removed. The DEP discusses
a transition release that accepts anonymous calls with a deprecation warning.
We can add that if maintainers prefer it.

`examples/config-dev.yaml` lets `example-app` introspect its own tokens so
the example keeps working.

## upstream/05-dpop

**Before opening:** discussion on #2872 and DEP `dpop-2026-12-11.md`.
Contains `01-replay`.

---

#### Overview

RFC 9449 DPoP sender-constrained tokens. Closes #2872.

#### What this PR does / why we need it

- Proof validation, server nonces, and replay protection through the replay
  primitive.
- Binding for authorization_code (including `dpop_jkt`), refresh_token,
  client_credentials, password and token exchange.
  - A refresh token is bound on first use and keeps that key when rotated.
- Bound tokens get `token_type` DPoP and `cnf.jkt`.
- `/userinfo` requires the DPoP scheme for bound tokens; introspection
  reports `cnf`.
- Discovery: `dpop_signing_alg_values_supported`; CORS allows the DPoP
  headers.
- Storage: `dpop_jkt` on auth requests, codes and refresh tokens in every
  backend.
- Config `oauth2.dpop` (on by default).

#### Special notes for your reviewer

Open questions:

- device_code refuses a proof, because upstream mints device tokens at
  approval, before the poll.
- Should DPoP be on by default?
- Nonces are signed only with the signing-key algorithms.
- A confidential client's refresh token is bound on its first DPoP refresh,
  which is stricter than RFC 9449 requires.

Follow-ups: per-client `dpop.required` and resource `requireDPoP`.

## upstream/06-step-up

**Before opening:** discussion that refers to #352, #2417 and #2504, and DEP
`step-up-authentication-2026-12-11.md`.

---

#### Overview

RFC 9470 step-up authentication with verified `acr`, `amr` and `auth_time`.

#### What this PR does / why we need it

- `authenticationContext` maps acr values to evidence:
  - password connectors (credentials);
  - OIDC connectors (upstream `acr`/`amr` mapping);
  - the MFA chain.
- With it configured, `acr_values` and `max_age` become requirements.
  Requests that can't be met get `unmet_authentication_requirements`.
- MFA is prompted again when needed, and sessions are reused only while
  fresh enough.
- The OIDC connector forwards `max_age`, `acr_values` and `prompt=login`,
  and reads the evidence back.
- Claims go into ID tokens, access tokens, ID-JAGs and introspection;
  discovery advertises `acr_values_supported`.
- The context is stored on auth requests, codes and refresh tokens in every
  backend, and a refresh never makes it fresher.

#### Special notes for your reviewer

**Behavior changes:**

- `auth_time` appears only when Dex can vouch for it.
- `id_token_hint` ties every request to the hinted user.
- WebAuthn registration works only while the user has no key.
- `max_age` is validated.

Open questions:

- Should these behavior changes apply only when `authenticationContext` is
  configured?
- One JSON column, or separate columns?

## upstream/07-assertion-trust

**Before opening:** described by the DEP of `14-wag`
(`workload-authorization-grant-2026-12-10.md`). It could also be merged
together with the first consumer. Contains `01` and `03`.

---

#### Overview

Profile-specific trust for JWT bearer assertions: the shared verification
layer for ID-JAG redemption and workload authorization grants.

#### What this PR does / why we need it

`assertionTrust` configures trust entries:

- keyed by the exact issuer;
- with profiles, principal kinds and tenant partitions;
- with an allowlist of asymmetric algorithms;
- with `jwksURI` or inline `jwks`, where `kid`, `alg` and `use` are honored;
- with a maximum lifetime, single use, and identity binding to a connector.
  A connector can be bound by only one issuer and tenant.

Verification parses strictly, checks `typ`, returns stable reason codes,
and turns a key outage into 503 with `Retry-After`. The store is built and
validated at startup. The grants that use it follow in separate PRs.

#### Special notes for your reviewer

- Is it acceptable to land this before a grant uses it?
- Should `Config.Validate()` validate trust entries itself?

## upstream/08-lifecycle

**Before opening:** discussion that refers to #1778 and #3319, and DEP
`authorization-controls-2026-12-11.md`.

---

#### Overview

Authorization controls: operators can disable and revoke authorizations of
a user, a client, or a user at one client.

#### What this PR does / why we need it

Deleting a client or user today leaves issued tokens valid. Controls are
stored in shared storage, so every replica applies them:

- Issuance, refresh (also after the connector refresh), introspection and
  userinfo all check them.
- Tokens issued before a revoke become inactive, after a 1-second settle
  window. Re-enabling revives nothing.
- If controls can't be read, every check fails closed.
- New gRPC calls `UpdateAuthorizationControl` and
  `ListAuthorizationControls`; `apiVersion` is now 5.
- `DeleteClient` revokes the client's tokens and refuses clients defined in
  the config file.

#### Special notes for your reviewer

**Breaking:** the connector ID `client_credentials` is reserved.

Open questions:

- Device flow: a refused callback leaves the device polling until expiry.
- Should the settle window be configurable?
- Do controls need pagination or deletion?
- Should there be a connector-wide control?

## upstream/09-resources (six PRs)

**Before opening:**

- discussion and DEP PR `resource-registry-2026-12-10.md`;
- contains `01`, `03` and `04`;
- one PR per commit, in order.

---

#### Overview

API resources: RFC 8707 resource indicators and RFC 9068 JWT access tokens
for APIs. Six PRs:

1. registry and storage;
2. client credentials;
3. code flow with per-resource consent;
4. refresh tokens;
5. device flow binding;
6. token exchange for resources.

#### What this PR series does / why we need it

Dex issues ID tokens for clients. It has no notion of an API that accepts
access tokens, so it cannot say what a token may do at which API:

- Resources are registered in config, in storage and through gRPC (new
  calls, `apiVersion` 5).
- Clients receive grants per resource.
- Access tokens for a resource are RFC 9068 JWTs, and introspection reports
  them.
- The `resource` parameter is honored throughout the code, refresh, device
  and token-exchange flows, each with its own ceilings. A resource that
  isn't registered is refused with `invalid_target`.

#### Special notes for your reviewer

**Breaking changes:**

- A `resource` parameter that names no registered resource gets
  `invalid_target`.
- The device flow mints tokens at the poll, binds them to the requesting
  client and requires client authentication on every poll.
- `skipApprovalScreen` does not skip approval of API resources.

Open questions (also in the DEP):

- a transition release for protected introspection;
- whether to ignore `resource` while the registry is empty;
- `access_denied` for a denied device approval;
- refusing actor tokens in every token-exchange branch.

## upstream/10-rar

**Before opening:** discussion and DEP `rich-authorization-requests-2026-12-11.md`.
Contains the resources series.

---

#### Overview

RFC 9396 Rich Authorization Requests for API resources.

#### What this PR does / why we need it

- Resources declare `authorizationDetailTypes`; each type narrows one
  scope.
- `authorization_details` is accepted at authorization, code redemption,
  refresh, client credentials and resource token exchange.
  - Details are validated, always shown for approval and never stored as
    consent.
  - Later requests can only narrow them, never widen them.
- Details appear in the token response, the RFC 9068 access token and
  introspection.
- Discovery advertises `authorization_details_types_supported`.

#### Special notes for your reviewer

Open questions:

- The device flow and ID-JAG refuse details.
- The 5-second discovery cache.
- The proto field number `8`.

## upstream/11-cimd

**Before opening:** discussion and DEP PR `cimd-2026-12-10.md`. Contains `01`
and `03`. Upstream may want it split into four PRs: restricted HTTP client,
lookup refactor, resolver, interactive flow.

---

#### Overview

OAuth Client ID Metadata Documents (draft-ietf-oauth-client-id-metadata-document):
clients identified by an https URL.

#### What this PR does / why we need it

MCP clients and similar clients cannot be registered in advance with every
authorization server. With this PR:

- **Resolution:** a shared lookup resolves registered clients first, then
  metadata documents.
- **Fetching:** a restricted HTTP client fetches the documents, with SSRF
  and rebinding protection, size, time and concurrency limits, and caching.
- **Client authentication:** these clients use `none` or `private_key_jwt`.
- **Consent:** consent is bound to the document version that was shown, and
  the redirect URI is checked again.
- **Binding:** issued codes and tokens are bound to the client source.
- **Logout:** honors `post_logout_redirect_uris`.
- **Discovery:** advertises `client_id_metadata_document_supported`.

#### Special notes for your reviewer

**Main question:** an identity mismatch refuses the client but does not
revoke what was already issued. That needs authorization controls
(`08-lifecycle`). Should CIMD ship as experimental until then?

RFC 9207 `iss` is left out, because it is a separate small PR.

## upstream/13-id-jag (three PRs)

**Before opening:** comment on #5182. This extends DEP #4600, and the update
is in the third commit. It contains the resources series plus the
assertion-trust and DPoP commits.

---

#### Overview

Extends the ID-JAG issuer (#4611). The three PRs:

1. per-target issuance policies and refresh tokens as subjects;
2. ID-JAG redemption through the JWT bearer grant (closes #5182);
3. DPoP-bound ID-JAGs and the JWT-DPoP grant.

#### Special notes for your reviewer

**Breaking:** ID tokens are typed `JWT`, and access tokens of legacy-policy
clients are typed `dex-access+jwt`.

Open questions:

- `auth_time` copying without step-up.
- The `assertion` claim in resource tokens issued on an ID-JAG.

## upstream/14-wag

**Before opening:** discussion and DEP PR
`workload-authorization-grant-2026-12-10.md`. It contains the resources
series plus the assertion-trust commit.

---

#### Overview

Clientless redemption of workload authorization grants
(draft-carleton-workload-authz-grant-02) for API resources.

#### What this PR does / why we need it

- WAGs (`typ oauth-wag+jwt`) are redeemed through the JWT bearer grant
  without client credentials.
- They are verified through assertion trust (profile `wag`).
- Workload grants on resources name issuer, tenant, subjects and scopes.
- Each WAG is accepted once; resulting tokens live at most 5 minutes.
- Discovery advertises the profile.

#### Special notes for your reviewer

Open questions:

- `aud_tenant` is refused.
- Client credentials are refused, though the draft allows them as optional.
- The 5-minute cap.
- `jwt-bearer` in the default grant types.
- Advertising before authorization controls land.
- Agents acting for users are future work (RFC 8693 `may_act`, #5101).
