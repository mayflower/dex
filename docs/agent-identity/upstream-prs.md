# Upstream pull request drafts

These are PR descriptions for the `upstream/fix-*` and `upstream/NN-name` branches. They follow the dexidp/dex [pull request template](https://github.com/dexidp/dex/blob/master/.github/PULL_REQUEST_TEMPLATE.md). Each section below the horizontal rule can be pasted as is into the PR. The "Before opening" notes are for us and are not pasted.

Every branch starts from upstream `master`. Each `fix-*` branch is one commit. Feature branches carry their prerequisite commits unchanged, including the fixes they need, so a branch rebases cleanly once its prerequisites are merged. Reviewers are asked to review only the branch's own commits.

Breaking changes live only in the fix branches. A feature branch changes nothing until its new configuration is used. Each DEP is also on its own `upstream/dep-*` branch, for the DEP pull request that precedes the implementation.

## Submission order and process

1. **Security fixes, reported privately first.** `fix-webauthn-registration` and `fix-single-login` fix security bugs present in the released v2.46.1 when sessions are enabled (the `sessions_enabled` feature flag). `fix-client-secret` and `fix-device-poll` are security-relevant as well. Dex's `.github/SECURITY.md` asks for private reports to cncf-dex-maintainers@lists.cncf.io. Report these four there before anything about them is public; their PRs follow the maintainers' advisory process.
   - No public PR, issue, discussion or DEP text describes them before the maintainers agree.
2. **Other fixes**, each its own PR and independent of the others: `fix-token-params`, `fix-token-typ`, `fix-refresh-auth-time`, `fix-id-token-hint`. Candidate fix PRs for flaky upstream tests can go alongside: `TestHandleIntrospect` (timing), `TestTokenIdentityKeysUnavailable` (connector/oidc), and the data race in `server/backchannel` that `TestTerminateSessionNotifiesRelyingParties` hits. Further small fixes not prepared as branches yet: RFC 9207 `iss` in authorization responses, and paging every kind in the Kubernetes garbage collection.
3. **Independent features:**
   - `02-audit`;
   - `05-dpop` (contains `01-replay`);
   - `06-step-up`;
   - `08-lifecycle`.
4. **Client authentication and what builds on it:** `03-clientauth` (contains `01-replay`, `fix-token-params` and `fix-client-secret`; offer `01` alone if maintainers prefer), then `04-introspection`, `07-assertion-trust` and `11-cimd`.
5. **Resources:** `09-resources` as six PRs, one per commit (needs `04` and `fix-device-poll`). Then `10-rar`, `14-wag` (needs `07`) and `13-id-jag` as three PRs (needs `07`, `fix-token-typ` and `05`).

The DEP-first process applies to features, not to fixes:

- For every feature with a DEP, open a discussion (category Ideas) first.
- Rename the DEP file with the discussion or issue number, then submit the DEP from its `upstream/dep-*` branch as its own PR before the implementation PR.
- Issues to comment on and claim: #2872 (DPoP), #5182 (ID-JAG acceptance), #4836 (loopback ports), #352, #2417 and #2504 (step-up). For #5101 (actor_token/may_act), explain why generic actor processing waits.

After each merge, rebase the remaining branches:

- Independent branches collide on SQL migration order, proto field numbers, `apiVersion` (5 in `08` and `09`) and `config.yaml.dist`. `fix-device-poll` and `fix-id-token-hint` both add a SQL migration.
- Feature branches without a fix conflict with it once it is merged: `06` with `fix-refresh-auth-time`, `fix-id-token-hint`, `fix-webauthn-registration` and `fix-single-login`; `02`, `03`, `05` and `08` with `fix-device-poll`; `08` also with `fix-id-token-hint`.

## upstream/fix-client-secret

**Before opening:** security-relevant. Report privately per `.github/SECURITY.md` (cncf-dex-maintainers@lists.cncf.io) first; the PR follows the maintainers' advisory process. One commit on `master`.

---

#### Overview

Confidential clients registered without a secret must authenticate at the token endpoint (RFC 6749 §2.3.1, §3.2.1).

#### What this PR does / why we need it

A client that is not marked public is a confidential client, and RFC 6749 requires it to authenticate at the token endpoint. `AuthenticateClient` compared the presented secret with the registered one in constant time, so a confidential client registered without a secret (a static client without `public: true` and without `secret`) matched an empty or missing `client_secret` and was treated as authenticated.

`AuthenticateClient` now rejects a confidential client without a registered secret with 401 `invalid_client`, the same answer as for a wrong secret. This applies to every token endpoint grant that authenticates the client, to `/device/code` and to the device callback.

Unchanged:

- A public client without a secret is still identified by its `client_id` alone.
- A public client that sends HTTP Basic with an empty password, as `golang.org/x/oauth2` does with `AuthStyleInHeader`, is still accepted.
- Clients created through the gRPC API are unaffected: `CreateClient` already generates a secret for a confidential client.

#### Special notes for your reviewer

**Behavior change (release note):** a client registered without `public: true` and without a secret that sends only its `client_id`, an empty `client_secret` or Basic with an empty password now gets 401 `invalid_client` at `/token` and `/device/code`. Mark such a client public, or give it a secret.

## upstream/fix-token-params

**Before opening:** one commit on `master`. No DEP needed.

---

#### Overview

The token endpoint follows the request syntax of RFC 6749 instead of guessing when a request is malformed.

#### What this PR does / why we need it

- RFC 6749 §3.1 and §3.2: parameters without a value are treated as omitted, and no parameter may appear more than once. Dex read the first value of a repeated parameter and ignored the rest. A repeated parameter is now 400 `invalid_request`; `resource` (RFC 8707 §2) and `audience` (RFC 8693 §2.1) are defined as repeatable and may still repeat. Empty values are dropped before the request is read, so `client_secret=` next to a Basic header counts as omitted.
- RFC 6749 §5.2: a request missing a required parameter is `invalid_request`. A missing or empty `grant_type` now gets `invalid_request` instead of `unsupported_grant_type`.
- RFC 6749 §5.2: a 401 `invalid_client` answer to a request that used the Basic scheme carries `WWW-Authenticate: Basic realm="dex"`. This also applies to `/device/code`, which shares the credential parsing.
- A malformed Basic header (bad base64, no colon, or an improperly percent-encoded `client_id` or `client_secret`) is a failed client authentication: 401 `invalid_client` with the challenge. Before, a header that did not decode was silently ignored in favor of form credentials, and an improperly encoded value was 400 `invalid_request`.

`oauth2.NormalizeParams` implements the first rule so other endpoints can adopt it.

#### Special notes for your reviewer

**Behavior changes (release note):**

- Token requests with a repeated parameter other than `resource` or `audience` get 400 `invalid_request`.
- Token requests without `grant_type` get `invalid_request` instead of `unsupported_grant_type`.
- A malformed Basic header at `/token` or `/device/code` gets 401 `invalid_client` instead of falling back to form credentials or 400 `invalid_request`.
- 401 `invalid_client` responses to requests with a Basic Authorization header carry `WWW-Authenticate: Basic realm="dex"`.

## upstream/fix-device-poll

**Before opening:** security-relevant. Report privately per `.github/SECURITY.md` (cncf-dex-maintainers@lists.cncf.io) first; the PR follows the maintainers' advisory process. One commit on `master`. `09-resources` builds on it.

---

#### Overview

The device flow issues tokens to the polling client at the token endpoint, as RFC 8628 describes, instead of minting them at approval.

#### What this PR does / why we need it

The device callback exchanged the user's authorization code for tokens as soon as the user approved and stored the token response against the device code. The `device_code` grant then returned that response to any request presenting the device code, without authenticating the client or checking that it was the client the code was issued to. The device request also kept a copy of the client secret in storage. RFC 8628 §3.4 and §3.5 have the client that started the flow request the tokens at the token endpoint and the server issue them in that response, and RFC 6749 §3.2.1 requires a confidential client to authenticate whenever it uses the token endpoint.

- `/device/code` binds the device code to the client, the requested scopes and a PKCE verifier that Dex generates and keeps (`storage.DeviceBinding`). No client secret is stored with the device request any more.
- `verify_code` starts the authorization request with that verifier's challenge, using S256 when the configured code challenge methods allow it, else plain, so the device flow also works when PKCE is enforced. The callback accepts only a code issued to that request, for the bound client and exactly the requested scopes, and records it as the approval. It no longer redeems the code.
- The `device_code` grant authenticates the client like `authorization_code`: a confidential client sends its secret, a public client its `client_id`. A poll by another client gets `invalid_grant`. The bound client's poll redeems the approval's code and the tokens are minted then, once; later polls get `invalid_grant`.
- A refusal at the approval screen marks the device code denied, and polling answers `access_denied` (RFC 8628 §3.5) instead of `authorization_pending` until expiry.
- The `authorization_code` grant refuses codes issued to the device callback.

Storage: `device_token` gains a binding (a JSON column in SQL and ent, a field in etcd, Kubernetes and memory). `device_request.client_secret` is no longer written, and the SQL migration clears the stored copies. The device token status may also be `approved` or `access_denied`.

#### Special notes for your reviewer

**Behavior changes (release note):**

- Polling with `grant_type=urn:ietf:params:oauth:grant-type:device_code` requires client authentication: `client_id` for public clients, `client_id` and `client_secret` for confidential ones. Unauthenticated polls get `invalid_client`.
- An unknown or already redeemed device code gets `invalid_grant` instead of `invalid_request`, and a redeemed device code no longer returns the tokens again.
- A refused approval ends polling with `access_denied`.
- Device codes issued before the upgrade have no binding and cannot be approved or redeemed afterwards; the device requests a new code.

## upstream/fix-token-typ

**Before opening:** one commit on `master`. Follows up the fix for #5177 (#5179). `13-id-jag` builds on it.

---

#### Overview

ID tokens are typed `JWT`, and only tokens typed `JWT` are accepted as ID-JAG subject tokens.

#### What this PR does / why we need it

Dex signs ID tokens and access tokens with the same claims and, for most clients, without a `typ` header, so they cannot be told apart by their format. RFC 8725 §3.11 recommends explicit typing against this kind of cross-JWT confusion, and draft-ietf-oauth-identity-assertion-authz-grant-06 §4.3.3 requires the IdP to establish that a subject token is an identity assertion before it issues an ID-JAG.

The fix for #5177 typed the access tokens of clients with an ID-JAG policy `at+jwt`. Two gaps remained: an untyped access token issued before the client got an ID-JAG policy, or before the upgrade, still passes as an ID token until it expires; and `at+jwt` claims the RFC 9068 profile, which these tokens do not follow (no `client_id`, and the client as `aud`). This PR identifies ID tokens positively instead:

- ID tokens are signed with `typ` `JWT` (RFC 7519 §5.1). Access tokens never carry it.
- `VerifyIDToken`, used only for ID-JAG subject tokens, accepts only tokens typed `JWT`, so every access token is refused, whenever it was issued.
- Access tokens of clients with an ID-JAG policy are typed `dex-access+jwt` instead of `at+jwt`, so they are still refused where an ID token is verified without requiring its type (`id_token_hint`).
- UserInfo and introspection accept `dex-access+jwt` as well as `at+jwt`, so access tokens issued before the upgrade keep working until they expire. Types are compared case-insensitively and without an `application/` prefix (RFC 7515 §4.1.9).

#### Special notes for your reviewer

**Behavior changes (release note):**

- Every ID token now carries the JOSE header `typ: JWT`, the value RFC 7519 §5.1 recommends. The authorization and logout endpoints already accepted it in `id_token_hint`.
- ID tokens signed before the upgrade carry no `typ` and are refused as ID-JAG subject tokens; clients get a new one by logging in or refreshing. ID-JAG issuance has not been part of a release yet.
- Access tokens of clients with an ID-JAG policy carry `typ: dex-access+jwt` instead of `at+jwt`. Clients without an ID-JAG policy keep untyped access tokens.

The PR touches `server/server_introspection_test.go`; a failure of `TestHandleIntrospect` is a known timing flake upstream.

## upstream/fix-refresh-auth-time

**Before opening:** one commit on `master`. Mentioned as a related fix in the step-up DEP.

---

#### Overview

Tokens from the refresh grant no longer state the user's latest login as `auth_time` (OpenID Connect Core 1.0 §12.2).

#### What this PR does / why we need it

OpenID Connect Core 1.0 §12.2: if an ID token issued on a refresh contains `auth_time`, it must be the time of the original authentication. With sessions enabled, the refresh grant stated the user identity's `LastLogin` in the ID token and the access token. That is the user's most recent login through the connector anywhere, in another browser or for another client, possibly long after the login that granted the refresh token. A relying party or resource server that checks freshness on refreshed tokens took an old authentication for a recent one.

Dex does not store the original authentication time with the refresh token, so tokens from the refresh grant now state no `auth_time`, as they already do without sessions. Storing the original time would let refreshes state it again; that needs a storage change and is left to a separate proposal.

#### Special notes for your reviewer

**Behavior change (release note):** with sessions enabled, ID and access tokens from the refresh grant no longer carry `auth_time`.

## upstream/fix-id-token-hint

**Before opening:** one commit on `master`. Mentioned as a related fix in the step-up DEP.

---

#### Overview

An authorization request with `id_token_hint` returns tokens only for the hinted user (OpenID Connect Core 1.0 §3.1.2.2).

#### What this PR does / why we need it

OpenID Connect Core 1.0 §3.1.2.2: when a request names the end-user through `id_token_hint`, the authorization server must not reply with tokens for a different user, even if that user has an active session. Dex enforced the hint only against the browser session and failed only under `prompt=none`. A request whose hint named one user was completed by whoever logged in next, so clients that re-authenticate a known user with `id_token_hint` (for example before a sensitive action) could receive tokens for another account.

The validated hint's subject is now stored with the authorization request. Before anything is issued, the authenticated user's subject is compared with it; a mismatch ends the request with `login_required`, whatever the prompt and whether the user logged in or came from a session. The existing early checks stay.

Storage: auth requests gain `id_token_hint_subject`, a text column with an empty default (SQL migration, ent schema), and an optional field on etcd and Kubernetes (the CRD preserves unknown fields).

#### Special notes for your reviewer

**Behavior change (release note):** a request with `id_token_hint` that another user completes now fails with `login_required` instead of returning tokens for that user.

## upstream/fix-webauthn-registration

**Before opening:** security bug in the released v2.46.1 (MFA with sessions behind the `sessions_enabled` feature flag). Report privately per `.github/SECURITY.md` (cncf-dex-maintainers@lists.cncf.io) first; the PR follows the maintainers' advisory process and is opened only when they ask for it. One commit on `master`.

---

#### Overview

WebAuthn registration is limited to first-use enrollment. Security advisory: GHSA-TBD.

#### What this PR does / why we need it

The MFA page offers WebAuthn registration only to users without a security key, but the registration endpoints did not enforce that. `register/begin` and `register/finish` now answer 403 when the user already has a key for the authenticator, and `finish` checks again atomically while storing the credential, so two concurrent ceremonies cannot both add one. A user with a key proves it with the login ceremony.

#### Special notes for your reviewer

**Behavior change (release note):** a user who already has a security key for an authenticator can no longer add another one through the login flow. An administrator can reset the user's MFA through the API, after which the user enrolls a new key.

## upstream/fix-single-login

**Before opening:** security bug in the released v2.46.1 (sessions behind the `sessions_enabled` feature flag). Report privately per `.github/SECURITY.md` (cncf-dex-maintainers@lists.cncf.io) first; the PR follows the maintainers' advisory process and is opened only when they ask for it. One commit on `master`.

---

#### Overview

An authorization request that is already logged in cannot be logged in again as a different user. Security advisory: GHSA-TBD.

#### What this PR does / why we need it

The password form, the connector callback and the session login finalized a login on an authorization request without checking whether the request already had one, so a second login replaced the user while the request kept the state of the first. `finalizeLogin` and the session login now refuse to put a different user or connector on a request that is already logged in, atomically in the storage update and, for `finalizeLogin`, before the user identity is recorded. Logging in again as the same user, as a resubmitted form does, still works and keeps the request's state.

#### Special notes for your reviewer

**Behavior change (release note):** a second login as a different user on the same authorization request (for example after going back to the login form) now fails with "Login error." instead of switching the user; the user starts a new authorization request.

## upstream/01-replay

**Before opening:** usually submitted as part of `03-clientauth` or `05-dpop`, because the primitive has no consumer on its own.

---

#### Overview

Adds an atomic, replica-safe replay protection primitive to storage: "record this key once until it expires; a second record fails". It works on every storage backend.

#### What this PR does / why we need it

Several OAuth mechanisms need to accept an identifier only once across all replicas: `jti` of RFC 7523 client assertions, DPoP proofs (RFC 9449 §11.1), and single-use JWT bearer assertions. A process-local map cannot guarantee that when several replicas share one storage. This PR adds:

- `storage.ReplayEntry` and `CreateReplayEntry`, where a duplicate gives `ErrAlreadyExists`, implemented in memory, SQL (`replay_entry` table and migration), ent, etcd and Kubernetes (`replayentries` CRD);
- garbage collection of expired entries; etcd and Kubernetes read them in pages;
- `server/replay`: `Prepare` (validation, no storage access) and `Consume` (the atomic insert), profiles with namespace, single-use or reusable, retention and clock skew, and the `dex_replay_checks_total{namespace,result}` metric; only a SHA-256 digest is stored;
- conformance tests including concurrent creates, and a multi-instance race test against real databases.

Nothing is wired into a request path. Consumers follow in separate PRs: private_key_jwt, DPoP and assertion grants.

#### Special notes for your reviewer

- The profiles of the future consumers are defined here so their PRs don't touch this package. They can move into each consumer's PR if preferred.
- The etcd conformance watchdog is raised from 10s to 1 minute. Under `-race` the suite already takes about 13s.
- Release note: Kubernetes deployments with `crdHandling: check` must apply `scripts/manifests/crds/replayentries.yaml` before upgrading.

## upstream/02-audit

**Before opening:** discussion and DEP `audit-events-2026-12-11.md` (`upstream/dep-audit`). If `fix-device-poll` is merged first, rebase: the device `approve` event then records the approval, and the poll authenticates the client.

---

#### Overview

Structured audit events and Prometheus metrics for authorization decisions.

#### What this PR does / why we need it

Operators need a reliable record of who obtained which tokens, who was refused and why, and who changed configuration through the API. Today this can only be pieced together from free-form log lines. This PR adds:

- the `server/audit` package: event schema, emitter, and the metrics `dex_audit_events_total`, `dex_authorization_decision_duration_seconds` and `dex_audit_events_dropped_total`;
- label values that never take caller input; unknown values become `other`;
- typed fields only, so tokens, codes, secrets and assertions cannot end up in an event; caller-influenced values are bounded and stripped of control characters;
- events for:
  - the token endpoint, one per request including early failures;
  - login, authorization responses and redirected errors;
  - consent approve and deny;
  - device request and approval;
  - logout;
  - gRPC mutations. An interceptor covers them, and the mTLS subject is recorded as the actor.

Events are log records with the message `audit`, written through the configured logger. Delivery is synchronous and best effort: an event that cannot be written is counted as dropped and never changes the decision.

#### Special notes for your reviewer

Open questions:

- Should the device_code poll event name the client? Upstream does not authenticate the poll today; `fix-device-poll` changes that.
- Should the device callback record the client as authenticated?
- Is a digest of the config file an acceptable `policy_revision`?
- Introspection events are left out until introspection authenticates its callers (see the protected-introspection PR).

## upstream/03-clientauth

**Before opening:** discussion. No DEP, because the change is standard mechanics. Contains `01-replay`, `fix-token-params` and `fix-client-secret`; open it after those two fixes are merged, or ask reviewers to review only the last commit.

---

#### Overview

One shared client authenticator for the token and device authorization endpoints, plus `private_key_jwt` (RFC 7523, as updated by RFC 10070).

#### What this PR does / why we need it

Client authentication is implemented per endpoint today, and only with client secrets. This PR adds:

- `server/clientauth`: parses credentials for `none`, `client_secret_basic`, `client_secret_post` and `private_key_jwt`.
  - As before, the Basic header takes precedence over `client_id` and `client_secret` in the form.
  - A client assertion is never combined with another method: assertion parameters next to a secret, a `client_id` that names another client, or a repeated assertion parameter are 400 `invalid_request` (RFC 6749 §2.3, RFC 7521 §4.2).
  - Every failed authentication is 401 `invalid_client` with the same description; `Challenge` adds `WWW-Authenticate` when the request used Basic.
  - Only a confidential client that proved its secret or key is authenticated; a public client is only identified, even with a matching secret.
- `private_key_jwt` assertions checked as RFC 7523 §3 and RFC 10070 require: asymmetric algorithms only, keys from the client's registration only, the issuer as sole audience, the `typ` rules, and single use through the replay primitive.
- A key resolver for inline `jwks` and `jwksURI`:
  - cached, with refetch limits and a maximum staleness;
  - a bound on concurrent fetches;
  - no redirects and no keys from the token.
- `Client.Authentication` (methods, keys, algorithms) in every storage backend, the gRPC API (`authentication` and `clear_authentication`), and config.
- Discovery: `token_endpoint_auth_methods_supported` and `token_endpoint_auth_signing_alg_values_supported`.
- Grants keep `RequiresClientAuth`. The shared phase records the result in `Request.ClientAuth`, and `client_credentials` and ID-JAG issuance check that the client authenticated. A public client using `client_credentials` still gets 400 `unauthorized_client`.

#### Special notes for your reviewer

**Behavior changes:** none for clients without an authentication policy. The only new interpretation concerns `client_assertion` and `client_assertion_type`, which Dex ignored before. The stricter request syntax and the rule that a confidential client must authenticate come from the two fix PRs this builds on.

`/device/code` uses the shared component; `device_code` polling is unchanged here (see the device-poll fix). Proto fields use the next free numbers.

## upstream/04-introspection

**Before opening:** discussion and DEP `protected-introspection-2026-12-11.md` (`upstream/dep-introspection`). Contains `01`, `fix-token-params`, `fix-client-secret` and `03`.

---

#### Overview

Lets operators protect the introspection endpoint as RFC 7662 §2.1 requires: callers authenticate as a confidential client and hold an introspection permission. Anonymous introspection keeps working by default, deprecated.

#### What this PR does / why we need it

RFC 7662 requires protecting the endpoint so that it cannot be used to scan tokens. Today anyone can introspect any token. With this PR:

- The permission is the client policy `authorization.introspection`: `enabled`, `accessTokenClients` and `refreshTokenClients`. It is stored in every backend and exposed in the gRPC API; an update without it keeps the current policy.
- A caller that authenticates (`client_secret_basic`, `client_secret_post` or `private_key_jwt`, through the shared client authenticator) and holds the permission sees only tokens of the clients it lists. A token it may not see gets the same `{"active":false}` as an unknown one. Its request follows RFC 6749 §3.2 (empty `token` and repeated parameters are 400).
- Every other caller (no credentials, credentials that fail, no permission) depends on `oauth2.introspection.allowAnonymous`:
  - `true`, the default: answered exactly as before, about every token. Dex logs a deprecation warning at startup and counts these requests in `dex_introspection_anonymous_requests_total{reason}` (`no_credentials`, `invalid_credentials`, `no_permission`).
  - `false`: 401 `invalid_client` (with `WWW-Authenticate` when the caller used Basic), or 403 `unauthorized_client` without the permission.
- Discovery advertises `introspection_endpoint_auth_methods_supported` (never `none`) and the signing algorithms. Every response carries `Cache-Control: no-store`.

#### Special notes for your reviewer

**Behavior changes:** none by default. Only a client that an operator gives an introspection permission is restricted to the tokens it lists. `allowAnonymous: false` is the protected mode; a later release can flip the default.

`examples/config-dev.yaml` lets `example-app` introspect its own tokens when it authenticates. A failure of `TestHandleIntrospect` is a known timing flake upstream.

## upstream/05-dpop

**Before opening:** discussion on #2872 and DEP `dpop-2026-12-11.md` (`upstream/dep-dpop`). Contains `01-replay`. Rebase after `fix-device-poll` if that is merged first.

---

#### Overview

RFC 9449 DPoP sender-constrained tokens. Closes #2872.

#### What this PR does / why we need it

- Proof validation, server nonces, and replay protection through the replay primitive.
- Binding for authorization_code (including `dpop_jkt`), refresh_token, client_credentials, password and token exchange.
  - A refresh token is bound on first use and keeps that key when rotated.
- Bound tokens get `token_type` DPoP and `cnf.jkt`.
- `/userinfo` requires the DPoP scheme for bound tokens; introspection reports `cnf`.
- Discovery: `dpop_signing_alg_values_supported`; CORS allows the DPoP headers.
- Storage: `dpop_jkt` on auth requests, codes and refresh tokens in every backend.
- Config `oauth2.dpop` (on by default).

A client that sends no DPoP header gets bearer tokens exactly as before.

#### Special notes for your reviewer

Open questions:

- device_code refuses a proof, because upstream mints device tokens at approval, before the poll. With the device-poll fix, tokens are minted at the poll and could be bound in a follow-up.
- Should DPoP be on by default?
- Nonces are signed only with the signing-key algorithms.
- A confidential client's refresh token is bound on its first DPoP refresh, which is stricter than RFC 9449 requires.

Follow-ups: per-client `dpop.required` and resource `requireDPoP`.

## upstream/06-step-up

**Before opening:** discussion that refers to #352, #2417 and #2504, and DEP `step-up-authentication-2026-12-11.md` (`upstream/dep-step-up`). The related fixes (`fix-refresh-auth-time`, `fix-id-token-hint`, `fix-webauthn-registration`, `fix-single-login`) go first; rebase after them.

---

#### Overview

RFC 9470 step-up authentication with verified `acr`, `amr` and `auth_time`, opt-in through `authenticationContext`.

#### What this PR does / why we need it

- `authenticationContext` maps acr values to evidence:
  - password connectors (credentials);
  - OIDC connectors (upstream `acr`/`amr` mapping);
  - the MFA chain.
- With it configured, `acr_values` and `max_age` become requirements. Requests that can't be met get `unmet_authentication_requirements`.
- MFA is prompted again when needed, and sessions are reused only while fresh enough.
- The OIDC connector forwards `max_age`, `acr_values` and `prompt=login`, and reads the evidence back.
- With it configured, tokens state `auth_time` only when Dex can vouch for it. Claims go into ID tokens, access tokens, ID-JAGs and introspection; discovery advertises `acr_values_supported`.
- The context is stored on auth requests, codes and refresh tokens in every backend, and a refresh never makes it fresher.

#### Special notes for your reviewer

**Behavior changes:** none without `authenticationContext`. `acr_values` stay voluntary, `max_age` is compared with the session's login, and nothing is forwarded upstream.

The defects step-up made visible are fixed in separate PRs: `auth_time` on refresh, `id_token_hint` binding, WebAuthn registration and a second login on one authorization request.

Open questions:

- One JSON column, or separate columns?
- Should `authenticationContext` require sessions explicitly?
- How should users add a second WebAuthn key, now that registration is first-use only?

The PR touches `connector/oidc`; a failure of `TestTokenIdentityKeysUnavailable` is a known flake upstream.

## upstream/07-assertion-trust

**Before opening:** described by the DEP of `14-wag` (`workload-authorization-grant-2026-12-10.md`). It could also be merged together with the first consumer. Contains `01`, `fix-token-params`, `fix-client-secret` and `03`.

---

#### Overview

Profile-specific trust for JWT bearer assertions: the shared verification layer for ID-JAG redemption and workload authorization grants.

#### What this PR does / why we need it

`assertionTrust` configures trust entries:

- keyed by the exact issuer;
- with profiles, principal kinds and tenant partitions;
- with an allowlist of asymmetric algorithms;
- with `jwksURI` or inline `jwks`, where `kid`, `alg` and `use` are honored;
- with a maximum lifetime, single use, and identity binding to a connector. A connector can be bound by only one issuer and tenant.

Verification parses strictly, checks `typ`, returns stable reason codes, and turns a key outage into 503 with `Retry-After`. The store is built and validated at startup. No request path changes; the grants that use it follow in separate PRs.

#### Special notes for your reviewer

- Is it acceptable to land this before a grant uses it?
- Should `Config.Validate()` validate trust entries itself?

## upstream/08-lifecycle

**Before opening:** discussion that refers to #1778 and #3319, and DEP `authorization-controls-2026-12-11.md` (`upstream/dep-authorization-controls`). Rebase after `fix-device-poll` and `fix-id-token-hint` if they are merged first.

---

#### Overview

Authorization controls: operators can disable and revoke authorizations of a user, a client, or a user at one client.

#### What this PR does / why we need it

Deleting a client or user today leaves issued tokens valid. Controls are stored in shared storage, so every replica applies them:

- Targets: a principal (a user, or a client acting for itself through client_credentials, identified with an empty connector ID, so no connector ID is reserved), a client, or a user at one client.
- Issuance, refresh (also after the connector refresh), introspection and userinfo all check them.
- Tokens issued before a revoke become inactive, after a 1-second settle window. Re-enabling revives nothing.
- If controls can't be read, every check fails closed.
- New gRPC calls `UpdateAuthorizationControl` and `ListAuthorizationControls`; `apiVersion` is now 5.
- `DeleteClient` revokes the client's tokens, so a client recreated under the same ID inherits nothing. It refuses clients defined in the config file with `FailedPrecondition`.

#### Special notes for your reviewer

**Behavior changes:** no configuration or connector ID changes. A deployment that creates no control sees the same responses, except that the checks add storage reads and fail closed when storage is unreadable, and that a recreated client no longer inherits the deleted client's credentials.

Open questions:

- Device flow: a callback refused by a control leaves the device polling until expiry. On top of the device-poll fix the check would move to the poll.
- Should the settle window be configurable?
- Do controls need pagination or deletion?
- Should there be a connector-wide control?

## upstream/09-resources (six PRs)

**Before opening:**

- discussion and DEP PR `resource-registry-2026-12-10.md` (`upstream/dep-resources`);
- contains `01`, `fix-token-params`, `fix-client-secret`, `03`, `04` and `fix-device-poll`;
- one PR per commit, in order.

---

#### Overview

API resources: RFC 8707 resource indicators and RFC 9068 JWT access tokens for APIs. Six PRs:

1. registry and storage;
2. client credentials;
3. code flow with per-resource consent;
4. refresh tokens;
5. device flow;
6. token exchange for resources.

#### What this PR series does / why we need it

Dex issues ID tokens for clients. It has no notion of an API that accepts access tokens, so it cannot say what a token may do at which API:

- Resources are registered in config, in storage and through gRPC (new calls, `apiVersion` 5).
- Clients receive grants per resource; registering a resource grants nothing.
- Access tokens for a resource are RFC 9068 JWTs. Introspection reports them to callers whose policy lists the resource in `accessTokenResources`.
- The `resource` parameter is honored throughout the code, refresh, device and token-exchange flows, each with its own ceilings. Consent is recorded per client and resource.

#### Special notes for your reviewer

**Behavior changes:** none while no resource is registered: `resource` is then ignored everywhere, exactly as before. The first registered resource turns indicators on; from then on, an indicator at a grant or endpoint that cannot serve it, or for an unregistered resource, is `invalid_target`. `skipApprovalScreen` does not skip the approval of an API resource; requests without a resource are unchanged.

The device flow's client binding and poll authentication come from the device-poll fix, not from this series.

Open questions (also in the DEP):

- when to flip the `allowAnonymous` default of protected introspection;
- whether to log when `resource` is ignored because no resource is registered;
- refusing actor tokens in resource token exchange until delegation is supported (#5101).

The series touches `connector/oidc` and `server/apiserver/sessions.go`; failures of `TestTokenIdentityKeysUnavailable` or the `server/backchannel` race in `TestTerminateSessionNotifiesRelyingParties` are known upstream flakes.

## upstream/10-rar

**Before opening:** discussion and DEP `rich-authorization-requests-2026-12-11.md` (`upstream/dep-rar`). Contains the resources series.

---

#### Overview

RFC 9396 Rich Authorization Requests for API resources.

#### What this PR does / why we need it

- Resources declare `authorizationDetailTypes`; each type narrows one scope.
- `authorization_details` is accepted at authorization, code redemption, refresh, client credentials and resource token exchange.
  - Details are validated, always shown for approval and never stored as consent.
  - Later requests can only narrow them, never widen them.
- Details appear in the token response, the RFC 9068 access token and introspection.
- Discovery advertises `authorization_details_types_supported`.

#### Special notes for your reviewer

**Behavior changes:** none without registered resources, where `authorization_details` is ignored like `resource`, and none for requests without `authorization_details`.

Open questions:

- The device flow and ID-JAG refuse details.
- The 5-second discovery cache.
- The proto field number `8`.

## upstream/11-cimd

**Before opening:** discussion and DEP PR `cimd-2026-12-10.md` (`upstream/dep-cimd`). Contains `01`, `fix-token-params`, `fix-client-secret` and `03`. Upstream may want it split into four PRs: restricted HTTP client, lookup refactor, resolver, interactive flow.

---

#### Overview

OAuth Client ID Metadata Documents (draft-ietf-oauth-client-id-metadata-document): clients identified by an https URL. Opt-in under `oauth2.clientIDMetadataDocuments`.

#### What this PR does / why we need it

MCP clients and similar clients cannot be registered in advance with every authorization server. With this PR:

- **Resolution:** a shared lookup resolves registered clients first, then metadata documents.
- **Fetching:** a restricted HTTP client fetches the documents, with SSRF and rebinding protection, size, time and concurrency limits, and caching.
- **Client authentication:** these clients use `none` or `private_key_jwt`.
- **Consent:** consent is bound to the document version that was shown, and the redirect URI is checked again.
- **Binding:** issued codes and tokens are bound to the client source.
- **Logout:** honors `post_logout_redirect_uris`.
- **Discovery:** advertises `client_id_metadata_document_supported`.

#### Special notes for your reviewer

**Main question:** an identity mismatch refuses the client but does not revoke what was already issued. That needs authorization controls (`08-lifecycle`). Should CIMD ship as experimental until then?

The RFC 8252 §7.3 loopback port rule now also applies to registered public clients (#4836). It can be split into its own PR. RFC 9207 `iss` is left out, because it is a separate small PR.

## upstream/13-id-jag (three PRs)

**Before opening:** comment on #5182. This extends DEP #4600 (`upstream/dep-id-jag`; the update is also in the third commit). It contains the resources series plus the assertion-trust, `fix-token-typ` and DPoP commits.

---

#### Overview

Extends the ID-JAG issuer (#4611). The three PRs:

1. per-target issuance policies and refresh tokens as subjects;
2. ID-JAG redemption through the JWT bearer grant (closes #5182);
3. DPoP-bound ID-JAGs and the JWT-DPoP grant.

#### Special notes for your reviewer

**Behavior changes:** none for existing configurations. The legacy `idJAGPolicies` form keeps working; with several audiences and `allowedScopes` Dex logs a startup warning pointing to `authorization.idJAG`. Typing ID tokens `JWT` comes from the token-typ fix. Redemption is served and advertised only while an issuer is trusted for ID-JAGs.

Open questions:

- `auth_time` copying without step-up.
- The `assertion` claim in resource tokens issued on an ID-JAG.

The series touches `server/server_introspection_test.go`; a failure of `TestHandleIntrospect` is a known timing flake upstream.

## upstream/14-wag

**Before opening:** discussion and DEP PR `workload-authorization-grant-2026-12-10.md` (`upstream/dep-wag`). It contains the resources series plus the assertion-trust commit.

---

#### Overview

Clientless redemption of workload authorization grants (draft-carleton-workload-authz-grant-02) for API resources.

#### What this PR does / why we need it

- WAGs (`typ oauth-wag+jwt`) are redeemed through the JWT bearer grant without client credentials.
- They are verified through assertion trust (profile `wag`).
- Workload grants on resources name issuer, tenant, subjects and scopes.
- Each WAG is accepted once; resulting tokens live at most 5 minutes.
- Discovery advertises the profile.

#### Special notes for your reviewer

**Behavior changes:** none. Without a trust entry for `wag`, the JWT bearer grant is neither served nor advertised.

Open questions:

- `aud_tenant` is refused.
- Client credentials are refused, though the draft allows them as optional.
- The 5-minute cap.
- `jwt-bearer` in the default grant types.
- Advertising before authorization controls land.
- Agents acting for users are future work (RFC 8693 `may_act`, #5101).
