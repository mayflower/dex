# Dex Enhancement Proposal (DEP) - 2026-12-11 - Step-Up Authentication with Verified acr, amr and auth_time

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

[RFC 9470] (OAuth 2.0 Step-Up Authentication Challenge Protocol) lets a
resource server refuse a token whose authentication is too old or too weak
with an `insufficient_user_authentication` challenge. The client then
re-authorizes with OpenID Connect `max_age` and `acr_values`, and the
authorization server must either establish an authentication that meets
them or fail. That only works if the authorization server can vouch for
the `auth_time`, `acr` and `amr` it states.

This DEP proposes an `authenticationContext` configuration that lists the
authentication context classes (`acr`) Dex offers and what establishes
them: a password connector whose credentials Dex checked itself, an
upstream OpenID Connect provider's verified ID token (through an explicit
mapping), or Dex's own MFA completed in the request. With it, `max_age` and
`acr_values` become requirements; unmet requirements fail with
`unmet_authentication_requirements`, and Dex re-prompts the second factor
when that is what the request needs. The established context is stored
with codes and refresh tokens and stated in ID tokens, access tokens,
ID-JAGs and introspection, and tokens state an `auth_time` only when Dex can
vouch for it. Without `authenticationContext` nothing changes.

The proposal comes with an implementation in one pull request. Four
defects found along the way do not depend on step-up and are fixed in
separate pull requests (see [Backward Compatibility](#backward-compatibility-and-upgrade)).

[RFC 9470]: https://www.rfc-editor.org/rfc/rfc9470.html

## Context

- [Auth Sessions DEP (DEP 4560)](auth-sessions-2026-02-18.md) introduced
  browser sessions, `prompt`, `max_age` and `id_token_hint`, and lists
  "Step-up authentication for sensitive operations" under its future
  MFA work. Its MFA follow-up (TOTP and WebAuthn in `server/mfa`) is
  upstream. This DEP builds on both: with `authenticationContext`
  configured it checks `max_age` against the session's own authentication
  instead of the user's last login, and lets MFA establish an `acr`.
- [DEP #4600 ID-JAG](id-jag-2026-03-02%234600.md) lists step-up
  authentication as a non-goal and future improvement. This DEP adds the
  verified `acr` and `amr` to ID-JAGs.
- [#352 Two-factor authentication](https://github.com/dexidp/dex/issues/352):
  MFA exists now; this DEP makes it usable for step-up, so a client can ask
  for a second factor when it needs one instead of always.
- [#2417 Add acr_values support for OIDC](https://github.com/dexidp/dex/issues/2417)
  added a static `acrValues` setting to the OIDC connector. This DEP lets a
  downstream request's (mapped) `acr_values` replace it per request, and
  verifies what the upstream returns.
- [#2504 Additional auth request parameters on the OIDC connector](https://github.com/dexidp/dex/issues/2504)
  asks for passing parameters upstream. This DEP covers the standard ones
  step-up needs (`max_age`, `acr_values`, `prompt=login`); arbitrary
  parameters remain out of scope.
- [OpenID Connect Core 1.0] §2 (`auth_time`, `acr`, `amr`), §3.1.2.1
  (`max_age`, `acr_values`, `id_token_hint`),
  [OpenID Connect Unmet Authentication Requirements 1.0]
  (`unmet_authentication_requirements`), [RFC 8176] (`amr` values).

[OpenID Connect Core 1.0]: https://openid.net/specs/openid-connect-core-1_0.html
[OpenID Connect Unmet Authentication Requirements 1.0]: https://openid.net/specs/openid-connect-unmet-authentication-requirements-1_0.html
[RFC 8176]: https://www.rfc-editor.org/rfc/rfc8176.html

## Motivation

### Goals/Pain

Dex today behaves as follows (`upstream/master`):

- **`acr_values` is ignored.** `server/authflow/request.go` does not read
  it. A client asking for a strong authentication gets whatever login
  happened, with no `acr` claim and no error.
- **`max_age` is compared with the last login.** `server/authflow/sessionlogin.go`
  reuses a session if `UserIdentity.LastLogin` is recent enough. That is the
  user's last login anywhere, through any connector, and for a callback
  connector it is the time Dex received a callback, not when the upstream
  authenticated the user. `max_age` is not forwarded upstream, so an
  upstream provider answers from its own session.
- **`auth_time` is stated without evidence.** Tokens carry the login time
  whether Dex checked credentials or merely received a callback. A refresh
  derives `auth_time` from the identity's last login
  (`server/grants/refresh.go`), so a refresh can make a token look fresher
  than the authentication that granted it (fixed separately, see
  [Backward Compatibility](#backward-compatibility-and-upgrade)).
- **`id_token_hint` is advisory** unless `prompt=none`: a different user can
  log in and receive tokens for a request that named someone else (fixed
  separately, see [Backward Compatibility](#backward-compatibility-and-upgrade)).
- **MFA is all or nothing per client.** There is no way for a client to ask
  for a second factor only for a sensitive operation, and no claim tells a
  resource server that MFA happened.

Goals:

- An `authenticationContext` configuration of acr values and the evidence
  that establishes them, validated at startup.
- `acr_values` and `max_age` as requirements when configured, checked
  before login (can any login meet them?), after login and after MFA, with
  `unmet_authentication_requirements` when they cannot be met.
- MFA re-prompt (step-up) when the session's connector login alone does not
  meet the request.
- Forwarding `max_age`, mapped `acr_values` and `prompt=login` to an
  upstream OIDC provider, and verifying what it returns.
- `acr`, `amr` and `auth_time` in ID tokens, Dex access tokens, ID-JAGs
  and introspection, carried unchanged through refresh.
- `auth_time` stated only when evidenced, when `authenticationContext` is
  configured.
- `acr_values_supported` and the `acr`, `amr` and `auth_time` claims in
  discovery.
- No change in behavior without `authenticationContext`.

### Non-goals

- **Issuing the RFC 9470 challenge.** That is the resource server's job;
  Dex is the authorization server. (Dex's own `/userinfo` makes no
  authentication-context decisions.)
- **An ordering of acr values.** Values are opaque strings compared
  exactly; "MFA satisfies password" must be expressed by requesting both.
- **The OIDC `claims` request parameter** (essential `acr` claims).
- **Per-client or per-resource default or minimum acr.**
- **Evidence from other connector types** (SAML, social login connectors).
  Any password connector (local, LDAP and other password connectors) can be
  configured as `credentials` evidence.
- **Arbitrary upstream authorization request parameters** (#2504).

## Proposal

### User Experience

#### Configuration

```yaml
authenticationContext:
  acrValues: [urn:example:acr:pwd, urn:example:acr:mfa]
  connectors:
    # A password connector: Dex checks the credentials itself.
    - connectorID: local
      evidence: credentials
      acr: urn:example:acr:pwd
      amr: [pwd]
    # An OIDC connector: the upstream ID token's verified auth_time, acr and
    # amr are the evidence, its acr mapped to Dex's.
    - connectorID: corp
      evidence: upstream
      upstreamACR:
        - upstream: http://idp.example/acr/mfa
          acr: urn:example:acr:mfa
      amr: [pwd, otp]            # upstream amr values passed through; others are dropped
  # Dex's own MFA in the request; needs mfa.authenticators.
  mfa:
    acr: urn:example:acr:mfa
    chain: [totp]                # used when the client's (or default) MFA chain is empty
```

Validation at startup (`authctx.Config.Validate`):

- acr values are printable, contain no whitespace, are at most 512 bytes
  and unique;
- each connector is listed once, with `evidence: credentials` (an optional
  `acr` from `acrValues`, no `upstreamACR`) or `evidence: upstream` (no `acr`; each
  `upstreamACR` entry maps a unique upstream value to one of `acrValues`);
- `amr` values are printable, at most 64 bytes and unique;
- `mfa.acr` is one of `acrValues`, MFA authenticators are configured (which
  requires `DEX_SESSIONS_ENABLED=true`), and `mfa.chain` names only known
  authenticators.

A connector without an entry establishes no `acr` or `amr`.

#### Step-up flow

```text
Client ──► Resource server ── 401 WWW-Authenticate: Bearer error="insufficient_user_authentication",
                                    acr_values="urn:example:acr:mfa", max_age=300
Client ──► Dex /auth?…&acr_values=urn:example:acr:mfa&max_age=300&id_token_hint=…
Dex:  session reusable? connector login enough? else MFA (TOTP/WebAuthn) ──► code
Client ──► Dex /token ──► tokens with acr=urn:example:acr:mfa, amr=[pwd,otp,mfa], auth_time=now
```

With `authenticationContext` configured:

| Situation | Result |
| --- | --- |
| `acr_values` names a value not in `acrValues` | `unmet_authentication_requirements` (redirected) before anyone logs in |
| The selected connector can never meet the requirements | `unmet_authentication_requirements` before the login |
| The session's connector cannot meet them | the session does not pin the connector; the user picks one that can |
| A session that is fresh enough and establishes an acceptable `acr` | reused, no prompt |
| The login does not meet them, but Dex's MFA would | the user is sent to MFA (the configured step-up chain if the client's chain is empty) |
| … with `prompt=none` | `login_required` |
| Nothing in the request can meet them | `unmet_authentication_requirements` |

Freshness is the authentication's age when Dex verified the evidence:
zero for credentials checked or MFA completed in the request, the
session's age for a session login, the upstream's for an upstream login.
Time the user then spends in Dex (consent, MFA) does not count.

What establishes a context:

| Source | `acr` | `amr` | `auth_time` |
| --- | --- | --- | --- |
| Password form of a `credentials` connector | the connector's `acr` | the connector's `amr` | now |
| Password form of a password connector without an entry | none | none | now |
| Session login through a `credentials` password connector | the connector's `acr` | the connector's `amr` | when this browser session authenticated for the client |
| Login through an `upstream` connector whose verified ID token has `auth_time` | mapped from the upstream `acr`, if mapped | upstream `amr` ∩ allowlist | the upstream `auth_time` (no evidence at all if it lies more than 5 seconds in the future) |
| Dex MFA completed with factors enrolled before this request | `mfa.acr` | previous ∪ factor methods (`otp`, `pop`) ∪ `mfa` | now |
| Anything else (SPNEGO, other callback connectors, an upstream without `auth_time`, a factor enrolled in this request) | none | none | not evidenced |

MFA that a client requires anyway leaves a context that already met the
request's `acr_values` unchanged.

#### Upstream forwarding

With `authenticationContext` configured, the OIDC connector forwards the
downstream request's `max_age`, and a downstream `prompt=login` becomes
`prompt=login` upstream (combined with the connector's configured prompt
for offline access, except `none`). For an `upstream` connector it also
sends the upstream values mapped to the requested `acr_values` (replacing
its static `acrValues` for that request). Dex verifies what comes back;
forwarding alone proves nothing. Without `authenticationContext` nothing
is forwarded.

#### Tokens, introspection, discovery

```json
{"iss": "https://dex.example.com", "sub": "…", "aud": "app",
 "auth_time": 1799999700, "acr": "urn:example:acr:mfa", "amr": ["pwd", "otp", "mfa"], "…": "…"}
```

With `authenticationContext` configured:

- ID tokens and Dex access tokens carry `acr`, `amr` and the evidenced
  `auth_time`.
- A refresh reissues the context of the login that granted the refresh
  token and never makes it fresher.
- ID-JAGs carry the subject token's `acr` and `amr` beside its
  `auth_time`.
- Introspection of access and refresh tokens returns `auth_time`, `acr`
  and `amr` (RFC 9470 §6.2).
- Discovery advertises `acr_values_supported` and adds `auth_time`, `acr`
  and `amr` to `claims_supported` when acr values are configured.

#### Without `authenticationContext`

Nothing changes: `acr_values` is voluntary (ignored), `max_age` is
compared with the user's last login, tokens state the login time as
`auth_time`, a refresh states the user's last login, introspection states
no authentication context, discovery advertises no acr values, SPNEGO
works as before, and nothing is forwarded to upstream providers. No
authentication context is stored.

### Implementation Details/Notes/Constraints

#### `server/authctx`

`authctx.Config` (the configuration above) and `authctx.Policy`, nil when
unconfigured (`Configured()` is then false):

```go
ParseACRValues(raw string) ([]string, error)                // configured values only
Capable(connID string, password, mfa bool, r Requirements) bool
Upstream(connID string, r Requirements) *connector.AuthRequirements
Login(connID string, password bool, ev *connector.AuthEvidence, now time.Time) (storage.AuthContext, time.Time)
SessionLogin(connID string, password bool, authenticatedAt, now time.Time) (storage.AuthContext, bool)
Check(r Requirements, c storage.AuthContext, mfa, mfaDone bool) Outcome // Met, NeedsMFA, Unmet
AfterMFA(c storage.AuthContext, methods []string) storage.AuthContext
```

`UpstreamLatency` (5 seconds) is the allowance between the upstream
authenticating the user and Dex receiving its ID token. `Check` treats a
`max_age` too large for a duration as the largest one.

#### Connector interface (`connector/connector.go`)

- `connector.Scopes.Authentication *AuthRequirements{MaxAge, ACRValues,
  Login}`: requirements a connector forwards upstream.
- `connector.Identity.Authentication *AuthEvidence{AuthTime, ACR, AMR}`:
  what an upstream asserted in a verified artifact.
- The OIDC connector (`connector/oidc/oidc.go`) applies the requirements in
  `LoginURL` and reads `auth_time`, `acr` and `amr` only from the verified
  ID token of a login (not from userinfo or refreshes). Malformed values are
  left out rather than failing the login, which for step-up means no
  evidence.

#### Authorization flow (`server/authflow`)

Every change below applies only with the policy configured; without it
each path behaves as before.

- `request.go`: `acr_values` parsed against the policy (an unknown value
  is `unmet_authentication_requirements`, redirected). `max_age` parsing
  is unchanged.
- `authorize.go`, `login.go`: `connectorCapable` before selecting the
  session's connector and before creating the auth request;
  `upstreamRequirements` for the connector.
- `password.go`: SPNEGO is skipped for requests with requirements;
  `finalizeLogin(…, credentialsChecked bool)` marks a password-form check.
- `finalize.go`, `sessionlogin.go`: establish the context. A session
  establishes only a `credentials` connector's context aged since
  `ClientAuthState.AuthenticatedAt`, and is not reused if the requirements
  would be unmet even with MFA. Without the policy, the session's
  `max_age` check against `UserIdentity.LastLogin` and its login time
  stay.
- `dispatch.go`: for a request with requirements, the requirement check
  (`Met`, `NeedsMFA` → MFA, `Unmet` → `unmet_authentication_requirements`),
  before the existing MFA and consent steps.
- `response.go`: `authTime` for the code and all tokens: the login time
  without the policy, as before; with it, only an evidenced time. A
  request with `max_age` is issued only with evidence, so its ID token
  always states `auth_time` (OIDC Core 1.0 §2).

#### MFA (`server/mfa`)

- `chainForClient` falls back to `authenticationContext.mfa.chain` when the
  request asks for the MFA `acr` and the client's chain has nothing for
  the connector.
- `CompleteStep(…, enrolled bool)` and `markValidated` set the MFA context
  only if an MFA `acr` is configured and every factor was proven with a
  credential enrolled before the request.
- With an MFA `acr` configured, TOTP enrollment and WebAuthn registration
  mark the request `MFAEnrolled`; without one nothing is recorded.

#### Tokens and grants

- `tokens.Authorization` gains `ACR`, `AMR` and `Evidenced` (its
  `AuthTime` is verified evidence); `IDTokenClaims` and `IDJAGClaims` gain
  `acr` and `amr`. `tokens.RefreshContext` is what a refresh token keeps:
  `acr`, `amr`, and the `AuthTime` only if evidenced.
- `grants/authcode.go`: passes the code's `AuthTime` (already limited to
  evidence at issuance when configured), `acr`, `amr` and `Evidenced`.
- `grants/refresh.go`: with the policy configured, `refreshAuthContext`
  reissues the stored context instead of the identity's `LastLogin`;
  without it the refresh is unchanged.
- `grants/idjag.go`: passes the subject token's `acr` and `amr`;
  `auth_time` as before.
- `server/introspection`: `auth_time`, `acr` and `amr` only with the
  policy configured, from the access token's claims or the refresh
  token's stored context.
- `server/oauth2`: error codes `unmet_authentication_requirements` and
  `insufficient_user_authentication`.

#### Storage

New type `storage.AuthContext` (`storage/authcontext.go`): `RequestedACR`,
`ACR`, `AMR`, `Evidenced`, `Age`, `MFAEnrolled`, `AuthTime`. `AuthRequest`,
`AuthCode` and `RefreshToken` gain an `AuthContext` field; a code keeps
only `Established()` (acr, amr, evidence), a refresh token also the
`AuthTime`. Without the policy the context stays empty and is stored as
NULL (or omitted).

| Backend | Change |
| --- | --- |
| SQL | `storage/sql/migrate.go`: `alter table auth_request/auth_code/refresh_token add column auth_context bytea` (JSON, NULL for none) |
| ent | optional bytes field `auth_context` on the three schemas |
| etcd | optional JSON member `auth_context` |
| Kubernetes | optional JSON member `authContext`; the CRDs preserve unknown fields |
| memory | struct field |

A stored value that the ent backend cannot decode becomes a context that
asserts nothing and requires an acr value no configuration defines, so a
requirement is never lost and nothing is vouched for. The conformance
suite gains `AuthContext`.

### Backward Compatibility and Upgrade

- **Without `authenticationContext`** Dex behaves as before (see
  [Without `authenticationContext`](#without-authenticationcontext)).
- **With `authenticationContext` configured** (opt-in), `acr_values` and
  `max_age` are requirements; requests that were silently served may now
  fail with `unmet_authentication_requirements`. Tokens state `auth_time`
  only when evidenced (a credential check Dex made, a verified upstream
  `auth_time` of a configured connector, or MFA): callback logins without
  such evidence and session logins through other connectors carry none.
  Refreshes reissue the stored context; refresh tokens issued before the
  configuration have none, so their refreshes carry no `auth_time`. OIDC
  connectors forward `max_age` and `prompt=login` upstream, and
  introspection states the context.
- **Related fixes.** Four defects that step-up made visible are fixed in
  separate pull requests on the current code, independent of this DEP and
  of each other, each with its own behavior change:
    - *No `auth_time` on refresh* (OIDC Core 1.0 §12.2): with sessions
      enabled, the refresh grant stated the user's latest login anywhere as
      `auth_time`; refreshed tokens now state none.
    - *`id_token_hint` binds the request* (OIDC Core 1.0 §3.1.2.2): tokens
      are issued only for the hinted user; a request another user completes
      fails with `login_required`, whatever the prompt. Auth requests gain
      an `id_token_hint_subject` column (SQL, ent) or optional field (etcd,
      Kubernetes).
    - *WebAuthn registration before the first key only*: the registration
      endpoints answer `403` once the user has a key for the
      authenticator, so someone holding only the first factor cannot add
      one.
    - *One login per authorization request*: a login as a different user
      or through a different connector on an already logged-in request is
      refused instead of inheriting its MFA and consent state; logging in
      again as the same user still works.
- **Migrations** are additive (nullable columns, optional fields).
  Downgrading leaves unused columns behind.
- **Mixed versions**: old replicas ignore requirements and do not store
  contexts; on etcd and Kubernetes an old replica that rewrites an auth
  request or rotates a refresh token drops its context. Configure
  `authenticationContext` only after every replica runs the new version.

### Security Considerations

- **Explicit evidence only.** No `acr` is derived from group names,
  unverified claims, client authentication or the mere use of a
  connector. Upstream `acr` values count only through the configured
  mapping, `amr` values only through the allowlist, and `auth_time` only
  from a verified ID token of a login.
- **Fail closed.** Unknown `acr` values, incapable connectors, unmet
  requirements and unreadable stored contexts fail rather than issue
  weaker tokens. Under `prompt=none` a needed second factor is
  `login_required`.
- **No freshness inflation.** With `authenticationContext` configured, a
  session is evidence only of its own authentication time; a refresh
  never advances `auth_time`; an upstream `auth_time` more than 5 seconds
  in the future yields no evidence.
- **Enrollment is not a second factor.** A factor enrolled in the request
  establishes no MFA `acr`. That someone holding only the first factor
  cannot add a WebAuthn key comes from the WebAuthn registration fix.
- **Identity pinning** comes from the related fixes: an authorization
  request takes one login, so a second login cannot inherit the first
  one's MFA, and `id_token_hint` binds the request to its user, so a
  step-up cannot be completed by another account. This DEP relies on them
  rather than duplicating them.
- **SPNEGO** is not a credential check made now and is skipped for
  requests with requirements.
- **ID-JAG recipients** receive Dex's `acr` and `amr`; they should trust
  them only through their own explicit mapping.

### Testing

- `server/authctx`: configuration validation, `ParseACRValues`, `Capable`,
  `Upstream`, `Login`, `SessionLogin`, `Check` (including unreadable
  requirements) and `AfterMFA`.
- `server/server_stepup_test.go`: the full RFC 9470 loop against a
  reference resource (`TestStepUpResourceChallenge`: password login,
  `insufficient_user_authentication`, re-authorization, TOTP step-up,
  refresh keeps the context), freshness against sessions, rejections,
  upstream forwarding and evidence, discovery, `prompt=login` upstream,
  `auth_time` evidence, `max_age` values too large for a duration, and
  session connectors that cannot meet requirements.
  `TestStepUpUnconfigured` checks that without `authenticationContext`
  nothing changes: the login time as `auth_time`, no `acr` or `amr`, no
  context at introspection, the last login on refresh, `max_age` against
  the last login, nothing forwarded upstream, and no acr values in
  discovery.
- `server/mfa`: `TestMarkValidatedAuthContext`,
  `TestWebAuthnRegistrationMarksEnrollment`.
- `connector/oidc`: `TestStepUp`, `TestPromptLogin`.
- `server/server_grant_refresh_test.go` (`TestRefreshTokenAuthTime`:
  unchanged without configuration, the stored context with it) and the
  ID-JAG tests (`acr` and `amr` passed through, `auth_time` kept).
- Storage conformance `AuthContext` on every backend; `cmd/dex`
  configuration parsing.
- The related fixes bring their own tests: `TestRefreshTokenAuthTime`
  (no `auth_time` on refresh), `TestDispatchIDTokenHintSubject`,
  `TestWebAuthnRegistrationFirstUseOnly`, and `TestFinalizeLoginAnotherUser`
  with `TestTrySessionLogin_AnotherUserLoggedIn`.

### Pull Request Plan

1. **Fixes**, four independent pull requests on the current code, in any
   order (see [Backward Compatibility](#backward-compatibility-and-upgrade)):
   no `auth_time` on refresh; `id_token_hint` binds the request (with its
   storage migration); WebAuthn registration before the first key only;
   one login per authorization request.
2. **Step-up authentication**, one pull request on top of upstream
   sessions and MFA: `server/authctx`, the connector interface and OIDC
   connector changes, the authorization flow and MFA changes, tokens,
   introspection, discovery, storage with migrations, configuration and
   `config.yaml.dist`. It does not need the fixes to build, but its
   identity pinning relies on the `id_token_hint` and single-login fixes.

### Open Questions

- **Sessions requirement**: should `authenticationContext` require
  `DEX_SESSIONS_ENABLED` explicitly, rather than only through `mfa`?
- **acr ordering**: is exact matching enough, or should a later change let
  operators declare that one value satisfies another?
- **WebAuthn key management**: with registration limited to first use by
  the WebAuthn registration fix, how should users add a second key (an
  authenticated management flow)?

### Risks and Mitigations

- **Clients relying on `auth_time`** in access tokens or without `max_age`
  once `authenticationContext` is configured. Mitigated by the opt-in, by
  release notes and by OIDC's own rule (send `max_age` to get
  `auth_time`).
- **Upstream providers** that dislike `max_age` or `prompt=login`, once
  `authenticationContext` is configured. Mitigated by the providers'
  standard support; an opt-out per connector can be added.
- **Misconfiguration** (an `acr` claimed without real assurance). Mitigated
  by startup validation and by requiring explicit evidence per connector.
- **Mixed versions** lose contexts on whole-object backends. Mitigated by
  enabling the configuration only after the upgrade.

### Alternatives

- **Trust upstream `acr` as is.** Upstream vocabularies differ and are
  outside the operator's control; an explicit mapping makes assurance a
  deliberate decision.
- **Derive `acr` from groups or connector names.** Not evidence of how the
  user authenticated.
- **Make `acr_values` a requirement without configuration.** Without
  defined values and evidence, Dex could only fail every request.
- **Use the `claims` parameter (essential `acr`).** Less common in clients
  and resource-server challenges, which use `acr_values` and `max_age`
  (RFC 9470 §4).
- **Do nothing.** Resource servers cannot rely on Dex's `auth_time`, and
  deployments that need step-up must run another authorization server.

## Future Improvements

- Per-client default or minimum acr (`default_acr_values`) and per-resource
  step-up requirements for registered API resources
  ([resource registry DEP](resource-registry-2026-12-10.md)).
- The OIDC `claims` parameter with essential `acr`.
- Evidence from SAML connectors (`AuthnContextClassRef`) and other
  connector types.
- Declared relations between acr values.
- An authenticated WebAuthn key management flow.
- A Go helper for resource servers that emits RFC 9470 challenges.
