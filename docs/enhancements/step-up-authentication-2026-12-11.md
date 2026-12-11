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
ID-JAGs and introspection. Independently of the configuration, Dex stops
stating an `auth_time` it cannot vouch for, and `id_token_hint` binds every
request to the hinted user.

The proposal comes with an implementation in one pull request.

[RFC 9470]: https://www.rfc-editor.org/rfc/rfc9470.html

## Context

- [Auth Sessions DEP (DEP 4560)](auth-sessions-2026-02-18.md) introduced
  browser sessions, `prompt`, `max_age` and `id_token_hint`, and lists
  "Step-up authentication for sensitive operations" under its future
  MFA work. Its MFA follow-up (TOTP and WebAuthn in `server/mfa`) is
  upstream. This DEP builds on both: it refines how `max_age` is checked
  against a session, makes `id_token_hint` binding, and lets MFA establish
  an `acr`.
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
  than the authentication that granted it.
- **`id_token_hint` is advisory** unless `prompt=none`: a different user can
  log in and receive tokens for a request that named someone else.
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
- `auth_time` stated only when evidenced, in every mode.
- `acr_values_supported` and the `acr`, `amr` and `auth_time` claims in
  discovery.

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
- each connector is listed once, with `evidence: credentials` (an `acr` from
  `acrValues`, no `upstreamACR`) or `evidence: upstream` (no `acr`; each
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
| `max_age` | non-negative decimal digits; values above 2^31−1 are lowered to it |

Freshness is the authentication's age when Dex verified the evidence:
zero for credentials checked or MFA completed in the request, the
session's age for a session login, the upstream's for an upstream login.
Time the user then spends in Dex (consent, MFA) does not count.

What establishes a context:

| Source | `acr` | `amr` | `auth_time` |
| --- | --- | --- | --- |
| Password form of a `credentials` connector | the connector's `acr` | the connector's `amr` | now |
| Session login through a `credentials` password connector | the connector's `acr` | the connector's `amr` | when this browser session authenticated for the client |
| Login through an `upstream` connector whose verified ID token has `auth_time` | mapped from the upstream `acr`, if mapped | upstream `amr` ∩ allowlist | the upstream `auth_time` (no evidence at all if it lies more than 5 seconds in the future) |
| Dex MFA completed with factors enrolled before this request | `mfa.acr` | previous ∪ factor methods (`otp`, `pop`) ∪ `mfa` | now |
| Anything else (SPNEGO, other callback connectors, an upstream without `auth_time`, a factor enrolled in this request) | none | none | not evidenced |

MFA that a client requires anyway leaves a context that already met the
request's `acr_values` unchanged.

#### Upstream forwarding

For an `upstream` connector, the OIDC connector sends `max_age` and the
upstream values mapped to the requested `acr_values` (replacing its static
`acrValues` for that request). A downstream `prompt=login` becomes
`prompt=login` upstream (combined with the connector's configured prompt
for offline access, except `none`). Dex verifies what comes back;
forwarding alone proves nothing.

#### Tokens, introspection, discovery

```json
{"iss": "https://dex.example.com", "sub": "…", "aud": "app",
 "auth_time": 1799999700, "acr": "urn:example:acr:mfa", "amr": ["pwd", "otp", "mfa"], "…": "…"}
```

- ID tokens and Dex access tokens carry `acr`, `amr` and the evidenced
  `auth_time`.
- A refresh reissues the context of the login that granted the refresh
  token and never makes it fresher.
- ID-JAGs carry `acr` and `amr`, and `auth_time` only beside them.
- Introspection of access and refresh tokens returns `auth_time`, `acr`
  and `amr` (RFC 9470 §6.2).
- Discovery advertises `acr_values_supported` and adds `auth_time`, `acr`
  and `amr` to `claims_supported` when acr values are configured.

#### Without `authenticationContext`

The legacy behavior stays: `acr_values` is voluntary (ignored) and
`max_age` is compared with the session's last login. Two changes apply in
both modes (see [Backward Compatibility](#backward-compatibility-and-upgrade)):
`auth_time` is stated only when evidenced, and `id_token_hint` binds the
request to the hinted user. In addition, an OIDC connector forwards
`max_age` and `prompt=login` upstream.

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
authenticating the user and Dex receiving its ID token.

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

- `request.go`: `parseMaxAge` (decimal digits only, capped at
  `math.MaxInt32`); `acr_values` parsed against the policy when configured;
  `id_token_hint` subject recorded as `AuthContext.RequiredSubject`.
- `authorize.go`, `login.go`: `connectorCapable` before selecting the
  session's connector and before creating the auth request;
  `upstreamRequirements` for the connector.
- `password.go`: SPNEGO is skipped for requests with requirements;
  `finalizeLogin(…, credentialsChecked bool)` marks a password-form check.
- `finalize.go`, `sessionlogin.go`: establish the context; one login per
  authorization request (a second login on the same request is refused,
  since it would inherit the first one's MFA and consent state). With the
  policy configured, a session establishes only a `credentials`
  connector's context aged since `ClientAuthState.AuthenticatedAt`, and is
  not reused if the requirements would be unmet even with MFA.
- `dispatch.go`: the `RequiredSubject` check (`login_required`), then the
  requirement check (`Met`, `NeedsMFA` → MFA, `Unmet` →
  `unmet_authentication_requirements`), before the existing MFA and
  consent steps.
- `response.go`: `verifiedAuthTime` (evidenced only) for all tokens;
  `statedAuthTime` (evidenced, or the login time when `max_age` was
  requested, as OIDC Core §2 requires) for the ID token and the code.

#### MFA (`server/mfa`)

- `chainForClient` falls back to `authenticationContext.mfa.chain` when the
  request asks for the MFA `acr` and the client's chain has nothing for
  the connector.
- `CompleteStep(…, enrolled bool)` and `markValidated` set the MFA context
  only if every factor was proven with a credential enrolled before the
  request, and only for the login the factor was verified for.
- TOTP enrollment and WebAuthn registration mark the request
  `MFAEnrolled`. WebAuthn registration is first-use enrollment only: a
  user who already has a key for the authenticator gets `403`, so someone
  holding only the first factor cannot add a key.

#### Tokens and grants

- `tokens.Authorization` gains `ACR`, `AMR` and `IDTokenAuthTime` (the
  non-evidenced login time an ID token may state); `IDTokenClaims` and
  `IDJAGClaims` gain `acr` and `amr`.
- `grants/authcode.go`: an evidenced code `AuthTime` goes to every token,
  otherwise only to the ID token.
- `grants/refresh.go`: `refreshAuthContext` reissues the stored context;
  the identity's `LastLogin` is no longer used.
- `grants/idjag.go`: passes `acr` and `amr`, and drops `auth_time` without
  them, because an ID token cannot say whether its `auth_time` was
  evidenced.
- `server/oauth2`: error codes `unmet_authentication_requirements` and
  `insufficient_user_authentication`.

#### Storage

New type `storage.AuthContext` (`storage/authcontext.go`): `RequestedACR`,
`ACR`, `AMR`, `Evidenced`, `Age`, `RequiredSubject`, `MFAEnrolled`,
`AuthTime`. `AuthRequest`, `AuthCode` and `RefreshToken` gain an
`AuthContext` field; a code keeps only `Established()` (acr, amr,
evidence), a refresh token also the `AuthTime`.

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

- **`auth_time` is stated only when evidenced** (a credential check Dex
  made, a verified upstream `auth_time` of a configured connector, or
  MFA). This applies without `authenticationContext` too. Logins through
  callback connectors and session logins no longer carry `auth_time` in
  access tokens and introspection; their ID token states the login time
  only when `max_age` asked for it. Refresh no longer derives `auth_time`
  from the identity's last login, and refresh tokens issued before the
  upgrade have no stored context, so their refreshes carry no `auth_time`.
  Clients that read `auth_time` without sending `max_age` must send it.
- **`id_token_hint` binds every request**, not only `prompt=none`: if
  another user authenticates, the request fails with `login_required`.
- **OIDC connector**: `max_age` and `prompt=login` of the downstream
  request are forwarded upstream, also without `authenticationContext`.
  Upstream providers that reject `max_age` would now see it.
- **WebAuthn**: registration is refused for a user who already has a key
  for that authenticator.
- **One login per authorization request**: a second login on the same
  request (for example after navigating back) fails instead of replacing
  the first.
- **`max_age` parsing** accepts only decimal digits (no sign); values above
  2^31−1 are lowered instead of stored as given.
- **With `authenticationContext` configured**, `acr_values` and `max_age`
  are requirements; requests that were silently served may now fail with
  `unmet_authentication_requirements`. This is opt-in.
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
- **No freshness inflation.** A session is evidence only of its own
  authentication time; a refresh never advances `auth_time`; an upstream
  `auth_time` more than 5 seconds in the future yields no evidence.
- **Enrollment is not a second factor.** A factor enrolled in the request
  establishes no MFA `acr`, and WebAuthn keys cannot be added by someone
  holding only the first factor.
- **Identity pinning.** MFA results apply only to the login they were
  verified for, an authorization request takes one login, and
  `id_token_hint` binds the request to its user, so a step-up cannot be
  completed by another account.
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
  upstream forwarding and evidence, discovery, the unconfigured mode,
  `id_token_hint` binding, `prompt=login` upstream, `auth_time` evidence,
  `max_age` parsing, and session connectors that cannot meet requirements.
- `server/mfa`: `TestMarkValidatedAuthContext`,
  `TestWebAuthnRegistrationFirstUseOnly`; `server/authflow`:
  `TestFinalizeLoginOnce`.
- `connector/oidc`: `TestStepUp`, `TestPromptLogin`.
- `server/server_grant_refresh_test.go` (`TestRefreshTokenAuthTime`) and
  the ID-JAG tests for the reissued context.
- Storage conformance `AuthContext` on every backend; `cmd/dex`
  configuration parsing.

### Pull Request Plan

One pull request on top of upstream sessions and MFA:
`server/authctx`, the connector interface and OIDC connector changes, the
authorization flow and MFA changes, tokens, introspection, discovery,
storage with migrations, configuration and `config.yaml.dist`. The
`auth_time` and `id_token_hint` changes could be split into a preceding
pull request if maintainers prefer to review the behavior changes
separately.

### Open Questions

- **Legacy-mode `auth_time`.** Should the evidence rule for `auth_time`
  apply only when `authenticationContext` is configured, or behind a flag
  for one release, to spare clients that read `auth_time` without
  `max_age`?
- **`id_token_hint` binding** follows OIDC Core §3.1.2.1; is enforcing it
  for every request acceptable as a default?
- **Forwarding `max_age` and `prompt=login` upstream without
  configuration**: desired by default, or only for connectors listed in
  `authenticationContext`?
- **Sessions requirement**: should `authenticationContext` require
  `DEX_SESSIONS_ENABLED` explicitly, rather than only through `mfa`?
- **acr ordering**: is exact matching enough, or should a later change let
  operators declare that one value satisfies another?
- **WebAuthn key management**: with registration limited to first use,
  how should users add a second key (an authenticated management flow)?

### Risks and Mitigations

- **Clients relying on `auth_time`** in access tokens or without `max_age`.
  Mitigated by release notes and by OIDC's own rule (send `max_age` to get
  `auth_time`); see the open question on a transition flag.
- **Upstream providers** that dislike `max_age` or `prompt=login`.
  Mitigated by the providers' standard support; an opt-out per connector
  can be added.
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
