# Step-up authentication (RFC 9470)

Tracking: [mayflower/dex#17](https://github.com/mayflower/dex/issues/17).

Some operations need more than a valid token: the user must have
authenticated recently, or with a stronger method. With
[RFC 9470](https://www.rfc-editor.org/rfc/rfc9470.html) a resource server
says so in a challenge:

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer error="insufficient_user_authentication",
  error_description="A recent multi-factor authentication is required",
  acr_values="urn:example:acr:mfa", max_age=300
```

The client then sends the user back to Dex with the same `acr_values` and
`max_age` (OIDC Core 3.1.2.1). Dex issues a token only if it can vouch for
both. It authenticates the user again, runs its own MFA, or fails the request
with `unmet_authentication_requirements`. It never issues a token for
requirements it did not meet.

Dex vouches only for what it can verify. It decides the authentication
context, made up of when the user authenticated (`auth_time`), the context
class (`acr`) and the methods (`amr`, RFC 8176), only from explicit
configuration. It does not derive a context from any of the following:

- a reused session for which it has no credential check;
- an upstream login without a verified `auth_time`;
- group names or unverified claims;
- workload assertions, client authentication or DPoP proofs.

## Configuration

```yaml
authenticationContext:
  # The context classes this deployment defines, compared exactly.
  # Requests may ask only for these; discovery advertises them.
  acrValues: [urn:example:acr:pwd, urn:example:acr:mfa, urn:example:acr:hwk]
  connectors:
    # A password connector: Dex checks the credentials itself.
    - connectorID: local
      evidence: credentials
      acr: urn:example:acr:pwd
      amr: [pwd]
    # An OIDC connector: the upstream's verified ID token speaks.
    - connectorID: corp
      evidence: upstream
      upstreamACR:                       # upstream acr -> Dex acr
        - upstream: http://idp.example/acr/key
          acr: urn:example:acr:hwk
      amr: [pwd, otp, hwk]               # upstream amr values passed through
  # Dex's own MFA (TOTP, WebAuthn) completed in the request.
  mfa:
    acr: urn:example:acr:mfa
    chain: [totp]                        # used when the client's MFA chain is empty
```

Validation at startup rejects all of the following:

- a malformed or duplicate value;
- an `acr` that is not one of `acrValues`;
- an upstream mapping on a `credentials` connector, or a static `acr` on an
  `upstream` one;
- an MFA section without configured authenticators, or an MFA chain that
  names an unknown authenticator.

A connector without an entry establishes no `acr` or `amr`. When it is a
password connector, Dex still checked the user's credentials itself, so the
login's time is evidence: tokens state it as `auth_time`. Any other login
without an entry (a callback or SAML connector, an upstream login without a
verified `auth_time`, a Kerberos login) evidences nothing. Its tokens then
carry no `auth_time` at all, except the ID token of a request with `max_age`
(see [Tokens](#tokens)). Meeting a requirement in strict mode still needs an
entry.

### Evidence

| Evidence | Context established | Freshness |
| --- | --- | --- |
| `credentials` (password connectors only: local passwords, LDAP, …) | the entry's `acr` and `amr` | the credentials the user entered in Dex's password form, now; a session reuse counts from when that browser session checked them. A Kerberos (SPNEGO) login is no credential check and establishes nothing; with requirements, Dex shows the password form instead |
| `upstream` (OIDC connectors) | the upstream `acr` mapped through `upstreamACR`, the upstream `amr` filtered by `amr`; an unmapped `acr` establishes none | the verified ID token's `auth_time`. Without one (or with one in the future), Dex cannot say when the user authenticated and establishes nothing at all, not even the `acr`. A malformed `auth_time`, `acr` or `amr` is left out; it does not fail the login |
| Dex MFA | `mfa.acr`; `amr` gains the factor's method (`otp` for TOTP, `pop` for WebAuthn) and `mfa` | the MFA, now |

A factor enrolled during the request proves nothing beyond the first factor.
Once a request shows an enrollment (a TOTP secret not yet confirmed, a
WebAuthn registration), its MFA establishes no context. The next request,
with the enrolled factor, does. WebAuthn registration is first-use only: a
user who has a key cannot register another one through the login flow, so
the first factor alone never adds a key.

When MFA runs only because the client's MFA chain requires it, and the login
already met the request's `acr_values`, the login's `acr` and `auth_time`
stand: a second factor does not make an old login fresh. Otherwise the MFA
is the authentication: `acr` becomes `mfa.acr`, and `auth_time` is now.

A factor counts only for the login it was verified for. An authorization
request accepts one login: a second login on it (another user's password, a
second callback) is refused instead of inheriting the first one's MFA.

## Requests

| Parameter | Meaning |
| --- | --- |
| `max_age` | The authentication may be at most this many seconds old when Dex verifies it. Time the request then spends at Dex (MFA, consent) does not count. A non-negative decimal integer; anything else (`-1`, `+5`, `1e3`) is `invalid_request`. Values above 2147483647 (about 68 years) ask for nothing more and are lowered to it, which every storage backend holds. |
| `acr_values` | Space-separated. The established `acr` must be one of these values. There is no ordering: Dex compares values exactly. |
| `id_token_hint` | The request is for this user (OIDC Core 1.0 §3.1.2.1, errata set 2), with or without requirements, sessions or not. If anyone else is authenticated, by a session or by logging in, the request fails with `login_required`. The hint must be a token Dex signed; it may have expired. Otherwise the request fails with `invalid_request`. |
| `prompt` | `none`: Dex shows no page, neither a login form nor the connector selection; if no session can authenticate the user silently, `login_required`, also with sessions disabled. `login`: Dex does not reuse its session, and forwards `prompt=login` to an upstream OIDC provider (see [Upstream providers](#upstream-providers)). |

### Strict and legacy

Dex applies the requirements strictly in two cases:

- for requests with a `resource` (RFC 8707), which is the RFC 9470 profile;
- for every request once `authenticationContext` is configured.

In strict mode the rules are:

- An `acr_values` value that is not configured cannot be met.
- `max_age` requires evidence.
- A session is reused only when it meets the requirements, possibly with
  MFA.

Without configuration, plain OIDC requests keep Dex's earlier behavior:
`acr_values` is voluntary, and `max_age` is compared with the last login. A
resource request on such a deployment has nothing that could meet a
requirement, so any requirement fails.

### Outcomes

| Situation | Result |
| --- | --- |
| An `acr_values` value that is not configured | `unmet_authentication_requirements` |
| The chosen connector cannot meet the requirements, even with MFA | `unmet_authentication_requirements`, before the login |
| A session that is too old, or that cannot evidence the requirements | the user logs in again; with `prompt=none`, `login_required` |
| A session whose connector cannot meet the requirements, even with MFA | the connector selection instead of that connector, so the user can pick one that can; with `prompt=none`, `login_required` |
| The login meets `max_age` but not `acr_values`, and `mfa.acr` is acceptable | Dex runs MFA (the client's chain, else `defaultMFAChain`, else `mfa.chain`); with `prompt=none`, `login_required` |
| After the login and any MFA, still unmet (stale upstream `auth_time`, unmapped `acr`, no applicable factor, factor enrolled in this request) | `unmet_authentication_requirements` |
| Someone other than the `id_token_hint` user logged in (any request with a hint) | `login_required` |

Errors are returned to the client's redirect URI (OIDC Core 3.1.2.6, OpenID
Connect Unmet Authentication Requirements 1.0), with `state` and `iss`, in
the query or, for response types answered in the fragment, in the fragment.

## Upstream providers

An OIDC connector forwards a request's `max_age` unchanged and its
`prompt=login`, with or without configuration (OIDC Core 1.0 §3.1.2.1).
The upstream then authenticates the user again, or recently enough, instead
of answering from its own session. With offline access the connector's
`promptType` is sent along, except `none`, which cannot be combined with
`login`. For a connector with `upstream` evidence, Dex also forwards the
upstream `acr_values` that map to an acceptable requested value; they
replace the connector's static `acrValues`. Forwarding proves nothing. Dex
checks what the upstream returns.

## Tokens

The established context appears wherever Dex states an authentication:

| Token | `auth_time` | `acr`, `amr` |
| --- | --- | --- |
| ID token (code, implicit, hybrid, refresh) | when evidenced; also, without evidence, for a request with `max_age` | yes |
| Access token (RFC 9068 for a resource, and Dex's own) | when evidenced | yes |
| Introspection (access and refresh tokens) | when evidenced | yes (RFC 9470 §6.2) |
| ID-JAG ([id-jag.md](id-jag.md)) | as in the subject token | yes |

`auth_time` is evidenced by a credential check Dex made (configured or
not), a verified upstream `auth_time`, a session login that the strict
profile accepts, or Dex's MFA with `mfa.acr` configured. A login without
evidence has no `auth_time` in its access tokens, at introspection, or in
its refresh token's stored context, so a resource that checks only
`max_age` never takes an old upstream single sign-on for a fresh
authentication. OIDC Core 1.0 §2
requires an `auth_time` in the ID token when the request had `max_age`.
In strict mode such a request is only met with evidence. On the legacy path
(no `authenticationContext`, no `resource`), `max_age` is compared with the
last login, and the ID token states the time of the Dex login, as Dex
always did. Dex forwards that `max_age` to an upstream OIDC provider.
Resources should not take `auth_time` from ID tokens. Dex itself does not
for ID-JAGs: one issued from an ID token carries its `auth_time` only beside
an `acr` or `amr`, which Dex states only for an evidenced login. A
credential login without an `authenticationContext` entry is evidenced but
has neither, so its ID-JAG states its time only when issued from the refresh
token.

The other flows treat the context as follows:

- **Refresh** reissues the context of the login that granted the token,
  including its `auth_time` when that was evidenced. A refresh is not an
  authentication, so tokens do not become fresher by refreshing. Once
  `max_age` has passed, the resource challenges again. A refreshed ID token
  states no unevidenced `auth_time`, not even when the original did for
  `max_age`: the refresh token stores only evidence.
- **Token exchange and delegation** ([token-exchange.md](token-exchange.md),
  [delegation.md](delegation.md)) keep the subject token's context.
- **ID-JAG issuance** carries the subject's context, from the ID token or
  from the refresh token's stored context.
- **ID-JAG redemption**
  ([id-jag-acceptance.md](id-jag-acceptance.md)) keeps the other IdP's
  `auth_time` but drops its `acr` and `amr`, which are that IdP's values and
  not Dex's.
- **Client credentials, WAG and password grants** carry no `acr` or `amr`.
  Without a user there is no user authentication.

Neither `acr` nor `amr` grants anything at Dex. Resources decide what they
require.

## At the resource

The reference resource in `server/server_stepup_test.go` (`newReportsServer`)
introspects each token. It permits reading reports only when `acr` is
`urn:example:acr:mfa` and `auth_time` is at most 300 seconds old. Otherwise
it returns the challenge shown above. The tests then walk the full RFC 9470
loop:

1. A password login's token is refused.
2. The client re-authorizes with the challenge's `acr_values` and `max_age`.
3. Dex reuses the session and asks for TOTP only.
4. The new token passes.
5. After `max_age`, refreshed tokens are refused again.

A resource should compare `acr` exactly against the values it accepts. It
should check `auth_time` itself, because Dex states the authentication time
but does not know the resource's freshness policy.

## Discovery

With `authenticationContext`, `acr_values_supported` lists `acrValues`, and
`claims_supported` gains `auth_time`, `acr` and `amr`.

## Audit

Login and authorize events record `requested_acr_values` and the
established `acr` ([audit.md](audit.md)). A refused login has reason
`unmet_authentication_requirements`.

## Errors

All are returned to the client's redirect URI ([Outcomes](#outcomes)).

| Error | Cause |
| --- | --- |
| `unmet_authentication_requirements` | an `acr_values` value that is not configured; a connector that cannot meet the requirements, even with MFA; requirements still unmet after the login and any MFA |
| `login_required` | `prompt=none` and no session can meet the requirements silently; someone other than the `id_token_hint` user is authenticated |
| `invalid_request` | a `max_age` that is not a non-negative decimal integer; an `id_token_hint` that Dex did not sign |

## Storage and upgrades

The context is stored with the following objects:

- authorization requests: requirements, established context, evidence age,
  required subject and the enrollment flag;
- authorization codes;
- refresh tokens, which also store `auth_time`.

Every backend stores it: SQL (SQLite, Postgres, MySQL), ent (SQLite,
Postgres, MySQL), etcd, Kubernetes CRDs and memory. The SQL migration adds
nullable columns.

Refresh tokens issued before the upgrade have no stored context. They
reissue no `auth_time` and no `acr`: the user's last login, which Dex used
before, may be a later login and need not be an authentication. A stored
context records whether its `auth_time` is evidence. One written before Dex
recorded that keeps its `acr` and `amr` but reissues no `auth_time`, until
the token is replaced by a new login. A stored context that cannot be read
never claims more than it can vouch for. The SQL, etcd and Kubernetes backends fail the read. With
ent, an authorization request carries a requirement that no login can meet,
and a refresh token reissues neither `auth_time` nor `acr`.

The upgrade notes of all features are in [upgrading.md](upgrading.md).

## Boundaries

- Context classes are opaque, configured strings. Dex defines no levels and
  no ordering, so `mfa` does not satisfy a request for `pwd`.
- Dex does not trust other issuers' `acr` values. They count only through a
  connector's configured mapping, and never through ID-JAG redemption.
- `max_age=0` is met by an authentication during the request: a credential
  check, an upstream `auth_time` within five seconds of the login, or MFA.
- Dex states the context. Enforcing it is the resource's job.
- Dex's MFA enrolls a user's first factor on first use. Whoever holds the
  first factor at that moment chooses the second, so the MFA `acr` is only as
  strong as enrollment. Deployments that rely on it should enroll users
  before they need it.
- An `upstream` connector is only as trustworthy as its connection to the
  upstream. Do not combine it with `insecureSkipVerify`.
- Dex forwards a request's `max_age` and `prompt=login` to every OIDC
  connector, configured or not, even without `acr_values`.
- An ID token's `auth_time` is evidence except on the legacy path with
  `max_age`, where OIDC requires one and Dex states its login time. An
  ID-JAG issued from such an ID token carries that time. Resources and
  other authorization servers that need evidence should use a deployment
  with `authenticationContext` or a `resource` request.
