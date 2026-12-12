# Device authorization grant

Dex implements the device authorization grant
([RFC 8628](https://www.rfc-editor.org/rfc/rfc8628.html)) for clients without
a browser: a TV, a CLI or an agent runtime. A device code is bound to the
client that requested it and to what it requested. The user's approval is
redeemed, and the tokens minted, only when that client polls with its own
authentication. The grant can carry an
[RFC 8707](https://www.rfc-editor.org/rfc/rfc8707.html) API resource, with the
same consent and refresh semantics as the authorization code flow
([resources.md](resources.md)).

## Flow

```http
POST /device/code
Content-Type: application/x-www-form-urlencoded

client_id=tv&client_secret=…&scope=orders.read%20offline_access
&resource=https%3A%2F%2Forders.example.com%2Fapi
```

1. **Device authorization** (`/device/code`). The client authenticates
   through the shared client authentication
   ([client-authentication.md](client-authentication.md)): a confidential
   client with its secret or `private_key_jwt`, a public client with its
   `client_id`. With `resource`, the resource policy is applied as at the
   authorization endpoint, for grant type
   `urn:ietf:params:oauth:grant-type:device_code`. Dex stores the device
   request and a device token bound to the client, the client's source, the
   requested scopes and resource, and a PKCE verifier that Dex generated.
   No client credential is stored.
2. **User approval** (`/device`, `/device/auth/verify_code`). The user
   enters the user code. Dex binds the device token to the browser that
   entered it (see [Phishing](#phishing)) and starts an authorization request
   on the user's behalf: the client's ID, the device callback, the requested
   scopes and resource, and an S256 challenge derived from the device
   token's verifier. It carries no client credential. Login is that of the
   authorization code flow. The approval page is always shown: it names the
   client, the resource and its scopes, and warns that a device is being
   authorized. Consent is recorded per client and resource.
3. **Approval recorded** (`/device/callback`). Dex accepts the authorization
   code only from the browser that entered the user code, and only if the
   code was issued for this device code: same client and source, the device
   callback, exactly the requested scopes and resource, and the challenge of
   the device token's verifier. A code from any other authorization request,
   even one with the user code as its `state`, is rejected. The callback
   records the code against the device token and marks it approved. It
   redeems nothing and mints nothing. A callback with `error=access_denied`
   instead of a code marks the device token denied (see
   [Refusal](#refusal)).
4. **Polling** (`POST /token`, `grant_type=urn:ietf:params:oauth:grant-type:device_code`).
   The client authenticates as at the token endpoint (RFC 8628 §3.4). While
   the user has not decided, the poll answers `authorization_pending` or
   `slow_down`. After approval, the poll of the bound client redeems the
   recorded code with the shared code redemption of the `authorization_code`
   grant, and the tokens are issued then.

The device authorization endpoint exists only with its grant: when
`oauth2.grantTypes` does not include
`urn:ietf:params:oauth:grant-type:device_code`, discovery does not advertise
`device_authorization_endpoint`, and `/device/code` answers
`400 unauthorized_client` instead of issuing codes that could never be
redeemed.

### Device authorization errors

`/device/code` reads its parameters from the form-encoded body
(RFC 8628 §3.1); the query string is ignored.

| Request | Result |
| --- | --- |
| Not `POST` | `405 invalid_request`, `Allow: POST` |
| Body that cannot be parsed | `400 invalid_request` |
| `client_secret`, `client_assertion` or `client_assertion_type` in the request URI (RFC 6749 §2.3.1) | `400 invalid_request` |
| Client authentication failed | `401 invalid_client`; with HTTP Basic also `WWW-Authenticate: Basic realm="dex"` (RFC 6749 §5.2) |
| Device code grant not enabled, or not allowed for the client | `400 unauthorized_client` |
| `authorization_details` sent (not supported for the device flow) | `400 invalid_authorization_details` |
| More than one `resource`, a `resource` that is not an absolute URI without a fragment, or one that is unknown or does not grant the client the device flow | `400 invalid_target` |
| With `resource`: no scope, a scope the resource grant does not permit, or identity scopes without `openid` | `400 invalid_scope` |
| Storage failure | `500 server_error` |

The verifier never leaves Dex. It ties the browser-visible authorization code
to the device code, so the code cannot be recorded against another device
code. The `authorization_code` grant refuses every code issued to the device
callback (`invalid_grant`): an approval is redeemed only by the device's
poll, under the device flow's resource and connector policy. Because Dex
supplies the S256 challenge itself, the device flow also works with
`oauth2.pkce.enforce` and whatever `codeChallengeMethodsSupported` offers
clients. The device's own optional PKCE (`code_challenge` at `/device/code`,
`code_verifier` when polling) is checked as before.

## Phishing

RFC 8628 §5.4 describes remote phishing: the owner of a device sends someone
else the user code, or a link that starts the authorization, so that this
person approves the owner's device. Two defenses apply.

- **Browser binding.** `/device/auth/verify_code` sets a random value in a
  cookie named `dex_device_<user code>` (`HttpOnly`, `SameSite=Lax`,
  `Secure` with an `https` issuer, path `<issuer path>/device`, expiring
  with the user code) and stores its SHA-256 in the device token. The
  device callback accepts an approval, or a refusal, only from the browser
  that holds the value. The link the verification endpoint redirects to
  cannot be passed on: opened in another browser, it approves nothing, even
  with a live session and remembered consent. Entering the code again, in
  another tab or another browser, binds the device token to that browser
  instead. The entry is accepted only from Dex's own form, so a page
  elsewhere cannot post an attacker's code from the victim's browser to
  bind it. A request with `Sec-Fetch-Site` passes only when it is
  `same-origin` or `none`. Without `Sec-Fetch-Site`, a request with
  `Origin` passes only when the origin's scheme and host are the issuer's.
  A request with neither header passes: current browsers send at least one
  of them on a cross-site form post. A refused request gets `403`.
- **Confirmation.** A device authorization always shows the approval page,
  regardless of remembered consent and of `skipApprovalScreen`. The page
  names the client, says that a device is being authorized, and asks the
  user to continue only if they started this themselves on a device in
  their possession.

A user who is sent the user code itself and enters it still sees the
confirmation; that case cannot be told apart from a legitimate one.

## User code entry limits

User codes have 8 characters from an alphabet of 20 letters (about 34.5
bits), and `/device/auth/verify_code` is unauthenticated. Failed entries are
limited (RFC 8628 §5.1):

| Limit | Allowance |
| --- | --- |
| Per client address (IPv4 address, IPv6 /64) | 10 invalid codes at once, then one more every 6 seconds |
| Per IPv6 /56 | 40 invalid codes at once, then one more every 1.5 seconds |
| Per IPv6 /48 | 100 invalid codes at once, then one more every 600 ms |
| All clients together | 600 invalid codes at once, then one more every 100 ms |

The client address is the one Dex logs: the real-IP header from a trusted
proxy (`web.clientRemoteIP`), else the connection's address. Behind a proxy
that is not configured as trusted, every user shares the proxy's address and
its allowance: configure `web.clientRemoteIP` there. Every entry takes an
attempt before the code is looked up; a valid code, or an entry that fails
for a storage error, gives it back. Once a limit is reached the endpoint
answers `429` with `Retry-After` and looks up no code, valid or not.

The total limit holds only clients that entered an invalid code recently
(whose own allowance is not full): someone who exhausts it cannot lock out
a user entering their first code. So it does not bound an attacker who
sends each guess from a fresh address: one guess per address passes the
total. Against attackers with many addresses (an IPv4 botnet, many IPv6
/48s), the user code's entropy and its lifetime (`expiry.deviceRequests`)
are the bound.

The limits are kept in memory by each replica: with N replicas behind a load
balancer the effective limits are up to N times higher. They are not
configurable. A limit shared through storage would turn every failed guess
into a storage write.

## Binding

| Poll | Result |
| --- | --- |
| The bound client, authenticated (confidential) or identified (public) | Pending, slow down, or the tokens once approved |
| No `client_id` | `401 invalid_client` |
| Confidential client without its credential, or a wrong one | `401 invalid_client` |
| Another client, with valid credentials | `invalid_grant`; the device code's state is not revealed or changed |
| Same client ID from another source (a [metadata client](client-metadata.md) in place of a registered one, or the other way round, or a confidential metadata client presenting no key) | `invalid_grant` |
| `scope` that differs from the requested scopes (in any order the same set is accepted) | `invalid_scope` |
| `resource` other than the requested one | `invalid_target` |
| Unknown device code | `invalid_grant` |
| Device code expired | `expired_token` |
| Refused at the authorization response (an authorization control) | `access_denied` |
| Tokens already released | `invalid_grant` |

Concurrent polls of an approved device code race on the single-use deletion
of the recorded authorization code: exactly one poll receives the tokens, the
others `invalid_grant`. A reload of the device callback page shows success
again and changes nothing. A callback for a device code that is already
approved with another code, denied or complete is rejected.

`slow_down` (RFC 8628 §3.5) is decided inside the atomic update of the
device token, against the time of the last poll as stored: of concurrent
polls, one is in time and the others are told to slow down. The previous
poll may have been timed by another replica, so a poll up to 2 seconds
before the interval has passed is still in time; larger clock skew between
replicas can cause a spurious `slow_down`.

## Refusal

When the user rejects the approval page, the authorization request Dex
started for the device code ends at the device callback with
`error=access_denied` and the user code as `state` (RFC 6749 §4.1.2.1).
From the browser that entered the user code, the callback marks the device
token denied, and the device's next poll answers `access_denied` (RFC 8628
§3.5) instead of `authorization_pending`. A refusal from any other browser,
for a device code that is already approved or complete, or with another
error code, changes nothing; the device keeps polling until the user enters
the code again or it expires. A refusal by an authorization control ends the
device flow at the authorization response already
([lifecycle.md](lifecycle.md)).

## Checks at release

The tokens are issued under the authorization that is current when the
device polls, not when the user approved:

| Changed between approval and poll | Result |
| --- | --- |
| Client deleted, or its credentials changed | `401 invalid_client` |
| Consent the approval rested on withdrawn (`RevokeConsent`) | `access_denied` |
| Authorization control: principal, client or user–client disabled, or revoked after approval ([lifecycle.md](lifecycle.md)) | the control's error (`invalid_grant`, `unauthorized_client`); the code stays unredeemed and keeps failing |
| Resource policy: resource removed, device-flow grant or scope withdrawn | `invalid_grant` |

"Consent the approval rested on" is decided by configuration: with sessions
enabled the approval page, which a device authorization always shows,
records the user's decision, and every approval rests on it. At release Dex checks that
the user's consent decision for the client (for an API request: for the
client and resource) is still recorded; an `openid`-only request of a
registered client needs none. `RevokeConsent` removes the decision, so a
withdrawal at any point after the approval, also before the browser reaches
the device callback, is enforced. A later approval of the same client
replaces the recorded scopes and is no withdrawal. Without sessions nothing is recorded and
there is nothing to withdraw. The consent key of a Client ID Metadata
Document client includes its document digest
([client-metadata.md](client-metadata.md#consent)).

A refused release leaves the approval unredeemed, so later polls get the same
error; the device stops at the first one, as RFC 8628 §3.5 requires for any
error other than `authorization_pending` and `slow_down`.

## API resources

With `resource`, the tokens are those of a resource authorization through the
code flow ([resources.md](resources.md#interactive-authorization)):

- an RFC 9068 access token for the resource with exactly the approved
  resource scopes;
- an ID token only if `openid` was requested; an API-only request
  (`scope=orders.read`) gets none;
- a resource-bound refresh token if `offline_access` was requested and the
  connector supports refresh. It stores the approved resource and scopes as
  the ceiling of every refresh, and records that it was approved through the
  device flow. Its refreshes are governed by the resource's grant for
  `urn:ietf:params:oauth:grant-type:device_code` rather than
  `authorization_code`: withdrawing the device-flow grant ends them.

The resource's grant for the client must list the device code grant type:

```yaml
resources:
- id: https://orders.example.com/api
  scopes: [orders.read]
  grants:
  - clientID: tv
    grantTypes: ["urn:ietf:params:oauth:grant-type:device_code"]
    scopes: [orders.read]
```

## Upgrading

Device requests and tokens written by earlier versions have no binding and
may hold a client secret (device request) or minted tokens (device token).
They are never released:

| Legacy record | Result |
| --- | --- |
| Pending, entered at `/device` | Shown as invalid; the user is asked for a code again |
| Pending, its callback arrives | Error page |
| Pending, polled | `expired_token` |
| Completed (tokens minted at approval), polled | `expired_token`; the stored tokens are discarded |

The device restarts the flow, as RFC 8628 §3.5 prescribes for
`expired_token`.

**Rolling upgrades.** Mixed old and new replicas are possible only on the
SQL and ent backends; on etcd and Kubernetes, old and new replicas must not
run together ([upgrading.md](upgrading.md)). Where they do run together,
replicas of earlier versions mint tokens at the callback and release them to
any poll with the device code, and replicas of this version refuse device
codes the earlier ones created. Finish the rollout before relying on the
binding; device flows started during it may have to be restarted. Earlier
replicas still read device requests written by this version
(`client_secret` is written empty). A user code entered at a replica that
does not bind the browser cannot be approved at one that checks the
binding: the callback is refused and the user enters the code again.

Legacy records expire with their device code (five minutes
by default) and are removed by garbage collection, which also removes any
client secret an earlier version stored. Clients that polled without
`client_id`, and confidential clients that polled without their client
authentication (both accepted by earlier versions), must send it with every
poll, as RFC 8628 §3.4 requires; otherwise the poll is `401 invalid_client`.

Storage changes: `device_request.resource`, `device_token.binding` (JSON) and
`refresh_token.resource_grant_type`, added by migration with empty defaults.
`device_request.client_secret` is no longer written. The browser binding is
a field of the JSON binding (`browserBinding`) and needs no migration.

## Audit

Every `/device/code` request is a `device_authorization` event. A success
records the authenticated client and the requested resource. A failure
records the OAuth error code as its reason (`invalid_client`,
`unauthorized_client`, `invalid_scope`, `invalid_target`, …), the client if
it authenticated, and otherwise the attempted `client_id`.

Every poll is a `token` event with action
`urn:ietf:params:oauth:grant-type:device_code`. It records the polling
client (`client.id`, `client.authenticated`, `client.method`) and the OAuth
error code as its reason (`authorization_pending`, `slow_down`,
`invalid_grant`, `access_denied`, …). A release records the device code's
resource and the granted scopes. Device codes, user codes, authorization
codes, tokens and client secrets are never logged
([audit.md](audit.md)).
