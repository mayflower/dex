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
   enters the user code. Dex starts an authorization request on the user's
   behalf: the client's ID, the device callback, the requested scopes and
   resource, and an S256 challenge derived from the device token's verifier.
   It carries no client credential. Login and consent are those of the
   authorization code flow: the approval page names the resource and its
   scopes, and consent is recorded per client and resource.
3. **Approval recorded** (`/device/callback`). Dex accepts the authorization
   code only if it was issued for this device code: same client and source,
   the device callback, exactly the requested scopes and resource, and the
   challenge of the device token's verifier. A code from any other
   authorization request, even one with the user code as its `state`, is
   rejected. The callback records the code against the device token and
   marks it approved. It redeems nothing and mints nothing.
4. **Polling** (`POST /token`, `grant_type=urn:ietf:params:oauth:grant-type:device_code`).
   The client authenticates as at the token endpoint (RFC 8628 §3.4). While
   the user has not decided, the poll answers `authorization_pending` or
   `slow_down`. After approval, the poll of the bound client redeems the
   recorded code with the shared code redemption of the `authorization_code`
   grant, and the tokens are issued then.

The verifier never leaves Dex. It ties the browser-visible authorization code
to the device code, so the code cannot be recorded against another device
code. The `authorization_code` grant refuses every code issued to the device
callback (`invalid_grant`): an approval is redeemed only by the device's
poll, under the device flow's resource and connector policy. Because Dex
supplies the S256 challenge itself, the device flow also works with
`oauth2.pkce.enforce` and whatever `codeChallengeMethodsSupported` offers
clients. The device's own optional PKCE (`code_challenge` at `/device/code`,
`code_verifier` when polling) is checked as before.

## Binding

| Poll | Result |
| --- | --- |
| The bound client, authenticated (confidential) or identified (public) | Pending, slow down, or the tokens once approved |
| No `client_id` | `401 invalid_client` |
| Confidential client without its credential, or a wrong one | `401 invalid_client` |
| Another client, with valid credentials | `invalid_grant`; the device code's state is not revealed or changed |
| Same client ID from another source (a Client ID Metadata Document client in place of a registered one, or the other way round, or a confidential metadata client presenting no key) | `invalid_grant` |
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
enabled the approval page records the user's decision, and every approval
rests on it unless the approval screen is skipped server-wide
(`skipApprovalScreen`) for a registered client. At release Dex checks that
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

**Rolling upgrades.** Replicas of earlier versions mint tokens at the
callback and release them to any poll with the device code, and replicas of
this version refuse device codes the earlier ones created. Finish the
rollout before relying on the binding; device flows started during it may
have to be restarted. Earlier replicas still read device requests written by
this version (`client_secret` is written empty).

A user who rejects the approval page ends the browser flow; the device keeps
receiving `authorization_pending` until its code expires, as in earlier
versions. Legacy records expire with their device code (five minutes
by default) and are removed by garbage collection, which also removes any
client secret an earlier version stored. Clients that polled without
`client_id` (accepted by earlier versions) must send it, as RFC 8628 §3.4
requires.

Storage changes: `device_request.resource`, `device_token.binding` (JSON) and
`refresh_token.resource_grant_type`, added by migration with empty defaults.
`device_request.client_secret` is no longer written.

## Audit

Every poll is a `token` event with action
`urn:ietf:params:oauth:grant-type:device_code`. It records the polling
client (`client.id`, `client.authenticated`, `client.method`) and the OAuth
error code as its reason (`authorization_pending`, `slow_down`,
`invalid_grant`, `access_denied`, …). A release records the device code's
resource and the granted scopes. Device codes, user codes, authorization
codes, tokens and client secrets are never logged
([audit.md](audit.md)).
