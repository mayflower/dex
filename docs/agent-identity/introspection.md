# Protected token introspection

Tracking: [mayflower/dex#1](https://github.com/mayflower/dex/issues/1) · Implemented in
[mayflower/dex#19](https://github.com/mayflower/dex/issues/19).

> **Breaking change.** `/token/introspect` no longer answers anonymous callers.
> Every caller must authenticate as a confidential client **and** hold an explicit
> introspection permission. There is no opt-out and no parallel anonymous route:
> [RFC 7662 §2.1](https://www.rfc-editor.org/rfc/rfc7662.html#section-2.1)
> requires the endpoint to be protected. Follow the upgrade steps below
> **before** deploying this version.

## How a request is decided

1. **Caller authentication.** The caller authenticates with the shared client
   authenticator ([client-authentication.md](client-authentication.md)):
   `client_secret_basic`, `client_secret_post` or `private_key_jwt`.
   Identifying a public client by `client_id` alone is not enough. Missing,
   invalid or malformed credentials return `401 invalid_client` with
   `WWW-Authenticate: Basic realm="dex"`.
2. **Endpoint permission.** The authenticated client must have
   `authorization.introspection.enabled: true`. Otherwise Dex returns
   `403 unauthorized_client`. Authentication alone never grants access.
3. **Token inspection.** Signature, expiry, refresh-token lookup and session
   checks are unchanged. A refresh token is active only if the refresh grant
   would accept it:
   - The user's offline session must still reference it. A token replaced by
     a later authorization for the same client is inactive.
   - If its client ends refresh tokens with the browser session
     (`refreshTokenLifetime: session`), the session it was issued under must
     still be alive.

   A storage failure in any of these checks is `500 server_error`, never
   `active: false`.
4. **Token visibility.** The token's originating client must be listed for the
   token's class:
   - access tokens: `accessTokenClients`
   - refresh tokens: `refreshTokenClients` (a separate permission; access-token
     visibility never implies it)
   - resource-bound access tokens ([resources.md](resources.md)): the token's
     resource must be listed in `accessTokenResources`. Listing the originating
     client does not reveal them.
   - resource-bound refresh tokens: like other refresh tokens,
     `refreshTokenClients` only. `accessTokenResources` never reveals refresh
     tokens. The response adds `resource` and `scope`.

   DPoP-bound tokens ([dpop.md](dpop.md#introspection)) add
   `cnf: {"jkt": "…"}` and report `token_type: DPoP`, access and refresh
   tokens alike.

   Workload tokens ([wag.md](wag.md)) have no `client_id` and add
   `assertion`. Delegated tokens ([delegation.md](delegation.md)) add `act`
   and are active only while their delegations and actors are.

   A caller is **not** implicitly allowed to see its own tokens; list its own
   client ID if it needs that.

A properly authorized caller that queries an unknown, expired, revoked or
**non-visible** token receives the same non-disclosing answer:
`200 {"active":false}`. Every response carries `Cache-Control: no-store`.

| Situation | Response |
| --- | --- |
| No or invalid caller credentials | `401 invalid_client` |
| Public client, `client_id` only | `401 invalid_client` |
| Authenticated, no introspection permission | `403 unauthorized_client` |
| A parameter repeated, such as a second `token` | `400 invalid_request` |
| Authorized, token missing or empty (`token=`) | `400 invalid_request` |
| Authorized, token inactive or not visible | `200 {"active":false}` |
| Authorized and visible | `200` with token metadata |
| Signing keys or other storage unavailable | `500 server_error`, never `active:false` |

Parameters sent without a value count as omitted, and no parameter may be
repeated (RFC 6749 §3.2), so a request carries exactly one token.

Discovery advertises the accepted caller methods as
`introspection_endpoint_auth_methods_supported`.

## Configuration

The policy lives on the **calling** client, next to its other settings. It is
persisted in every storage backend and managed through static configuration or
the gRPC API.

```yaml
staticClients:
  # The application whose tokens are introspected. Nothing changes for it.
  - id: example-app
    secret: example-app-secret
    redirectURIs: ['https://app.example.com/callback']

  # The resource server (API, gateway, MCP server) that calls introspection.
  - id: orders-api
    secret: orders-api-secret
    authorization:
      introspection:
        enabled: true
        accessTokenClients: [example-app]
        # Only if the resource server really needs to inspect refresh tokens:
        # refreshTokenClients: [example-app]
```

Validation rejects empty client IDs, duplicates, the wildcard `*` (list client
IDs explicitly), resource identifiers that are not absolute URIs without a
fragment, and visibility lists on a policy that is not enabled.

With the gRPC API, set `Client.authorization` on `CreateClient`, or
`UpdateClientReq.authorization` to replace the policy;
`UpdateClientReq.clear_authorization` removes it.

## Upgrade steps

These steps are specific to introspection; [upgrading.md](upgrading.md)
collects the behavior changes of all features.

1. **Inventory** every component that calls `/token/introspect` today (API
   gateways, resource servers, sidecars). Each one needs its own confidential
   client. A resource server does **not** need the secret of the client whose
   tokens it inspects.
2. **Provision** a client per caller with a secret and an `authorization.introspection`
   policy that lists the originating clients whose tokens it must see.
3. **Update the callers** to send their credentials (HTTP Basic is the most
   widely supported) with every introspection request.
4. **Deploy** this Dex version. Callers that still call anonymously now get
   `401 invalid_client`; callers without permission get `403`.
5. **Verify** with a token from each originating client that every caller still
   receives `active: true` for the tokens it must see, and `active: false` for
   others.

## Upstream contribution note

For `dexidp/dex` a transition phase (accept anonymous calls for one release
while logging a deprecation warning, then enforce) is likely needed to land this
upstream. This fork enforces immediately, as decided in
[#19](https://github.com/mayflower/dex/issues/19).
