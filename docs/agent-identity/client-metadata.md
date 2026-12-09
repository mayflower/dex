# Client ID Metadata Documents

Tracking: [mayflower/dex#1](https://github.com/mayflower/dex/issues/1) · Resolver:
[mayflower/dex#7](https://github.com/mayflower/dex/issues/7) · Interactive flow:
[mayflower/dex#21](https://github.com/mayflower/dex/issues/21).

A client identifier that is an `https` URL can name a JSON document with the
client's metadata ([CIMD draft-03](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03)).
Clients such as MCP clients use it instead of registering with every
authorization server. Dex resolves such clients when the operator enables
them, and runs the authorization-code flow with S256 PKCE, API access
([resources](resources.md)), refresh and introspection for them without
storing a client registration.

## Enabling

```yaml
oauth2:
  clientIDMetadataDocuments:
    enabled: true
    # Grants available to metadata clients: authorization_code and
    # refresh_token (the default, both). Nothing else can be enabled:
    # a document never grants client credentials or token exchange.
    grantTypes: ["authorization_code", "refresh_token"]
    # The only clients that may authenticate with private_key_jwt. Every
    # other metadata client must be public (no client authentication,
    # PKCE only). Empty: all metadata clients are public.
    confidentialClients:
      - https://agent.example.com/oauth/client.json
```

Enabled, discovery advertises `client_id_metadata_document_supported: true`.
The S256 PKCE method must be among `oauth2.pkce.codeChallengeMethodsSupported`
(it is by default). API access needs a [resource](resources.md) grant naming
the client's URL as `clientID`, like any other client.

## Client lookup

`server/clientlookup` is the shared lookup. Every endpoint resolves clients
through one instance: the authorization endpoint, consent and MFA, client
authentication (`server/clientauth`, used by the token, device authorization
and introspection endpoints) and introspection of issued tokens:

1. A client registered in Dex (static configuration, storage, gRPC API)
   always wins, also when its ID is an `https` URL. Its configuration applies
   unchanged.
2. Otherwise, if a metadata source is configured and the ID starts with
   `https://`, the resolver fetches and validates the document.
3. Otherwise the client is unknown (`invalid_client`).

Metadata clients are never stored. The resolved client uses Dex's client
model (`ID`, `Name`, `RedirectURIs`, `Public`, `Authentication`) and carries
two extra things the endpoints keep:

- **Provenance**: source `metadata_document`, the fetched URL, fetch and
  expiry time, a digest of the security-relevant properties, and whether the
  document is stale or changed (below).
- **Restrictions**: the effective grant and response types. The token
  endpoint rejects any other grant with `400 unauthorized_client`; the device
  authorization endpoint does the same for `device_code`.

A metadata client gets no privileges from its document: it has no
introspection permission, no resource policy and no connector restriction
beyond the defaults. Operator configuration stays authoritative.

Paths that only registered clients use resolve registered clients only:
`post_logout_redirect_uri` at logout, back-channel logout, SSO sharing
between clients, trusted peers and ID-JAG policies. A metadata client has
none of these.

## Authorization flow

At `/auth` a metadata client is held to the
[MCP authorization profile](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/security-considerations):

| Rule | Failure |
| --- | --- |
| The document resolves | unknown or invalid: `400` page; unavailable: `503` page |
| The document has `redirect_uris` | `400` page |
| `redirect_uri` is one of the document's `redirect_uris`, exactly; a public client may use a registered `http` loopback redirect (`127.0.0.1`, `[::1]`, `localhost`) on any port ([RFC 8252 §7.3](https://www.rfc-editor.org/rfc/rfc8252#section-7.3)) | `400` page |
| Not out-of-band and not Dex's device callback | `400` page |
| `authorization_code` among the resolved grant types | redirect with `unauthorized_client` |
| Every response type among the resolved response types (`code`) | redirect with `unsupported_response_type` |
| PKCE with `code_challenge_method=S256` | redirect with `invalid_request` |
| Scopes and `resource` as for any client ([resources](resources.md)) | redirect with `invalid_scope` / `invalid_target` |

Failures before the client and its callback are verified are shown as a page
and never redirected: an unverified `redirect_uri` is untrusted. The loopback
port exception applies to every public client, registered or not, and only to
the host, path and query registered.

The device flow is not offered to metadata clients: `device_code` is not
among their grants, and their redirects never include the device callback.

### Binding what is issued

Authorization requests, codes and refresh tokens record the source of the
client they were issued to (`client_source`: empty for a registered client,
`metadata_document` for a public metadata client,
`metadata_document:confidential` for a `private_key_jwt` one). A code or
refresh token is redeemed only by a client of the same ID and the same
binding (`invalid_grant` otherwise):

- a client registered later at a metadata client's URL redeems none of its
  grants, and a metadata client never redeems what was issued to a deleted
  registered client with the same URL;
- a confidential metadata client whose document turns it public (dropping
  its keys) redeems nothing issued while it was confidential, and the other
  way round.

The field is stored by every backend and survives refresh rotation. A
refresh token is issued only to a client whose resolved grants include
`refresh_token`, even when it asks for `offline_access`.

### Consent

A metadata client is asked for consent unless the user approved this
client, in this document version, before: `skipApprovalScreen` does not
apply to it, and a request for `openid` alone needs a recorded approval too.
A client whose callback is not `https` (loopback or custom scheme) is asked
every time ([RFC 8252 §8.6](https://www.rfc-editor.org/rfc/rfc8252#section-8.6)):
such a callback does not prove which application receives the response. The page names the client by the **host of its client ID**
and shows the **host the response is sent to**, the resource and the
permissions. The document's `client_name` is shown as a self-declared name,
marked as not verified. `logo_uri` is not displayed (§10.9 asks for prefetch
and validation first).

With sessions enabled, consent is remembered per client and **document
version**: the key is the client ID and a digest of the properties the
consent depends on (`redirect_uris`, grant and response types, `scope`,
authentication methods, `client_name`, `client_uri`, `logo_uri`). A change of
any of them asks again (§10.5); a change of the client's keys does not.
Revoking a client's consent through the API removes every version.

### Issuer identification

Every authorization response carries `iss` (RFC 9207), for registered and
metadata clients, in query and fragment responses and in redirected errors.
Discovery advertises `authorization_response_iss_parameter_supported: true`.

## Identifier rules

Draft-03 §3, compared by simple string comparison and never normalized:

| Rule | Source |
| --- | --- |
| Scheme `https` | §3 |
| Host required; port allowed; no IPv6 zone identifier | §3, local |
| Path required and not `/`; no `.` or `..` segments (also percent-encoded) | §3 |
| No userinfo, no fragment | §3 |
| No query | Local (§3: clients SHOULD NOT use one) |
| At most 2048 characters, printable ASCII only | Local |
| Not equal to Dex's issuer or a reserved identifier | §10.1 |

## Document rules

| Rule | Result | Source |
| --- | --- | --- |
| JSON object, `client_id` equal to the fetched URL | otherwise terminal, `client_id` mismatch reported as `ErrIdentityMismatch` | §4 |
| No `client_secret`, `client_secret_expires_at` | terminal | §4.1 |
| No shared-secret authentication method, no private keys, not both `jwks` and `jwks_uri` | terminal | §4.1, §5 |
| Authentication method: plural list first; singular must be in the plural list; none declared means `none`; `private_key_jwt` preferred and then requires `jwks` or `jwks_uri` | as in [client-authentication.md](client-authentication.md#client-metadata-documents) | §5 |
| `jwks_uri` is `https` | terminal | Local |
| `grant_types` (default `authorization_code`) and `response_types` (default `code`) intersected with the resolver's policy | empty intersection is terminal | §6 |
| `redirect_uris` absolute, without fragment; required when `authorization_code` is allowed | terminal | §4.2, local |

A terminal failure makes the request fail with `401 invalid_client`.

**Grant policy.** The default policy allows `authorization_code` and
`refresh_token`, the grants that are bound to the client's source (above);
`grantTypes` can narrow it. `private_key_jwt` is limited to
`confidentialClients`.

## Fetching

Documents are fetched with `GET`, `Accept: application/json`, a generic
`User-Agent` and nothing else: no cookies, no credentials, no user data
(§11.1). The restricted HTTP client (`pkg/httpclient.NewRestrictedClient`):

- connects only to public unicast addresses. All IPv4 and IPv6
  special-use blocks are refused (RFC 6890 and the IANA registries),
  including IPv4-mapped and IPv4-compatible addresses and the NAT64, 6to4
  and Teredo prefixes that embed IPv4 addresses; IPv6 must be in
  `2000::/3`, and addresses with a zone (`%eth0`) are refused (§10.7);
- resolves a host name once per connection, requires every answer to be
  public, and connects to the address it checked, so DNS rebinding cannot
  redirect the connection;
- uses no proxy, follows no redirects (a `3xx` is a terminal failure, §6)
  and keeps no cookies;
- times out after 5 seconds.

Only `200` with `application/json` or `application/*+json` is accepted. At
most 5 KiB are read (§10.11); a larger document is a terminal failure.

The key URL (`jwks_uri`) of a metadata client is fetched through the same
restricted client (§10.7), using the `private_key_jwt` key cache and
rotation rules of [client-authentication.md](client-authentication.md#key-retrieval-jwksuri).
At most 16 key fetches for metadata clients run at once; beyond that the
keys are unavailable and the assertion fails. Registered clients keep the
unrestricted key client, since operators may use internal key services.

Loopback addresses can be allowed for development (`AllowLoopback`, §10.7.1).
Dex sets it only in tests.

## Caching

| Behaviour | Value | Source |
| --- | --- | --- |
| Valid document cached for `Cache-Control: max-age` | clamped to 1 minute … 24 hours | §6.2 |
| Without `max-age` | 10 minutes | §6.2 |
| `no-store` / `no-cache` | 1 minute (the minimum also limits how often one URL is fetched) | §6.2 |
| `Expires` | ignored | §6.2 |
| Errors, invalid documents | never cached; a terminal failure also drops the cached document | §6.2 |
| Transient failure (network error, timeout, `5xx`, `408`, `429`) with a cached document | the last valid document stays in use, marked stale, for up to 24 hours after it was fetched; a new attempt at most every 30 seconds | §6.1 |
| Transient failure without a usable document | `503 temporarily_unavailable` | §6.1 |
| Concurrent resolutions of one URL | one shared fetch; a caller that disconnects does not cancel it | Local |
| Concurrent fetches | at most 16; a fetch that waits longer than 1 second for a slot fails transiently | Local |
| Cached documents | at most 1024; expired entries are evicted first, then the oldest | Local |
| Internal error during a resolution | fails that resolution (`invalid_client`), never the process | Local |

## Changes and identity mismatch

The resolver reports `Provenance.Changed` (with `PreviousDigest`) on the
resolution that first sees a change of `redirect_uris`, grant or response
types, `scope`, the authentication methods, signing algorithm, `jwks`,
`jwks_uri`, `client_name` or `logo_uri` (§10.5). Whoever controls the client
ID's host controls the client, so Dex applies a changed document as it is:

| Change | Effect |
| --- | --- |
| `redirect_uris` | Applies to new authorization requests. A code is redeemed with the `redirect_uri` it was issued for. Consent is asked again. |
| Keys (`jwks`, `jwks_uri`, rotation) | Transparent: the next assertion is verified against the new keys. Consent stays. |
| Authentication method | Applies to the next token request; outstanding grants stay. |
| Grant or response types | Apply to the next request; a refresh needs `refresh_token` in the current document. |
| `client_name`, `client_uri`, `logo_uri` | Consent is asked again. |
| `client_id` names another client (identity mismatch) | The document is rejected and the client's outstanding grants are **revoked** (§6.1), see below. |

**Identity mismatch.** When any replica fetches a document naming another
`client_id`, it revokes the client through an
[authorization control](lifecycle.md) (`client` scope, reason `client
metadata identity mismatch`), whether or not it saw the valid document
before: replicas share no document cache. The control is in shared storage,
so every replica refuses the client's refresh tokens, codes and access tokens
issued before it, even after the document is valid again; new authorizations
work. A client revoked within the last minute is not written again.

Anyone can host a document that names another client, so a mismatch writes
only for a client that was issued grants: when `/auth` issues the first code
to a metadata client, it records an inert control for it (`client` scope,
reason `grants issued`, neither disabled nor revoking; listed by
`ListAuthorizationControls`). A mismatching document of a client that never
got a code writes nothing. To retire a metadata client's grants by hand, use
`UpdateAuthorizationControl` with its client ID (REVOKE or DISABLE); it has
no registration to delete.

**Outages.** A transient failure revokes nothing: a replica with the
document cached uses it (above); one without fails the request with
`503 temporarily_unavailable` and consumes no code or refresh token;
introspection keeps the client's tokens active. A terminal failure (invalid
document, `4xx`) rejects the client's requests and reports its tokens
inactive at introspection while it lasts. Introspection reports a metadata
client's refresh token active only while the client could redeem it: same
binding, `refresh_token` among its grants.

Introspection resolves the client of an access token through the shared
lookup, so a registered client with an `https` URL as ID that was deleted
could be resolved from a document at that URL. Deleting a client through the
API revokes its tokens with an authorization control first
([lifecycle](lifecycle.md)), which introspection checks; removing a static
client with such an ID from the configuration does not.

## Audit

Authorize, consent and token events of a metadata client carry
`client.source: "metadata_document"`.
Resolution failures appear as `invalid_client` (terminal) or
`temporarily_unavailable` (transient) with the attempted client ID. The log
line `client metadata rejected` names the reason (`metadata_client_id_mismatch`,
`metadata_disallowed_destination`, …).
