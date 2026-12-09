# Client ID Metadata Document resolver

Tracking: [mayflower/dex#1](https://github.com/mayflower/dex/issues/1) · Implemented in
[mayflower/dex#7](https://github.com/mayflower/dex/issues/7). The interactive flow
and its discovery flag follow in [mayflower/dex#21](https://github.com/mayflower/dex/issues/21).

A client identifier that is an `https` URL can name a JSON document with the
client's metadata ([CIMD draft-03](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03)).
Clients such as MCP clients use it instead of registering with every
authorization server. This change adds the resolver and connects it to Dex's
shared client lookup.

> **Status: internal.** The resolver is wired into client authentication
> only when the server is built with `server.Config.ClientMetadata`. There is
> no configuration file option, the authorization endpoint does not resolve
> metadata clients, and discovery does not advertise
> `client_id_metadata_document_supported`. #21 enables the protocol flow.

## Client lookup

`server/clientlookup` is the shared lookup. Client authentication
(`server/clientauth`, used by the token, device authorization and
introspection endpoints) resolves every client through it:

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

**Grant policy.** The resolver's default policy allows **no** grant type, so
every document fails until a policy names grants. Authorization codes and
refresh tokens are bound to a client ID only: a metadata client allowed to
redeem them could take over the codes and refresh tokens of a deleted
registered client with the same URL. The interactive flow (#21) must bind a
client's provenance to what it issues before it enables `authorization_code`
and `refresh_token` for metadata clients. Tests set that policy explicitly.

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

The resolver reports, and leaves the action to the flow integration (#21):

- `Provenance.Changed` (with `PreviousDigest`) on the resolution that first
  sees a change of `redirect_uris`, grant or response types, `scope`, the
  authentication methods, signing algorithm, `jwks`, `jwks_uri`,
  `client_name` or `logo_uri` (§10.5).
- `clientlookup.ErrIdentityMismatch` when a refreshed document names another
  `client_id` (§4, §6.1: the client's refresh tokens should then be
  invalidated).

## Audit

Token events of a metadata client carry `client.source: "metadata_document"`.
Resolution failures appear as `invalid_client` (terminal) or
`temporarily_unavailable` (transient) with the attempted client ID. The log
line `client metadata rejected` names the reason (`metadata_client_id_mismatch`,
`metadata_disallowed_destination`, …).
