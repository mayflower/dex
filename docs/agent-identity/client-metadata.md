# Client ID Metadata Documents

Tracking: [mayflower/dex#1](https://github.com/mayflower/dex/issues/1) · Resolver:
[mayflower/dex#7](https://github.com/mayflower/dex/issues/7) · Interactive flow:
[mayflower/dex#21](https://github.com/mayflower/dex/issues/21).

A client identifier that is an `https` URL can name a JSON document with the
client's metadata ([CIMD draft-03](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03)).
Clients such as MCP clients use it instead of registering with every
authorization server. These docs call a client identified by such a
document URL a **metadata client**. Dex resolves metadata clients when the
operator enables them, and runs the authorization-code flow with S256 PKCE, API access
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
    # Trust policy (below): the client ID URLs that may be used, and the
    # hosts whose client ID URLs may be used. Unset: every https URL.
    allowedClients:
      - https://agent.example.com/oauth/client.json
    allowedDomains: ["*.example.com"]
    # The connectors metadata clients may log users in with. Unset: all.
    allowedConnectors: ["google"]
```

Enabled, discovery advertises `client_id_metadata_document_supported: true`.
The S256 PKCE method must be among `oauth2.pkce.codeChallengeMethodsSupported`
(it is by default). API access needs a [resource](resources.md) grant naming
the client's URL as `clientID`, like any other client.

## Trust policy

Without a trust policy, every `https` URL is a usable client ID: any website
can publish a document and send users through Dex's login, for a plain
OpenID Connect sign-in or to ask for API access it has no grant for. Users
see the consent page, but the login itself is open. CIMD draft-03 §6.4
leaves the decision to the authorization server; other servers restrict it
with domain allowlists or by registering each document URL. Set at least one
of:

- `allowedClients`: exact client ID URLs, compared byte for byte;
- `allowedDomains`: host names (`claude.ai`) or patterns (`*.example.com`,
  every host below `example.com` but not `example.com` itself), compared
  without case against the client ID URL's host. A pattern may not end in a
  public suffix (`*.com`, `*.co.uk`, `*.github.io`, `*.vercel.app`): that
  would admit the sites of every customer of a registry or hosting
  provider. Below a pattern, a host under a deeper public suffix does not
  match: `*.amazonaws.com` admits `agents.amazonaws.com` but not
  `bucket.s3.amazonaws.com`, which belongs to an S3 customer. Write
  internationalized names in punycode (`xn--bcher-kva.de`). A domain entry
  covers the default https port only; a client ID URL with another port
  needs an `allowedClients` entry.

Every `confidentialClients` entry must also pass `allowedClients` or
`allowedDomains`; Dex refuses to start otherwise.

A client ID matching neither is refused like an unknown client
(`metadata_client_not_allowed`), before its document is fetched. The policy
covers the client ID only; the document's redirect URIs are checked as
before ([below](#consent)).

`allowedConnectors` works like a registered client's `allowedConnectors`:
the login page offers only these connectors, and an authorization request
for another one is refused. Use it to keep local accounts or customer
connectors away from clients you do not operate.

Dex logs a warning at startup while CIMD is enabled without
`allowedClients` or `allowedDomains`.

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
back-channel logout, SSO sharing between clients, trusted peers and ID-JAG
policies. A metadata client has none of these. Its
`post_logout_redirect_uris` are honored at logout ([below](#consent)).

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
`refresh_token`, even when it asks for `offline_access`. A public metadata
client's refresh token rotates on every refresh, even when
`expiry.refreshTokens.disableRotation` is set, as the MCP authorization
specification requires. Presenting a replaced refresh token again revokes
the grant ([resources.md](resources.md#rotation-and-reuse)).

### Consent

A metadata client is asked for consent unless the user approved this
client, in this document version, before: `skipApprovalScreen` does not
apply to it, and a request for `openid` alone needs a recorded approval too.
A client whose callback is not `https` (a loopback callback; documents allow
no other) is asked every time
([RFC 8252 §8.6](https://www.rfc-editor.org/rfc/rfc8252#section-8.6)): such
a callback does not prove which application receives the response. The page
names the client by the **host of its client ID** and shows the **host the
response is sent to**, the resource and the permissions. When the callback
is not `https`, the page also shows its scheme (`http`); a loopback callback
(`localhost`, `127.0.0.0/8`, `[::1]`) carries a warning that any program on
the user's device can receive the result (MCP authorization: the redirect
URI's host must be displayed clearly, loopback redirects warned about).
Redirect hosts are always ASCII (see the document rules): an
internationalized host is shown in its `xn--` form, never as Unicode that
could imitate another host. The document's `client_name` is shown as a
self-declared name, marked as not verified. `logo_uri` is not displayed
(§10.9 asks for prefetch and validation first).

If the document cannot be fetched when the consent page is shown and no
cached copy may be used, the page answers `503` with `Retry-After: 30`.

With sessions enabled, consent is remembered per client and **document
version**: the key is the client ID and a digest of the properties the
consent depends on (`redirect_uris`, grant and response types, `scope`,
authentication methods, `client_name`, `client_uri`, `logo_uri`). A change of
any of them asks again (§10.5); a change of the client's keys does not.
Revoking a client's consent through the API removes every version.

The approval form carries the version the page showed (`client_version`).
When the document changed by the time the user approves (a new version, or
another replica with another cached copy), the page is shown again for the
current version, so consent is never recorded for a version the user did
not see. The response then goes only to a redirect URI the current document
still lists; otherwise the approval ends with an error page. A custom theme
must keep the `client_version` field in its approval form: an approval of a
metadata client without it is refused with an error page, and Dex logs
`approval form without client_version`.

The document's `scope` is display and consent data only: it does not limit
the scopes the client may request. The scopes a metadata client receives
are limited by what the user approves and, for API resources, by the
resource grants the operator configured.

**Logout.** `post_logout_redirect_uris` (OpenID Connect RP-Initiated Logout)
are accepted in the document under the same rules as `redirect_uris` and
honored at `/logout` like a registered client's.

### Issuer identification

Every authorization response carries `iss` (RFC 9207), for registered and
metadata clients, in query and fragment responses and in redirected errors.
Discovery advertises `authorization_response_iss_parameter_supported: true`.

## Identifier rules

Draft-03 §3, compared by simple string comparison and never normalized:

| Rule | Source |
| --- | --- |
| Scheme `https` | §3 |
| Host required; port allowed (1–65535, not empty); no IPv6 zone identifier | §3, local |
| Path required and not `/`; no `.` or `..` segments (also percent-encoded) | §3 |
| No userinfo, no fragment | §3 |
| No query | Local (§3: clients SHOULD NOT use one) |
| At most 384 characters (the client ID columns of the MySQL backends), printable ASCII only | Local |
| Not equal to Dex's issuer or the identifier of a server Dex trusts (below) | §10.1 |

**Reserved identifiers** (§10.1). A client ID is refused, before anything is
fetched, when it equals:

- Dex's issuer;
- a [resource](resources.md) identifier. Resources live in storage, so the
  check reads the resource store on every resolution, also for a cached
  document; a storage failure fails the request with `503`;
- the issuer of a [trusted assertion](assertion-trust.md) (`assertionTrust`);
- an ID-JAG audience named in the configuration file (static clients'
  `idJAGPolicy` and `authorization.idJAG` targets). Audiences named only by
  clients created through the API are not reserved: they are not known
  without reading every client.

## Document rules

| Rule | Result | Source |
| --- | --- | --- |
| One JSON object; no member name twice in any object; at most 16 levels deep; nothing after it | terminal (malformed) | §4, local |
| Member names matched exactly: `CLIENT_ID` or `Redirect_URIs` are unknown members and ignored, never read as `client_id` or `redirect_uris` | – | §4 (RFC 8259) |
| `client_id` present, a non-empty string | terminal (malformed, grants untouched) | §4 |
| `client_id` equal to the fetched URL | terminal, reported as `ErrIdentityMismatch` (grants revoked, below) | §4, §6.1 |
| No `client_secret`, `client_secret_expires_at` | terminal | §4.1 |
| No shared-secret authentication method, not both `jwks` and `jwks_uri` | terminal | §4.1, §5 |
| `jwks`, whenever present (also for a client using `none`), holds 1 to 16 valid public asymmetric keys: no private parts, no symmetric (`oct`) keys | terminal | §4.1 |
| Authentication method: plural list first; singular must be in the plural list; none declared means `none`; `private_key_jwt` preferred and then requires `jwks` or `jwks_uri` | as in [client-authentication.md](client-authentication.md#client-metadata-documents) | §5 |
| `jwks_uri` is `https` | terminal | Local |
| `grant_types` (default `authorization_code`) and `response_types` (default `code`) intersected with the resolver's policy | empty intersection is terminal | §6 |
| `redirect_uris` absolute, without fragment; required when `authorization_code` is allowed | terminal | §4.2, local |
| Every redirect URI is `https`, or `http` on a loopback host (`localhost`, `127.0.0.0/8`, `[::1]`); custom schemes (`com.example.app:/cb`), `javascript:`, `data:` and other `http` hosts are refused | terminal | MCP authorization; RFC 8252 §7.3 |
| Redirect hosts are ASCII without percent-encoding and without userinfo; an internationalized host is registered in its A-label (`xn--`) form | terminal | Local (consent display) |

A terminal failure makes the request fail with `401 invalid_client`.

Native applications use a loopback redirect
([RFC 8252 §7.3](https://www.rfc-editor.org/rfc/rfc8252#section-7.3)); the
private-use URI scheme redirects of RFC 8252 §7.1 are not accepted for
metadata clients, as the MCP authorization profile requires. A registered
client may still use them.

**Grant policy.** The default policy allows `authorization_code` and
`refresh_token`, the grants that are bound to the client's source (above);
`grantTypes` can narrow it. `private_key_jwt` is limited to
`confidentialClients`. Which client IDs resolve at all, and through which
connectors, is the [trust policy](#trust-policy).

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
- verifies the server certificate; a certificate that does not verify
  (unknown authority, expired, wrong host) is a terminal failure, like a
  disallowed destination: the document is not served under the client ID's
  authority, so no cached copy stands in for it;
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

| Behavior | Value | Source |
| --- | --- | --- |
| Valid document cached for `Cache-Control: max-age` less the response's `Age` | clamped to 1 minute … 24 hours | §6.2, RFC 9111 §4.2.3 |
| `Cache-Control` | every field line is read; of repeated `max-age` directives the first counts | RFC 9111 §4.2.1 |
| Without `max-age` | 10 minutes | §6.2 |
| `no-store` / `no-cache` | 1 minute (the minimum also limits how often one URL is fetched) | §6.2 |
| `Expires` | ignored | §6.2 |
| Invalid documents | never cached as documents; a terminal failure also drops the cached document | §6.2 |
| Failure without a usable document (terminal, or transient without a cached copy) | remembered for 30 seconds per URL (negative cache, at most 1024 URLs): requests in that time get the same failure without a fetch. A fetch refused for capacity (below) is not remembered | Local |
| Transient failure (network error, timeout, `5xx`, `403`, `408`, `429`) with a cached document | the last valid document stays in use, marked stale, for up to 24 hours after it was fetched; a new attempt at most every 30 seconds | §6.1 |
| Transient failure without a usable document | `503 temporarily_unavailable` | §6.1 |
| Concurrent resolutions of one URL | one shared fetch; a caller that disconnects does not cancel it | Local |
| Concurrent fetches | at most 16; a fetch that waits longer than 1 second for a slot fails transiently | Local |
| Concurrent fetches to one registrable domain (eTLD+1, so `a.example.com` and `b.example.com` count together; an IP address counts alone) | at most 2; one more waits for a slot, within the same 1 second as for a global slot, then fails transiently | Local |
| Cached documents | at most 1024; expired entries are evicted first, then the one used least recently | Local |
| Internal error during a resolution | fails that resolution (`invalid_client`), never the process | Local |

**Status codes.** `200` is the only success. `5xx`, `408` and `429` are
transient, and so is `403`: CDNs and web application firewalls answer
automated clients with it (bot challenges), which says nothing about the
document, and treating it as terminal would drop a working client at once.
Every other status (`3xx`, `401`, `404`, `410`, …) is terminal. The owner
of a client ID retires it with `404` or `410`; a client whose host answers
`403` for good stops working when its cached document is 24 hours old.

**Fetch limits.** Requests naming unknown client IDs make Dex fetch, so the
limits above bound what one party can make it do: a slow host holds at most
two of the 16 fetch slots per registrable domain, a URL that fails is not
fetched again for 30 seconds, and documents in use are not evicted by a
stream of new ones. A party with many registrable domains can still occupy
the fetch slots; new metadata clients then get `503` until slots free up
(at most 5 seconds per fetch), while cached clients keep working.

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
| Authentication method | Applies to the next token request. A change between public and confidential (`none` ↔ `private_key_jwt`) changes the binding: outstanding codes and refresh tokens are no longer redeemed (see [Binding what is issued](#binding-what-is-issued)). Another change within one kind keeps them. |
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

The revocation retires what was issued **before** it. A replica that still
holds the valid document in its cache (up to `maxTTL`) keeps serving the
client until its copy expires or it sees the mismatch itself, and grants it
issues in that time are not retired by the earlier revocation; nor are
grants issued within a minute after a revocation, when a further mismatch
writes nothing. To stop a client at once on every replica, `DISABLE` it
with `UpdateAuthorizationControl`.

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
document, a `4xx` other than `403`, `408` and `429`, an untrusted
certificate) rejects the client's requests and reports its tokens
inactive at introspection while it lasts. A document without `client_id`
is malformed, not a mismatch: it fails the client like any invalid
document and revokes nothing. Introspection reports a metadata
client's refresh token active only while the client could redeem it: same
binding, `refresh_token` among its grants.

Introspection resolves the client of an access token through the shared
lookup, so a registered client with an `https` URL as ID that was deleted
could be resolved from a document at that URL. Deleting a client through the
API revokes its tokens with an authorization control first
([lifecycle](lifecycle.md)), which introspection checks; removing a static
client with such an ID from the configuration does not.

## Errors

| Error | Cause |
| --- | --- |
| `401 invalid_client` | the client is unknown, or its document fails terminally (rejection reasons below) |
| `503 temporarily_unavailable` | the document failed transiently and no cached copy may be used; at `/auth` and consent a `503` page |
| `400 unauthorized_client` | the grant type is not among the resolved grants (token endpoint, and `device_code` at the device authorization endpoint); at `/auth` a redirect when `authorization_code` is not among them |
| `unsupported_response_type` | a response type is not among the resolved response types (redirect) |
| `invalid_request` | no PKCE with `code_challenge_method=S256` (redirect) |
| `invalid_grant` | a code or refresh token issued to a client of another source or binding |
| `400` page | an invalid client ID, missing or unmatched `redirect_uri`, out-of-band or device callback redirect at `/auth` |

## Audit

Authorize, consent and token events of a metadata client carry
`client.source: "metadata_document"`.
Resolution failures appear as `invalid_client` (terminal) or
`temporarily_unavailable` (transient) with the attempted client ID. The
reason is logged, not audited: the log line `client metadata rejected`
(terminal) or `client metadata temporarily unavailable` (transient) names it.

| Reason | Kind | Meaning |
| --- | --- | --- |
| `invalid_client_id_url` | terminal | the client ID breaks the [identifier rules](#identifier-rules) |
| `reserved_client_id_url` | terminal | the client ID is a [reserved identifier](#identifier-rules) |
| `reserved_client_id_check_failed` | transient | the resource store could not be read for the reserved check |
| `metadata_fetch_failed` | terminal or transient | the host name does not exist or resolution failed internally (terminal); a network error or timeout (transient) |
| `metadata_disallowed_destination` | terminal | the host resolves to an address that is not public unicast |
| `metadata_untrusted_certificate` | terminal | the server certificate does not verify |
| `metadata_redirect` | terminal | the server answered `3xx` |
| `metadata_unexpected_status` | terminal or transient | a status other than `200`; transient for `5xx`, `403`, `408` and `429` |
| `metadata_content_type` | terminal | not `application/json` or `application/*+json` |
| `metadata_too_large` | terminal | larger than 5 KiB |
| `metadata_fetch_capacity` | transient | no fetch slot within 1 second |
| `metadata_malformed` | terminal | not one valid JSON object, or no `client_id` |
| `metadata_client_id_mismatch` | terminal | `client_id` names another client; the client's grants are revoked |
| `metadata_forbidden_property` | terminal | `client_secret` or `client_secret_expires_at` present |
| `metadata_unsupported_grant_or_response_types` | terminal | no grant or response type left after the policy |
| `metadata_invalid_redirect_uris` | terminal | a redirect or post-logout redirect URI breaks the rules, or `redirect_uris` are missing |
| `metadata_unusable_authentication` | terminal | the authentication methods or keys break the rules, or `jwks_uri` is not `https` |
