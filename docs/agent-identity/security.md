# Security considerations

This page summarizes the trust model of the agent-identity features: what
each piece of configuration grants, where Dex enforces it, and which limits
depend on the deployment. Each point links to the document with the details.

## Nothing is granted by default

- **Resources.** Registering a resource grants nobody access. A grant names
  exactly one client, the grant types and the scopes. Without a grant every
  request is `invalid_target`, indistinguishable from an unknown resource
  ([resources.md](resources.md#registering-a-resource)).
- **The grant is the ceiling.** User consent, refresh tokens, token exchange,
  ID-JAG redemption and workload grants never yield more than the resource
  grant permits. Every refresh intersects the stored approval with the
  current grant, so a removed permission is gone at the next refresh
  ([resources.md](resources.md#refresh-tokens)). Token exchange needs an
  explicit source per subject-token resource or connector
  ([token-exchange.md](token-exchange.md#configuration)).
- **Introspection.** A caller must authenticate as a confidential client and
  sees only the tokens of the clients or resources it lists. It does not see
  its own tokens unless it lists itself
  ([introspection.md](introspection.md#how-a-request-is-decided)).
- **Client ID Metadata Documents.** A document grants its client nothing: no
  introspection, no resource access, no `private_key_jwt` unless the client
  is listed in `confidentialClients`
  ([client-metadata.md](client-metadata.md#client-lookup)). Without
  `allowedClients` or `allowedDomains`, every `https` URL can start a login
  through Dex; set them, and `allowedConnectors`, to limit metadata clients
  to the ones you trust ([client-metadata.md](client-metadata.md#trust-policy)).

## Assertion trust

Each `assertionTrust` entry trusts one exact issuer for the profiles it
lists ([assertion-trust.md](assertion-trust.md#trust-configuration)):

- `id_jag` lets the issuer assert human principals. They obtain tokens only
  for resource grants that name the issuer as an `idJAG` source, and only up
  to the scopes of that source
  ([id-jag-acceptance.md](id-jag-acceptance.md#configuration)).
- `wag` lets the issuer assert workload principals, without an OAuth
  client. They obtain tokens only through a resource's `workloads` entries
  ([wag.md](wag.md#local-authorization)).
- Enabling one profile never enables another.

**Identity binding** (`identityBinding.mode: connector`) makes a claim of the
assertion the user ID of a connector. The issuer can then assert **any user
of that connector**, with that user's grants and controls. Bind only an
issuer that is authoritative for those users. A connector may be bound by
only one issuer and tenant; Dex refuses to start otherwise. Without a
binding, assertion principals live in their own namespace and never become
connector users ([assertion-trust.md](assertion-trust.md#principals)).

**Tenants.** An issuer that signs for several customers must be trusted with
one `tenant` partition per customer. Without partitions, the same `sub` from
two customers is one principal, with one control and the same entitlements
([wag.md](wag.md#local-authorization)). An empty tenant means different
things in different places:

| Where | Empty tenant means |
| --- | --- |
| Trust entry | The issuer has no tenant partition |
| `idJAG` source of a resource grant, `workloads` entry | Only an issuer without a tenant partition, never every tenant |
| `issuer` authorization control | Every tenant of the issuer ([lifecycle.md](lifecycle.md#authorization-controls)) |

**Keys.** Dex verifies assertions only with the keys configured for the
entry (inline `jwks` or `jwksURI`), only with asymmetric algorithms from the
entry's allowlist. Key URLs or keys in the token (`jku`, `x5u`, `jwk`) are
never used ([assertion-trust.md](assertion-trust.md#verification)).

## Consent

- Consent is recorded per user, client and resource. A consent for a scope
  on one resource never covers a scope of the same name on another
  ([resources.md](resources.md#interactive-authorization)).
- `skipApprovalScreen` skips only the approval of identity scopes, never of
  an API resource.
- A device authorization always shows the approval page with a phishing
  warning, and is bound to the browser that entered the user code
  ([device-flow.md](device-flow.md#phishing)).
- A metadata client is asked again for every new document version, and on
  every request when its redirect is a loopback address
  ([client-metadata.md](client-metadata.md#consent)).
- A custom approval template must show the resource, the device warning and
  the metadata client facts ([templates.md](templates.md)).

## Revocation and disablement

Authorization controls stop new authority (`DISABLE`) and retire issued
credentials (`REVOKE`) for an issuer, tenant, principal, client,
user–client pair or delegation ([lifecycle.md](lifecycle.md)).

- Controls are read from storage on every check, with no cache, and every
  replica sharing the storage applies them at the next request. A storage
  failure fails closed.
- `REVOKE` moves its cutoff again after a settle window of 1 second, to
  retire credentials of requests that were in flight
  ([lifecycle.md](lifecycle.md#authorization-controls)).
- Offline JWT validation does not see controls. A token stays valid until it
  expires. A resource that must react quickly introspects, or uses short
  `accessTokenLifetime` values ([lifecycle.md](lifecycle.md#timing)).
- Replaying an authorization code or a replaced refresh token revokes the
  grant ([resources.md](resources.md#rotation-and-reuse)).
- The gRPC API is operator-wide. Do not hand its credentials to
  applications ([lifecycle.md](lifecycle.md#administration)).

## Shared storage and per-replica limits

**Shared through storage**, so they hold across replicas: replay protection
of client assertions, DPoP proofs, WAGs and single-use ID-JAGs
(`singleUse: true`); authorization codes and
refresh-token rotation; authorization controls; consent.

Replay protection is only as shared as the storage: the memory backend
shares nothing, and SQLite only between processes on one host. Replica
clocks must differ by less than 5 minutes
([replay-protection.md](replay-protection.md#storage-guarantees)). A replay
store failure fails closed with `server_error`.

**Kept in memory per replica**, so N replicas allow up to N times as much:

- failed device user-code entries
  ([device-flow.md](device-flow.md#user-code-entry-limits));
- Client ID Metadata Document fetches, caches and failure memory
  ([client-metadata.md](client-metadata.md#caching));
- key-set caches and the refetch limit per key URL
  ([assertion-trust.md](assertion-trust.md#key-sets)).

## Fetching keys and documents

**Key URLs** (`jwksURI` of clients and trust entries) are fetched only from
configuration: `https` (plain `http` on loopback only), a 5-second timeout,
at most 64 KiB, no redirects. Key sets are cached for 10 minutes, refetched
for an unknown key at most every 30 seconds per URL, and used through an
outage for at most 30 minutes
([client-authentication.md](client-authentication.md#key-retrieval-jwksuri)).
Key URLs of registered clients may point to internal addresses, since an
administrator sets them.

**Client ID Metadata Documents** and their key URLs are fetched with a
restricted client against SSRF: public unicast addresses only, every DNS
answer checked and the checked address used, no proxy, no redirects,
verified certificates, a 5-second timeout. A document may hold at most
5 KiB. Client IDs equal to Dex's issuer,
a resource, a trusted issuer or a configured ID-JAG audience are refused
([client-metadata.md](client-metadata.md#fetching)). Whoever controls the
client ID's host controls the client
([client-metadata.md](client-metadata.md#changes-and-identity-mismatch)).

## Sender-constrained tokens

DPoP binds access and refresh tokens to the client's key when the client
sends a proof. Clients and resources can require it. Dex never exchanges a
bound token for an unbound one. A resource server must verify the proof
itself; introspection reports the binding but does not check it
([dpop.md](dpop.md)).

## Audit

Audit events are log records written at `info`. Delivery, retention and
integrity belong to the log pipeline. Tokens, codes, secrets and assertions
are never recorded ([audit.md](audit.md)).

## Signing

Keep the default RS256 signer unless every relying party accepts ES256
([upgrading.md](upgrading.md#id-token-signing-algorithm)).
