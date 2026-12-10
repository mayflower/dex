# Interoperability matrix

Tracking: [mayflower/dex#1](https://github.com/mayflower/dex/issues/1) · Maintained under
[mayflower/dex#15](https://github.com/mayflower/dex/issues/15).

This matrix records what has actually been exercised, with which clients and
versions, in which deployment profile. It is not a claim of blanket standards
compliance. Every feature issue adds its rows when it lands. Roles that have not
been exercised are listed as **untested**, never as passed.

## Baseline

- Upstream: [dexidp/dex `c38a23cb`](https://github.com/dexidp/dex/commit/c38a23cb687da4bbd5db3496ecdc521e53821146).
- Fork changes included: shared client authentication (#18), protected
  introspection (#19), replay protection (#5), audit events (#14), assertion
  trust (#4), resource-bound client-credentials tokens (#20), interactive
  resource authorization and consent (#2), resource-bound refresh tokens (#3),
  `private_key_jwt` client authentication (#6), the CIMD metadata resolver
  (#7), authorization lifecycle controls (#8), the interactive CIMD flow (#21),
  the client-bound device flow (#22), resource token exchange (#23).
- Independent clients: `golang.org/x/oauth2` v0.38.0 and
  `github.com/coreos/go-oidc/v3` v3.22.0 (pinned in `go.mod`; every run prints
  the versions it used).

## Running it

```sh
make interop    # writes interop-results.json (go test -json) and prints a summary
```

Without further setup, the two-replica test shares one in-process storage. That
profile is recorded as *simulated*. With `DEX_ETCD_ENDPOINTS` (and the usual
`DEX_POSTGRES_*`, `DEX_MYSQL8_*` and `DEX_POSTGRES_ENT_*` variables for the
replay race) the same tests run against real shared backends. CI does this and
keeps `interop-results.json` as the `interop-results` artifact of the test job.

Evidence types:

- **independent**: a maintained client library drives Dex over HTTP.
- **fixture**: plain HTTP requests written for the test, because no maintained
  client exists for that step; this is not an interoperability claim.
- **Dex-to-Dex**: multiple Dex instances only.
- **live**: a recorded run against a real third-party provider or client.

## Matrix

| Role / flow | Specification | Evidence | Deployment profile | Test | Status |
| --- | --- | --- | --- | --- | --- |
| Discovery and JWKS consumption | OIDC Discovery 1.0, RFC 8414 | independent (go-oidc) | single instance | `TestInteropAuthorizationCode` | pass |
| Authorization code + PKCE S256, `client_secret_basic` | RFC 6749, RFC 7636 | independent (x/oauth2) | single instance | `TestInteropAuthorizationCode` | pass |
| Authorization code + PKCE S256, `client_secret_post` | RFC 6749, RFC 7636 | independent (x/oauth2) | single instance | `TestInteropAuthorizationCode` | pass |
| Public client + PKCE (MCP-style public client, registered; no CIMD) | RFC 6749 §2.1, RFC 7636 | independent (x/oauth2) | single instance | `TestInteropAuthorizationCode` | pass |
| ID token signature/claims, UserInfo | OIDC Core 1.0 | independent (go-oidc) | single instance | `TestInteropAuthorizationCode` | pass |
| Wrong PKCE verifier, code replay → `invalid_grant` | RFC 6749 §4.1.3, RFC 7636 §4.6 | independent | single instance | `TestInteropAuthorizationCode` | pass |
| Refresh rotation; rotated refresh token rejected | RFC 6749 §6, OAuth 2.0 Security BCP | independent | single instance | `TestInteropAuthorizationCode` | pass |
| `client_credentials`, wrong secret → `invalid_client` | RFC 6749 §4.4 | independent (x/oauth2/clientcredentials) | single instance | `TestInteropClientCredentials` | pass |
| Introspection by an authorized resource server; unauthenticated caller → 401 | RFC 7662 | fixture | single instance | `TestInteropIntrospection` | pass |
| Resource-bound `client_credentials` token via `resource` parameter, validated locally against discovered JWKS; other resource rejects it; unknown resource → `invalid_target` | RFC 8707, RFC 9068 | independent (x/oauth2/clientcredentials, go-oidc key set) + Dex validator | single instance | `TestInteropResourceClientCredentials` | pass |
| Resource-bound token: claims, token response and introspection agree; A's caller sees it, B's caller and a client-listing caller do not; userinfo, ID tokens, legacy access tokens and ID-JAGs separated; rejections (unknown resource, unconfigured scope, public/unauthenticated client, multiple resources, unsupported grants and flows) | RFC 8707, RFC 9068, RFC 7662 | Dex | single instance | `server/server_resource_test.go` | pass |
| Resource-bound token through the authorization code flow with S256 PKCE, without and with `openid`: access token validated locally and by introspection with matching claims; ID token audience stays the client; redemption with another resource, wider scope, wrong verifier, other client or replayed code rejected; policy rechecked at redemption | RFC 6749, RFC 7636, RFC 8707, RFC 9068 | independent (x/oauth2, go-oidc) + Dex validator | single instance | `TestInteropResourceAuthorizationCode` | pass |
| Consent per client and resource: approval page names the resource; consent reused for the same resource, not for an identically named scope of another resource or for more scope | #2 | independent (x/oauth2) | single instance, sessions enabled | `TestInteropResourceConsent` | pass |
| Authorize on one replica, redeem on the other: exactly the approved resource and scopes | RFC 8707 | independent (x/oauth2, go-oidc) | two replicas: memory (simulated), Postgres 16, MySQL 8.0, ent (Postgres), etcd 3.5 | `TestInteropResourceAcrossReplicas` | pass |
| Resource-bound refresh token from the browser flow: refresh keeps resource and scopes (x/oauth2 token source and explicit `resource`); narrowing allowed, widening, another resource and several resources rejected; policy removal narrows, total removal and lost grant deny without rotation; rotated token rejected; OIDC refresh token cannot become a resource grant; deleted client rejected; introspection shows resource and scope only to `refreshTokenClients` | RFC 6749 §6, RFC 8707, RFC 7662 | independent (x/oauth2) + Dex validator | single instance | `TestInteropResourceRefresh` | pass |
| Resource refresh on alternating replicas and concurrent refreshes of one token on both: no token exceeds the approved scope; rotation keeps the stored resource | RFC 6749 §6, RFC 8707 | independent (x/oauth2, go-oidc) | two replicas: memory (simulated), Postgres 16, MySQL 8.0, ent (Postgres), etcd 3.5 | `TestInteropResourceRefreshAcrossReplicas` | pass |
| Resource authorization context round trip: auth request, code, per-resource consent, refresh token across rotation, offline-session reference; legacy rows stay without a resource | #2, #3 | Dex | memory, SQLite, Postgres 16, MySQL 8.0, ent (SQLite/Postgres/MySQL 8.0), etcd 3.5, Kubernetes (kind) | `storage/conformance` `ResourceAuthorizationContext` | pass |
| Resource refresh follows the browser session for session-bound clients and outlives it for standalone clients; offline access consented per resource | #3 | Dex | single instance, sessions enabled | `TestResourceRefreshFollowsSession`, `TestResourceOfflineConsent` | pass |
| Resource registry round trip | #20 | Dex | memory, SQLite, Postgres 16, MySQL 8.0, ent (SQLite/Postgres/MySQL 8.0), etcd 3.5, Kubernetes (kind) | `storage/conformance` `ResourceCRUD`, `server/apiserver/resources_test.go` | pass |
| Confidential client with `private_key_jwt`: authorization code + PKCE redemption and refresh, `client_credentials` with an issuer-array audience; replayed assertion, token-endpoint audience, multiple audiences, unknown key and secret fallback → `invalid_client`; secret clients unaffected | RFC 7523, RFC 10070 §4 | independent (x/oauth2, x/oauth2/clientcredentials, go-oidc) with test-signed assertions | single instance | `TestInteropPrivateKeyJWT` | pass |
| `private_key_jwt` assertion rules: algorithms (no `none`/HMAC), `typ` (ID-JAG, WAG, `at+jwt` rejected), `iss`/`sub`, sole issuer audience, `exp`/`nbf`/`iat`/`jti`, lifetime and size limits, `jku` ignored, key rotation via `jwksURI` with rate-limited refetch, redirects not followed, CIMD-03 §5 method derivation | RFC 7523, RFC 10070 §4, RFC 8725, CIMD draft-03 §5 | Dex (generated keys) | n/a | `server/clientauth` | pass (component level) |
| `private_key_jwt` on introspection and the device flow; one assertion on two replicas accepted once | RFC 7662, RFC 8628, #5 | fixture | single instance; two replicas: memory (simulated), Postgres 16, MySQL 8.0, ent (Postgres), etcd 3.5 | `TestPrivateKeyJWTIntrospection`, `TestPrivateKeyJWTDeviceFlow`, `TestPrivateKeyJWTReplayAcrossReplicas` | pass |
| Device flow for an API resource without `openid` by an independent device client: approval on one replica, polling and refresh across both; access token with exactly the approved scope and no ID token; refresh keeps the ceiling, widening rejected; refresh governed by the resource's device-flow grant | RFC 8628, RFC 8707, RFC 9068, RFC 6749 §6 | independent (x/oauth2 device flow, go-oidc) + Dex validator | two replicas: memory (simulated), Postgres 16, MySQL 8.0, ent (Postgres), etcd 3.5 | `TestInteropDeviceAPIAcrossReplicas` | pass |
| Device code bound to its client: confidential polling without or with wrong credentials → `401 invalid_client`, public polling with `client_id`, another client → `invalid_grant`, scope or resource change → `invalid_scope`/`invalid_target`, released once (also to concurrent polls); no client secret stored | RFC 8628 §3.4/§3.5, #22 | fixture | single instance | `TestDeviceClientBinding`, `TestDeviceTokenResponse`, `TestDeviceCallback`, `TestVerifyCodeResponse` | pass |
| Device release checks the current authorization: consent withdrawn → `access_denied`, resource policy changed → `invalid_grant`, client deleted → `invalid_client`; API-only consent per resource on the approval page; legacy device records not released; audit of polls | RFC 8628, #2, #8, #14, #22 | fixture | single instance, sessions enabled | `TestDeviceReleaseEnforcement`, `TestAuthorizationControlDeviceRelease`, `TestAuditDeviceFlow` | pass |
| Device binding round trip: binding created and updated, resource on the device request, approving grant type on refresh tokens across rotation | #22 | Dex | memory, SQLite, Postgres 16, MySQL 8.0, ent (SQLite/Postgres/MySQL 8.0), etcd 3.5, Kubernetes (kind) | `storage/conformance` `DeviceRequestCRUD`, `DeviceTokenCRUD`, `ResourceAuthorizationContext` | pass |
| Resource token exchange across replicas: subject token from an independent client-credentials client on one replica, exchanged on the other for exactly the mapped scope, introspected on the first; scope beyond the mapping refused; a client control written through shared storage refuses the exchange | RFC 8693, RFC 8707, RFC 9068, RFC 7662, #8, #23 | independent (x/oauth2/clientcredentials) + fixture + Dex validator | two replicas: memory (simulated), Postgres 16, MySQL 8.0, ent (Postgres), etcd 3.5 | `TestInteropResourceTokenExchangeAcrossReplicas` | pass |
| Resource token exchange rules: mapped ceiling, same scope name confers nothing, forbidden source-to-target transition, wrong issuer, expired and tampered (changed subject) subject tokens, Dex ID token is no API authority, actor tokens refused (also in identity exchange), public client refused, client connector restriction; identity evidence from a connector only for trusted recipients, bounded by its expiry, identity scopes confer nothing; subject token retired, exchange source withdrawn, source client deleted; audit and redaction | RFC 8693 §2.1/§2.2, RFC 8707, #4, #8, #14, #23 | fixture | single instance | `TestResourceTokenExchange`, `TestResourceTokenExchangeRejections`, `TestResourceTokenExchangeIdentityEvidence`, `TestResourceTokenExchangeCurrentPolicy`, `TestAuditResourceTokenExchange` | pass |
| Exchange provenance: derived tokens record their sources (also across a two-hop chain) and become inactive at introspection and for further exchanges once a source client is revoked or a source resource deleted; provenance bounded and validated. Identity evidence for several audiences counts only through `azp`; public clients refused before the subject token is examined | RFC 8693, RFC 7662, OIDC Core §2, #8, #23 | fixture | single instance | `TestResourceTokenExchangeProvenance`, `TestResourceTokenExchangeRecipient`, `TestExchangeProvenanceBounds` | pass |
| Token-exchange branches stay apart: ID-JAG issuance with a `resource` stays an ID-JAG; a refused ID-JAG request is not served as a resource exchange; actor tokens refused in the ID-JAG branch too | RFC 8693, ID-JAG draft-06, #23 | fixture | single instance | `TestTokenExchangeBranchesStayApart`, `TestTokenExchangeIDJAGRefusesActor`, `server/server_grant_tokenexchange_idjag_test.go` | pass |
| Exchange sources: configuration file, gRPC API round trip, validation, storage round trip; OIDC connector reports the ID token's audience, `azp` and expiry | #23 | Dex | memory, SQLite, Postgres 16, MySQL 8.0, ent (SQLite/Postgres/MySQL 8.0), etcd 3.5, Kubernetes (kind) | `TestUnmarshalConfigTokenExchange`, `TestResourceAPI`, `TestResourceTokenExchangeValidate`, `storage/conformance` `ResourceCRUD`, `TestTokenEvidence` | pass |
| Client authentication policy round trip | #6 | Dex | memory, SQLite, Postgres 16, MySQL 8.0, ent (SQLite/Postgres/MySQL 8.0), etcd 3.5, Kubernetes (kind) | `storage/conformance` `ClientAuthentication`, `TestClientAuthenticationAPI` | pass |
| CIMD client at the token endpoint (documents served by a TLS fixture, codes seeded in storage): public client redeems a code and refreshes with `client_id` only; `private_key_jwt` negotiated from `token_endpoint_auth_methods_supported` with keys from `jwks_uri`; undeclared or unsupported grants → `unauthorized_client`; registered client with the same URL wins without a fetch; invalid documents → `invalid_client`; outage → `503` | CIMD draft-03 §4–§6, RFC 7523 | independent (x/oauth2, go-oidc) + fixture | single instance | `TestInteropCIMDClientAuthentication` | pass |
| CIMD resolver: identifier and document rules, size, content type, redirects, special-use destinations (IPv4/IPv6, mapped, compatible, NAT64, 6to4, zones), DNS rebinding, no proxy, cache lifetime bounds, shared concurrent fetch, stale-on-outage, terminal mismatch, change detection, bounded cache and concurrency; key URLs of metadata clients restricted; disabled by default without discovery flag; consent digest stable under key rotation; `private_key_jwt` only for listed clients | CIMD draft-03 §3–§6, §10.5, §10.7, §10.11, §11.1 | Dex (TLS fixtures) | n/a | `server/cimd`, `pkg/httpclient`, `TestCIMDKeyURLsAreRestricted`, `TestCIMDDisabledByDefault` | pass (component level) |
| MCP-style CIMD client, interactive: public and `private_key_jwt` metadata clients run `/auth` with S256 PKCE and `resource`, approve the consent page (client-ID host, redirect host, declared name, permissions), redeem for an RFC 9068 token the resource validates (audience, scope, client) and introspects without a stored client record, refresh with rotation; refresh token records the client binding (`metadata_document`, `metadata_document:confidential`); no refresh token without the `refresh_token` grant | CIMD draft-03, RFC 7636, RFC 8707, RFC 9068, RFC 7662, RFC 9207 | independent (x/oauth2, go-oidc) + fixture | single instance | `TestInteropCIMDAuthorizationCode` | pass |
| CIMD flow across replicas whose resolvers keep no document (cache loss): front channel through a round-robin balancer, redemption, introspection and refresh on different replicas; identity mismatch on one replica revokes the client through a shared authorization control, so the other replica refuses its refresh token and reports its access token inactive even after the document is restored; new authorizations work | CIMD draft-03 §6.1 | independent (x/oauth2) + fixture | memory (simulated), Postgres, MySQL 8, ent/Postgres, etcd | `TestInteropCIMDAcrossReplicas` | pass |
| CIMD rejections: unregistered, out-of-band or unverifiable callback, document without `redirect_uris`, unknown, mismatched or unavailable document → page, never redirect; no or `plain` PKCE, undeclared grant, implicit response type, widened resource scope, unauthorized resource, unknown scope → redirect with error, `state` and `iss`; `private_key_jwt` client not listed → page | CIMD draft-03, RFC 6749 §4.1.2.1, RFC 9207 | Dex | single instance | `TestCIMDAuthorizationRejections`, `TestInteropCIMDAuthorizationCode` | pass |
| RFC 8252 §7.3 loopback redirect on any port for public clients (host, path, query exact) | RFC 8252 | Dex | single instance | `TestCIMDLoopbackRedirect`, `TestLoopbackRedirectPort` | pass |
| Codes and refresh tokens bound to the client source: a client registered at a metadata client's URL redeems none of its grants, a metadata client none of a registered client's; a `private_key_jwt` client made public by its document redeems nothing issued before and its refresh token is inactive at introspection, a terminally invalid document too | CIMD draft-03 §5, §10 | Dex | single instance | `TestCIMDClientSourceBinding`, `TestCIMDAuthenticationDowngrade` | pass |
| Identity mismatch seen first by a replica that never had the valid document revokes through shared state; mismatching documents of clients never issued a code write nothing | CIMD draft-03 §6.1 | Dex | memory (two replicas) | `TestCIMDMismatchOnFreshReplica` | pass |
| CIMD outage: cached document used stale; a replica without it answers `503` and consumes nothing; introspection keeps tokens active; no revocation | CIMD draft-03 §6.1 | Dex | memory (two replicas) | `TestCIMDTransientOutageKeepsGrants` | pass |
| CIMD consent per document version: unrelated change reuses consent, new redirect URI or name asks again, revocation removes every version; `openid` alone needs a recorded approval; loopback callbacks asked every time | CIMD draft-03 §10.5, RFC 8252 §8.6 | Dex | single instance | `TestCIMDConsent` | pass |
| `iss` in authorization responses (query, fragment, redirected errors) and discovery flags (`authorization_response_iss_parameter_supported`, `client_id_metadata_document_supported`) | RFC 9207, CIMD draft-03 §5 | independent (go-oidc discovery) | single instance | `TestAuthorizationResponseIssuer` | pass |
| CIMD audit: authorize, consent and token events carry `client.source`; codes, verifiers and tokens not recorded | #14 contract | Dex | single instance | `TestAuditCIMDAuthorization`, `TestAuditCIMDClient` | pass |
| Disable and re-enable a user: code flow refused at `/auth` (403) and at redemption of an earlier code; refresh → `invalid_grant`; resource access and refresh tokens inactive at introspection at once; offline validator accepts the access token until `exp` (documented residual); re-enabling revives no code, refresh or access token, a new sign-in works | RFC 6749, RFC 7662, RFC 8707, RFC 9068, #8 | independent (x/oauth2, go-oidc key set) + Dex validator | single instance | `TestInteropAuthorizationLifecycle` | pass |
| Controls per scope: `user_client` spares the user's other clients; `client_credentials` principal disabled (`invalid_grant`, workload token inactive), client disabled (`unauthorized_client`); revocation without disablement (UserInfo then `401`); deleted and recreated client inherits nothing; a device approval is not released after a disablement or revocation, a refused device flow ends polling with `access_denied`; password grant, token exchange and ID-JAG refused; storage outage fails closed; audit events | RFC 6749, RFC 8628, RFC 8693, ID-JAG draft-06, #8, #14 | independent (x/oauth2, x/oauth2/clientcredentials) + fixture | single instance | `TestAuthorizationControlScopes`, `TestAuthorizationControlRevoke`, `TestDeletedClientDoesNotResurrect`, `TestAuthorizationControlDeviceRelease`, `TestAuthorizationControlPasswordAndExchange`, `TestAuthorizationControlStorageOutage`, `TestAuditAuthorizationControl` | pass |
| Issuance on two replicas racing a disablement: nothing issued after the commit on either replica; tokens issued during the race inactive and not revived by re-enabling | #8 | Dex-to-Dex | two replicas: memory (simulated), Postgres 16, MySQL 8.0, ent (Postgres), etcd 3.5 | `TestInteropAuthorizationControlAcrossReplicas` | pass |
| Verified-principal contract: a disabled agent refused with fresh assertions, other agents of the issuer and the same subject in another tenant unaffected; tenant and issuer partitions | #4, #8 | Dex (generated keys) | n/a | `server/lifecycle` | pass (component level) |
| Authorization control round trip and admin API | #8 | Dex | memory, SQLite, Postgres 16, MySQL 8.0, ent (SQLite/Postgres/MySQL 8.0), etcd 3.5, Kubernetes (kind) | `storage/conformance` `AuthorizationControlCRUD`, `TestAuthorizationControlAPI` | pass |
| Discovery advertises only served grant types; disabled grant → `unsupported_grant_type`; no capability of unimplemented features | RFC 8414 | independent discovery + fixture probe | all grants / restricted grants | `TestInteropDiscoveryMatchesImplementation` | pass |
| Per-client `allowedConnectors` | Dex | independent | single instance | `TestInteropUpstreamRestrictions` | pass |
| Per-connector `grantTypes` (no refresh token without `refresh_token`) | Dex | independent | single instance | `TestInteropUpstreamRestrictions` | pass |
| Two replicas behind a round-robin balancer: code flow, shared signing keys, refresh rotation, rotated token rejected on every replica | RFC 6749 | independent, Dex-to-Dex replicas | etcd (CI) / memory (simulated) | `TestInteropTwoReplicas` | pass |
| Replay race of two instances | #5 | Dex-to-Dex | Postgres 16, MySQL 8.0, ent/Postgres, etcd 3.5 | `TestMultiInstanceRace` | pass |
| Audit events for the flows above | #14 | Dex | single instance | `server/server_audit_test.go` | pass |
| Assertion trust: exact issuer/profile/tenant routing, typ, algorithm and key-source rules, principal separation, identity binding | RFC 8725, ID-JAG draft-06 | Dex (generated keys) | n/a | `server/assertion`, `server/grants/profile_test.go` | pass (component level) |
| ID-JAG issuance through token exchange (upstream feature, legacy `idJAGPolicies`) | ID-JAG draft-06 | Dex only | single instance | `server/server_grant_tokenexchange_idjag_test.go` | pass |
| Dex as enterprise ID-JAG issuer: x/oauth2 code flow with PKCE, ID token exchanged on one replica and refresh token (not rotated) on the other; an independent resource AS (go-oidc key set from Dex discovery, own RFC 7523 / draft-06 §5 checks) accepts each ID-JAG once; policy withdrawal through the shared storage applies on the other replica | ID-JAG draft-06, RFC 7523, RFC 8693, #9 | independent (x/oauth2, go-oidc) + fixture resource AS | two replicas: memory (simulated), Postgres 16, MySQL 8.0, ent (Postgres), etcd 3.5 | `TestInteropIDJAGIssuerAcrossReplicas` | pass |
| ID-JAG target policy: per-target client ID, `aud_tenant`, resources (array claim), scopes, mapped claims; no cross-target scope or resource; secret and `private_key_jwt` clients; another client's ID or refresh token, expired, rotated, resource-bound, untyped access token, ID-JAG and wrong-connector subjects refused; refresh subjects only with sessions and the refresh grant; lifecycle and gRPC policy changes; constrained requests refused; audit | ID-JAG draft-06, #9 | Dex | single instance | `TestIDJAGTargetPolicy`, `TestIDJAGTargetBoundaries`, `TestIDJAGClientBindingAndSubjects`, `TestIDJAGRefreshSubjectNeedsSessions`, `TestIDJAGRefreshSubjectNeedsRefreshGrant`, `TestIDJAGCurrentAuthorization`, `TestAuditIDJAG` | pass |
| Dex as resource AS end to end: Dex IdP signs the user in (x/oauth2, PKCE, go-oidc) and issues an ID-JAG for the agent's registration at a second Dex, which fetches the IdP's `jwks_uri`, redeems the ID-JAG and introspects the token; SSO through the OIDC connector to the IdP and the ID-JAG resolve to the same `sub`; another client cannot redeem it | ID-JAG draft-06, RFC 7523, RFC 9068, RFC 7662, #10 | Dex-to-Dex (x/oauth2, go-oidc) | single instance each | `TestInteropIDJAGEndToEnd` | pass |
| ID-JAG acceptance across replicas: one ID-JAG redeemed on both replicas, token of one introspected and JWT-validated against the other with the same subject and resource, issuer control through the shared storage refusing new ID-JAGs and retiring issued tokens | ID-JAG draft-06, #10 | Dex-to-Dex replicas | two replicas: memory (simulated), Postgres 16, MySQL 8.0, ent (Postgres), etcd 3.5 | `TestInteropIDJAGAcceptanceAcrossReplicas` | pass |
| ID-JAG acceptance rules: typ routing (WAG, ID token, client assertion, untyped refused), RS256/ES256 and per-issuer algorithms, exact audience (string or one-element array), `client_id` binding, secret and `private_key_jwt`, `aud_tenant`, issuer tenants, resource claim and parameter, scope ceiling and local entitlement, `cnf`/`act`/`authorization_details` and DPoP refused, reuse within the lifetime, connector binding to the SSO user, principal/issuer/client controls at redemption and introspection, revocation retiring held ID-JAGs, provenance through token exchange, `tenant` and `auth_time` checks, discovery, audit | ID-JAG draft-06, RFC 7523, #10 | Dex | single instance | `TestIDJAGAcceptance`, `TestIDJAGAcceptanceResources`, `TestIDJAGAcceptanceRejections`, `TestIDJAGAcceptancePrincipals`, `TestIDJAGAcceptanceLifecycle`, `TestIDJAGAcceptanceRetiresHeldIDJAGs`, `TestIDJAGAcceptanceExchangedProvenance`, `TestIDJAGAcceptanceDiscovery`, `TestAuditIDJAGAcceptance` | pass |
| Resource ID-JAG sources round trip | #10 | Dex | memory, SQLite, Postgres 16, MySQL 8.0, ent (SQLite/Postgres/MySQL 8.0), etcd 3.5, Kubernetes (kind) | `storage/conformance` `ResourceCRUD`, `TestResourceAPI` | pass |
| Client ID-JAG policy round trip | #9 | Dex | memory, SQLite, Postgres 16, MySQL 8.0, ent (SQLite/Postgres/MySQL 8.0), etcd 3.5, Kubernetes (kind) | `storage/conformance` `ClientCRUD`, `TestClientIDJAGPolicyAPI` | pass |

## Untested roles

These roles depend on features that are not implemented yet. They stay
untested until their issue adds passing rows.

| Role | Depends on |
| --- | --- |
| Workload identities / Anthropic WAG (draft-02, vendor beta) | #11 |
| Agent acting under explicit user delegation (subject and actor) | #12 (resource exchange refuses actor tokens, #23) |
| Sender-constrained tokens with DPoP (RFC 9449) | #13 |
| Rich Authorization Requests, step-up | #16, #17 |
| MCP authorization 2026-07-28 end-to-end with a maintained MCP SDK | #2, #7, #20 |

## Live vendor integrations

None has been executed. ChatGPT/Claude-style CIMD clients and Anthropic WAG
remain **untested** until a run against real beta access has been recorded.
Recorded fixtures and mocked responses do not count as live integration.

## Known limitations of the baseline

- Network, JWKS and upstream identity providers are simulated in-process
  (`httptest`); the mock connector stands in for an upstream IdP.
- Signing-key rotation across replicas is not exercised yet: the local
  signer's rotation period is longer than a test run.
- The two-replica run without `DEX_ETCD_ENDPOINTS` uses shared in-process
  memory and is reported as simulated.
