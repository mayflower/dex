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
  the client-bound device flow (#22), resource token exchange (#23), ID-JAG
  issuance (#9) and redemption (#10), DPoP (#13), DPoP-bound ID-JAGs and the
  JWT-DPoP grant (#24), workload authorization grants (#11), user-to-agent
  delegation (#12), and the interoperability fixes of #15 (ID-JAG issuance
  without `connector_id`, `none` in `token_endpoint_auth_methods_supported`).
- Independent clients and verifiers, pinned in `go.mod` (every run prints
  the versions it used):
  - `golang.org/x/oauth2` v0.38.0 and `github.com/coreos/go-oidc/v3` v3.22.0;
  - the MCP Go SDK `github.com/modelcontextprotocol/go-sdk` v1.9.1: its
    OAuth client (`auth.AuthorizationCodeHandler`, Client ID Metadata
    Documents), its enterprise-managed authorization client
    (`auth/extauth.EnterpriseHandler`, SEP-990) and its server-side bearer
    middleware and protected resource metadata (RFC 9728);
  - `github.com/golang-jwt/jwt/v5` v5.3.1 for token validation and for the
    independent IdP and authorization server fixtures, which import no Dex
    package.

## Pinned references

| Reference | Status | Exercised as |
| --- | --- | --- |
| RFC 6749, 6750, 7636, 7591 (`none`), 7662, 8414, 8628, 8707, 9068, 9207, 9449, 9728 | final | specified |
| RFC 7523, RFC 10070 (client assertions and JWT bearer grants) | final | specified |
| RFC 8693 (token exchange) | final | specified; the delegation profile (#12) is a local profile on top |
| [draft-ietf-oauth-client-id-metadata-document-03](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03) (CIMD) | draft | draft -03 |
| [draft-ietf-oauth-identity-assertion-authz-grant-06](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-assertion-authz-grant-06) (ID-JAG) | draft | draft -06 |
| draft-carleton-workload-authz-grant-02 (WAG) | individual draft | draft -02 |
| [MCP authorization 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) | MCP specification | as implemented by the MCP Go SDK v1.9.1 (whose code cites the 2025-11-25 revision); no blanket conformance claimed |
| MCP SEP-990, enterprise-managed authorization | MCP extension | as implemented by the MCP Go SDK v1.9.1 |
| [Anthropic WAG acceptance](https://platform.claude.com/docs/en/managed-agents/accept-workload-authorization-grants), [OpenAI](https://developers.openai.com/plugins/build/auth) and [Claude](https://claude.com/docs/connectors/building/authentication) client documentation | vendor beta / vendor documentation, read 2026-12-10 | sanitized fixtures only ([testdata](../../server/testdata/agent-identity/README.md)) |

## Running it

```sh
make interop    # writes interop-results.json (go test -json) and prints a summary
```

It runs the `TestInterop*` tests of `server`, the multi-instance replay race
and `TestAgentIdentityExamples`, which builds `dex` and runs the
[examples](../../examples/agent-identity/README.md). Live integrations
(`TestInteropLive*`) are skipped unless explicitly invoked (below) and show
as skipped in the summary. Nothing needs network access beyond the local
test servers and the Go module cache.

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
| Resource token exchange rules: mapped ceiling, same scope name confers nothing, forbidden source-to-target transition, wrong issuer, expired and tampered (changed subject) subject tokens, Dex ID token is no API authority, actor tokens refused outside the delegation profile (also in identity exchange), public client refused, client connector restriction; identity evidence from a connector only for trusted recipients, bounded by its expiry, identity scopes confer nothing; subject token retired, exchange source withdrawn, source client deleted; audit and redaction | RFC 8693 §2.1/§2.2, RFC 8707, #4, #8, #14, #23 | fixture | single instance | `TestResourceTokenExchange`, `TestResourceTokenExchangeRejections`, `TestResourceTokenExchangeIdentityEvidence`, `TestResourceTokenExchangeCurrentPolicy`, `TestAuditResourceTokenExchange` | pass |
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
| Discovery advertises only served grant types; disabled grant → `unsupported_grant_type`; no capability of unimplemented features; `dpop_signing_alg_values_supported` asymmetric only | RFC 8414, RFC 9449 | independent discovery + fixture probe | all grants / restricted grants | `TestInteropDiscoveryMatchesImplementation` | pass |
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
| ID-JAG acceptance rules: typ routing (ID token, client assertion, untyped refused; WAG with client credentials or through the JWT-DPoP grant refused), RS256/ES256 and per-issuer algorithms, exact audience (string or one-element array), `client_id` binding, secret and `private_key_jwt`, `aud_tenant`, issuer tenants, resource claim and parameter, scope ceiling and local entitlement, `cnf`/`act`/`authorization_details` and DPoP refused, reuse within the lifetime, connector binding to the SSO user, principal/issuer/client controls at redemption and introspection, revocation retiring held ID-JAGs, provenance through token exchange, `tenant` and `auth_time` checks, discovery, audit | ID-JAG draft-06, RFC 7523, #10 | Dex | single instance | `TestIDJAGAcceptance`, `TestIDJAGAcceptanceResources`, `TestIDJAGAcceptanceRejections`, `TestIDJAGAcceptancePrincipals`, `TestIDJAGAcceptanceLifecycle`, `TestIDJAGAcceptanceRetiresHeldIDJAGs`, `TestIDJAGAcceptanceExchangedProvenance`, `TestIDJAGAcceptanceDiscovery`, `TestAuditIDJAGAcceptance` | pass |
| Resource ID-JAG sources round trip | #10 | Dex | memory, SQLite, Postgres 16, MySQL 8.0, ent (SQLite/Postgres/MySQL 8.0), etcd 3.5, Kubernetes (kind) | `storage/conformance` `ResourceCRUD`, `TestResourceAPI` | pass |
| Client ID-JAG policy round trip | #9 | Dex | memory, SQLite, Postgres 16, MySQL 8.0, ent (SQLite/Postgres/MySQL 8.0), etcd 3.5, Kubernetes (kind) | `storage/conformance` `ClientCRUD`, `TestClientIDJAGPolicyAPI` | pass |
| DPoP code and refresh flows for a public and a secret-authenticated client: `token_type: DPoP`, `cnf.jkt` in the access and ID token (a bound ID token is no bearer credential at introspection or UserInfo), invalid proofs (method, URI, time window, malformed, two headers, replay) consume neither code nor refresh token, client authentication still required, key continuity on refresh, bearer refresh token bound by its first DPoP refresh, introspection `cnf`, UserInfo with the DPoP scheme (`ath`, key, method, replay) | RFC 9449 §4–§7, #13 | Dex (proofs from a test client, x/oauth2 front channel) | single instance | `TestInteropDPoPAuthorizationCode` | pass |
| `dpop_jkt` code binding, server nonce challenge and retry, client and resource DPoP requirements (grants that cannot bind refused, implicit and hybrid refused), bound subject tokens refused by resource token exchange and ID-JAG issuance, refresh binding undone on a failed rotation, CORS headers, audit `dpop_jkt` only for proofs that passed every check | RFC 9449 §8, §10, #13 | Dex | single instance | `TestDPoPBoundCode`, `TestDPoPNonce`, `TestDPoPRequirements`, `TestAuditDPoP`, `TestDPoPCORSHeaders`, `TestParseAuthorizationRequest`, `TestResourceTokenExchangeRefusesDPoPBoundSubject`, `TestIDJAGClientBindingAndSubjects`, `TestRefreshStoreRotateBound`, `TestRefreshStoreRotateBoundUndo` | pass |
| Reference resource: stolen access token refused as bearer, without proof, with the thief's key, with a replayed proof and with proofs for another token, method or URI, also after refresh; stolen refresh token useless without the key | RFC 9449 §7, #13 | Dex + fixture resource server (`server/dpop` verifier, RFC 9068 validator) | single instance | `TestDPoPReferenceResource` | pass |
| DPoP across replicas: a nonce from one replica accepted by the other, a proof accepted by one replica rejected by the other without consuming the code, introspection on both replicas keeps `cnf` | RFC 9449, #5, #13 | Dex-to-Dex replicas | two replicas: memory (simulated), Postgres 16, MySQL 8.0, ent (Postgres), etcd 3.5 | `TestInteropDPoPAcrossReplicas` | pass |
| DPoP proof verifier: algorithms, key types and sizes, `typ`, embedded private keys, signature, claims, `htu` normalization, `ath`, replay, nonce forgery/expiry/issuer/key; RFC 7638 example thumbprint | RFC 9449 §4.3, RFC 7638 | Dex (generated keys) | n/a | `server/dpop` | pass (component level) |
| DPoP bindings round trip (request, code, refresh token, client policy, resource requirement) | #13 | Dex | memory, SQLite, Postgres 16, MySQL 8.0, ent (SQLite/Postgres/MySQL 8.0), etcd 3.5, Kubernetes (kind) | `storage/conformance`, `TestResourceAPI`, `TestClientAuthorizationAPI` | pass |
| DPoP-bound ID-JAGs end to end: Dex IdP binds the ID-JAG to the agent's proof key (target `dpop: true`), a second Dex redeems it through the JWT-DPoP grant without client credentials (`bindingAuthenticatesClient`), the reference resource accepts the access token only with a proof of the same key; a thief's key, the JWT bearer grant and a missing proof get nothing; an unbound ID-JAG needs client authentication and, for a `requireDPoP` resource, a proof | ID-JAG draft-06 §4.4, §9.11; JWT-DPoP draft-02; RFC 9449; #24 | Dex-to-Dex over HTTP + fixture resource server | single instance each | `TestInteropIDJAGDPoPEndToEnd` | pass |
| JWT-DPoP redemption rules: proof first, `cnf` exactly `{jkt}` (other members, `jwk`, malformed, non-object refused), key mismatch `invalid_grant`, bound ID-JAG refused as bearer grant with and without a proof, reuse with fresh proofs, proof single use, client identification from the ID-JAG only per source policy, unknown and mismatched clients, `private_key_jwt` key A with DPoP key B, unbound ID-JAG plus proof yields a bound token, `requireDPoP` error text; single-use issuers with nonce challenge, refused proof and key mismatch consuming nothing; discovery; audit `dpop_bound_assertion` | JWT-DPoP draft-02 §5, ID-JAG draft-06 §4.4.4, §9.11.1.2, #24 | Dex | single instance | `TestIDJAGDPoPRedemption`, `TestIDJAGDPoPSingleUseAndNonce`, `TestIDJAGDPoPDiscovery`, `TestAuditIDJAGDPoP`, `server/assertion` `TestReplayIsConsumedOnlyByTheAuthorizedOperation` | pass |
| DPoP-bound ID-JAG issuance: `cnf.jkt` only for targets with `dpop: true`, `token_type: N_A`, proof for other or legacy targets refused, bound ID token and refresh token subjects only with a proof of their key, invalid proof | ID-JAG draft-06 §9.11.1.1, #24 | Dex | single instance | `TestIDJAGDPoPIssuance`, `TestIDJAGClientBindingAndSubjects` | pass |
| ID-JAG DPoP settings round trip (target `dpop`, source `bindingAuthenticatesClient`) and configuration checks with DPoP disabled | #24 | Dex | memory, SQLite, Postgres 16, MySQL 8.0, ent (SQLite/Postgres/MySQL 8.0), etcd 3.5, Kubernetes (kind) | `storage/conformance`, `TestResourceAPI`, `TestClientIDJAGPolicyAPI`, `TestDPoPConfig` | pass |
| WAG redemption without an OAuth client: local platform (inline JWKS) and remote provider (JWKS URL) for previously unseen agents; Anthropic-shaped WAG (ES256, one-element `aud` array, `nbf`, 45 s lifetime, `tenant`/`workspace`/`agent_id`/`nickname`/`platform`, `aud_tenant` account, optional `scope`); RFC 9068 token with namespaced workload subject, no `client_id`/`azp`, refresh or ID token, lifetime ≤ 5 min; introspection without a client record; refused at UserInfo; same subject in two partitions kept apart; workload token refused as exchange subject | WAG draft-02, Anthropic managed-agents beta rules (recorded shape), RFC 7523, RFC 9068, RFC 7662, #11 | Dex (generated issuer keys, fixture JWKS server) | single instance | `TestWAG` | pass |
| WAG rejections: missing/numeric/oversized `sub`, missing/oversized `jti`, missing `exp`/`iat`, expired, `nbf` in the future, lifetime beyond the entry, other/two/token-endpoint audiences, untrusted issuer, foreign key, `jku` header, wrong `typ`, untrusted or missing tenant, unlisted agent, `nickname` not an identity, missing/unknown resource, resource without workload grants, scope beyond the entitlement, signed-scope escalation, no scope and no default, malformed `scope`/`aud_tenant`, missing or foreign account, other workspace, `cnf`, `act`, `client_id` (actor-bound); client credentials refused; refused request consumes nothing, second redemption refused | WAG draft-02 §5–§7, #11 | Dex | single instance | `TestWAGRejections` | pass |
| WAG lifecycle: a disabled agent gets nothing from freshly signed WAGs and its token turns inactive, the same subject in another tenant and other agents stay permitted; issuer disablement stops every agent; resource deletion retires tokens | #8, #11 | Dex | single instance | `TestWAGLifecycle` | pass |
| WAG DPoP output binding: `requireDPoP` resource refuses a bearer redemption, nonce challenge and refused proof leave the WAG unconsumed, retry with a fresh proof yields `token_type: DPoP` with `cnf.jkt` and introspection `cnf`; reference resource accepts only the bound key; bearer resource without a proof; discovery (`grant-profile:wag`, no `jwt-dpop`); audit without client, WAG, token or nickname | RFC 9449, WAG draft-02 §8, #11, #13, #14 | Dex + fixture resource server | single instance | `TestWAGDPoP`, `TestWAGDiscovery`, `TestAuditWAG` | pass |
| WAG across replicas: eight concurrent redemptions of one WAG on two replicas yield exactly one token; a restarted instance on the same storage refuses the WAG; the token is active on both replicas and JWT-validates as clientless | #5, #11 | Dex-to-Dex replicas | two replicas: memory (simulated), Postgres 16, MySQL 8.0, ent (Postgres), etcd 3.5 | `TestInteropWAGAcrossReplicas` | pass |
| Workload grants round trip and validation (issuer, tenant, `audienceTenant`, subjects, claim conditions, scopes, default scopes; reserved claims and wildcards refused; static trust per partition) | #11 | Dex | memory, SQLite, Postgres 16, MySQL 8.0, ent (SQLite/Postgres/MySQL 8.0), etcd 3.5, Kubernetes (kind) | `storage/conformance` `ResourceCRUD`, `TestResourceWorkloadsValidate`, `TestWorkloadGrantMatches`, `TestResourceAPI`, `TestConfigWorkloads` | pass |
| Delegated exchange (local RFC 8693 profile): the user's Dex access token plus the agent's WAG yield a token with the user as `sub`, the application as `client_id` and the agent as `act` (issuer, tenant, subject); introspection reports `act`; not a UserInfo credential | RFC 8693 §2.1/§4.1, WAG draft-02, RFC 9068, RFC 7662, #12 | Dex (generated issuer keys) | single instance | `TestDelegation` | pass |
| Delegation denials: unrelated user's token, another user's or an unentitled agent, client substitution, cross-tenant pairing, actor substitution, scope widening beyond the delegation, the WAG's scope or the subject token, resource switch, foreign/expired/`act`-carrying WAG, WAG not bound to the client (`client_id`) or with `aud_tenant`, user token as actor, DPoP-bound subject, `requireDPoP` resource, actor outside a resource exchange, wrong `actor_token_type`, delegated subject without actor; refused requests leave the WAG unconsumed, a WAG serves one exchange; lifetime bounded by subject token, delegation and five minutes | RFC 8693 §2.2.2, #12 | Dex | single instance | `TestDelegationDenials` | pass |
| Onward delegation: nested `act` with the current actor outermost, delegation references in chain order, `onward` required, cycles and a fourth actor refused, cancelling the first delegation retires the whole chain | RFC 8693 §4.1, #12 | Dex | single instance | `TestDelegationOnward` | pass |
| Delegation lifecycle: `delegation` control, delegation deletion, agent disablement and user-client revocation stop exchanges and retire tokens at introspection; another user's delegation to the same agent is unaffected; a deleted delegation created again (later or narrower) revives no token; audit (`actor`, `delegation`, no tokens) | #8, #12, #14 | Dex | single instance | `TestDelegationLifecycle`, `TestAuditDelegation` | pass |
| Delegation across replicas: exchange on one replica, introspection with `act` on the other; cancellation through the shared storage refuses the next exchange and retires the token on both | #12 | Dex-to-Dex replicas | two replicas: memory (simulated), Postgres 16, MySQL 8.0, ent (Postgres), etcd 3.5 | `TestInteropDelegationAcrossReplicas` | pass |
| Delegations round trip and API validation (derived ID, subject, actor, resource with a token-exchange grant for the client, scopes, bounded expiry; deletion revokes the reference) | #12 | Dex | memory, SQLite, Postgres 16, MySQL 8.0, ent (SQLite/Postgres/MySQL 8.0), etcd 3.5, Kubernetes (kind) | `storage/conformance` `DelegationCRUD`, `TestDelegationAPI`, `TestValidateDelegation` | pass |
| MCP client end to end with the MCP Go SDK: protected resource metadata discovery from the `401`, authorization server metadata, Client ID Metadata Document, S256 PKCE and `resource` on authorization and token requests, consent, RFC 9207 `iss`, `offline_access` refresh token; the tool call reaches an MCP server behind the SDK's bearer middleware. The resource validates without Dex code (golang-jwt against the published JWKS: `typ` `at+jwt`, issuer, audience, expiry) and introspects: no token → `401` with `resource_metadata`; insufficient scope → `403 insufficient_scope`; token for another resource, Dex ID token and a forged scope → `401 invalid_token`; refresh keeps the scope; a disabled client's token (the resource introspects) refused by the resource, and the SDK's re-authorization ends at a `403` page without a code | MCP authorization 2026-07-28 (SDK v1.9.1), RFC 9728, RFC 8414, CIMD draft-03, RFC 7636, RFC 8707, RFC 9068, RFC 9207, RFC 7662, RFC 6750 | independent (MCP Go SDK client and server, golang-jwt) + fixture introspection | single instance | `TestInteropMCPSDK` | pass |
| Enterprise-managed MCP authorization with the MCP Go SDK (`extauth.EnterpriseHandler`): ID token → ID-JAG at the IdP (no `connector_id`), ID-JAG → access token at the MCP server's authorization server (JWT bearer), tool call; three pairings: Dex IdP → Dex AS; independent IdP (golang-jwt) → Dex AS, which also refuses the independent IdP's ID-JAGs for another audience, client or resource, expired, without `jti`, typed `JWT` or with scope beyond the source; Dex IdP → independent AS (golang-jwt, draft-06 §5 checks: `typ`, issuer, audience, `client_id` at the AS, resource, `jti` single use) naming the signed-in user | MCP SEP-990 (SDK v1.9.1), ID-JAG draft-06, RFC 8693, RFC 7523 | independent client (MCP Go SDK); independent IdP and AS fixtures (golang-jwt), Dex-to-Dex | single instance each | `TestInteropMCPEnterpriseSDK` | pass |
| ID-JAG issuance from a Dex ID token without `connector_id`: the connector comes from the client's own verified ID token; the client's `allowedConnectors` and the derived connector's `grantTypes` still apply; another client's or a tampered ID token refused (`Invalid subject_token.`) | ID-JAG draft-06, #15 | Dex | single instance | `TestIDJAGConnectorFromIDToken`, `TestTokenExchangeIDJAGRejected`, `TestInteropMCPEnterpriseSDK` | pass |
| Signing-key rotation across replicas with their own local signers: one replica rotates; both sign with the new key and publish old and new keys; tokens from before and after verify against either replica's JWKS (golang-jwt) and a key set cached before the rotation (go-oidc refetch on unknown `kid`); ID tokens verify; a refresh token from before the rotation works; once its verification window has passed, the other replica's rotation retires the old key everywhere | RFC 7517, RFC 9068, OIDC Core 1.0 §10.1 | independent (x/oauth2, go-oidc, golang-jwt), Dex-to-Dex replicas | two replicas: memory (simulated), Postgres 16, MySQL 8.0, ent (Postgres), etcd 3.5 | `TestInteropKeyRotationAcrossReplicas` | pass |
| Provider profiles from sanitized fixtures: discovery has what ChatGPT and Claude require (`client_id_metadata_document_supported`, `S256`, `iss`, `private_key_jwt` and `none` (the latter required for Claude per Anthropic's documentation, not observed), `offline_access`); ChatGPT-shaped CIMD client (`/oauth/client.json`, `/oauth/jwks.json`, `token_endpoint_auth_methods_supported`) with `private_key_jwt` and `resource` on the token request, redirect to its documented callback with `iss`, redemption without an assertion refused; Claude Code-shaped public client on a loopback port, refresh rotation, rotated token `invalid_grant`, other path refused; Anthropic-shaped managed-agent WAG redeemed once, replay and over-long lifetime refused | CIMD draft-03, RFC 8252, RFC 7523, WAG draft-02, vendor documentation | fixture (documented shapes, [testdata](../../server/testdata/agent-identity/README.md)) | single instance | `TestInteropProviderProfiles` | pass |
| Runnable examples: the `dex` binary started with `examples/agent-identity` (ports moved only): Dex IdP issues an ID-JAG that a second Dex redeems and introspects; a WAG redeemed without a client; a user's token for the assistant, a delegation recorded over gRPC and the delegated exchange with `act` | ID-JAG draft-06, WAG draft-02, RFC 8693, #12 | Dex-to-Dex (binary, configuration files), fixture HTTP client and WIP | two processes / one process with gRPC | `TestAgentIdentityExamples` | pass |

## Untested roles

These roles depend on features that are not implemented yet. They stay
untested until their issue adds passing rows.

| Role | Depends on |
| --- | --- |
| Rich Authorization Requests, step-up | #16, #17 |

## Live vendor integrations

None has been executed. ChatGPT/Claude-style CIMD clients and Anthropic WAG
remain **untested** until a run against real beta access has been recorded.
Recorded fixtures and mocked responses do not count as live integration;
the provider-profile rows above are fixture evidence.

| Integration | Status | Procedure |
| --- | --- | --- |
| Anthropic managed agents, WAG redemption | untested (no beta access) | below |
| Claude (hosted apps, Claude Code) as MCP client with CIMD | untested | below |
| ChatGPT apps as MCP client with CIMD and `private_key_jwt` | untested | below |

A live run is explicitly invoked and recorded; nothing runs against a
vendor by default.

- **WAG.** Deploy Dex over HTTPS with the trust entry and workload grant of
  [wag.md](wag.md#provider-profile-anthropic-managed-agents-beta). Have the
  managed agent obtain a WAG for Dex and pass it, within its 45 seconds, to

  ```sh
  DEX_LIVE_ISSUER=https://dex.example.com DEX_LIVE_RESOURCE=https://api.example.com \
  DEX_LIVE_WAG=<the WAG> DEX_LIVE_RS_ID=<introspection client> DEX_LIVE_RS_SECRET=<secret> \
    go test ./server -run TestInteropLiveWAG -v
  ```

  The test logs the provider's issuer, header, lifetime and claim names,
  the redemption result and the introspection, never a token; it checks
  that the grant is single use. Without the variables it is skipped.
- **CIMD clients.** Deploy Dex over HTTPS with `clientIDMetadataDocuments`
  enabled (and the ChatGPT document URL in `confidentialClients` for
  `private_key_jwt`), an MCP server whose protected resource metadata names
  Dex, and a resource with an `authorization_code` grant for the client's
  document URL. Connect the server in the vendor's client and call a tool.
  Record the client and its version, the date, Dex's discovery document,
  the audit events of the run (they hold no tokens) and the result.

A run is added to the matrix with evidence **live**, the client or provider
version and the date, only from such a record.

## Known limitations of the baseline

- Network, JWKS and upstream identity providers are simulated in-process
  (`httptest`); the mock connector stands in for an upstream IdP.
- Signing-key rotation is driven by a test clock for the signers; the
  replicas' own time is real.
- The MCP Go SDK sends no client secret for metadata-document clients, and
  `golang.org/x/oauth2` auto-detects the client authentication style: its
  first attempt for a public client is HTTP Basic with an empty secret,
  which Dex answers with `invalid_client`; the retry with `client_id` in the
  body succeeds. Both are client behaviors, visible as one failed `token`
  audit event per redemption.
- The vendor documentation does not publish complete metadata documents
  (ChatGPT's signing algorithm and `grant_types`, Claude's `grant_types`);
  the fixtures fill them as marked in each file.
- Interoperability fixes found by #15: standard ID-JAG clients send no
  `connector_id`, so Dex now takes the connector from the client's own ID
  token; Anthropic documents that Claude uses a metadata document only when
  `none` is in `token_endpoint_auth_methods_supported`, which Dex now
  advertises. That client behavior is vendor-reported: the MCP Go SDK, the
  only MCP client tested, uses a metadata document regardless.
- The two-replica run without `DEX_ETCD_ENDPOINTS` uses shared in-process
  memory and is reported as simulated.
