# Troubleshooting

An index from what a client or the log shows to the likely cause and the
fix. The linked documents have the complete error tables.

Where to look:

- The OAuth error code in the response (`error`), and its
  `error_description`.
- The audit event of the request: a log record with the message `audit`,
  whose `reason` is the OAuth error code ([audit.md](audit.md)).
- Log lines with a `reason` attribute, quoted below. They name causes the
  response hides on purpose, such as why a client assertion failed.

After an upgrade from upstream Dex, check [upgrading.md](upgrading.md)
first: many of the errors below are new behavior.

## Token endpoint

| Error | Likely cause | Fix | Details |
| --- | --- | --- | --- |
| `401 invalid_client` | Wrong or missing credentials; a client registered without `public: true` and without a secret; a public client where a grant needs a confidential one; a method the client's `authentication.methods` excludes | Mark secretless clients `public: true`; send the secret in one place; register a confidential client for service use | [client-authentication.md](client-authentication.md#behavior-changes) |
| `401 invalid_client`, log `client assertion rejected` | `private_key_jwt` failed. The `reason` says why: `invalid_audience` (`aud` must be Dex's issuer, not the token URL), `issuer_subject_mismatch`, `invalid_signature` (also when the keys cannot be fetched, logged as `client keys unavailable`), `disallowed_algorithm`, `incompatible_type`, `missing_claim` (`jti`), `expired`, `not_yet_valid`, `lifetime_too_long` (`exp` more than 10 minutes ahead), `malformed_assertion`, `method_not_allowed`, `replayed`, `private_key_jwt_unavailable` | Fix the assertion as the reason says; sign a new assertion with a new `jti` per request | [client-authentication.md](client-authentication.md#private_key_jwt) |
| `400 invalid_request` | A parameter repeated (only `resource` and `audience` may repeat); credentials sent twice; no `grant_type` | Send each parameter once | [client-authentication.md](client-authentication.md#behavior-changes) |
| `invalid_target` | `resource` is not a configured resource, the client has no grant for it with this grant type, it is malformed, or more than one was sent. Also with no resources configured at all | Register the resource and a grant for the client and grant type | [resources.md](resources.md#requesting-a-token) |
| `invalid_target` on code redemption or refresh | `resource` differs from the one the code or refresh token was approved for; or the refresh token was issued without a resource | Omit `resource`, or repeat the approved one; authorize again for a new resource | [resources.md](resources.md#refresh-tokens) |
| `invalid_scope` | No resource scope, a scope outside the client's grant, an identity scope with `resource`; on refresh, a scope that was not approved | Request only granted scopes | [resources.md](resources.md#requesting-a-token) |
| `invalid_grant` on code redemption | Code expired (10 minutes), already used, `redirect_uri` or PKCE mismatch, the code was issued to another client or client source, or the resource grant no longer covers the approved scopes | Start a new authorization; check the redirect URI and verifier | [resources.md](resources.md#authorization-codes) |
| `invalid_grant` on refresh, log `refresh token reuse detected, grant revoked` | A replaced refresh token was presented after `reuseInterval`: concurrent refreshes, or a retry after a lost response. The grant is revoked | Refresh one token from one place; keep `reuseInterval` (default `3s`) | [resources.md](resources.md#rotation-and-reuse) |
| `invalid_grant` on refresh | A later authorization for the same client replaced the token; the session of a session-bound client ended; no resource scope remains under the current grant; an authorization control revoked or disabled the principal | Sign in again; check the resource grant and controls | [resources.md](resources.md#refresh-tokens), [lifecycle.md](lifecycle.md#enforcement-points) |
| `unauthorized_client` | The grant type is not allowed for the client (also for metadata clients), or an authorization control disabled the client | Allow the grant; `ENABLE` the client | [lifecycle.md](lifecycle.md#lifecycle-matrix) |
| `invalid_grant` for an ID-JAG or WAG | The assertion was rejected. The reason is in the log and audit: `untrusted_issuer`, `tenant_mismatch`, `unexpected_type`, `disallowed_algorithm`, `invalid_signature`, `invalid_audience`, `expired`, `not_yet_valid`, `lifetime_too_long`, `missing_claim`, `unmapped_subject`, `malformed_assertion` | Match the trust entry: exact issuer, tenant, key, audience | [assertion-trust.md](assertion-trust.md#verification), [id-jag-acceptance.md](id-jag-acceptance.md#errors), [wag.md](wag.md#errors) |
| `access_denied` for an ID-JAG | The client has no grant naming the ID-JAG's issuer and tenant as an `idJAG` source for the resource. A source without `tenant` does not match a tenant-scoped issuer | Add a source per issuer and tenant | [id-jag-acceptance.md](id-jag-acceptance.md#configuration) |
| `503 temporarily_unavailable`, `Retry-After: 30`, log reason `keys_unavailable` | The trusted issuer's `jwksURI` is unreachable and no cached key verifies the assertion | Restore the key endpoint; the client retries | [assertion-trust.md](assertion-trust.md#key-sets) |
| `503 temporarily_unavailable` for a metadata client | Its document cannot be fetched and no cached copy may be used | See [Client ID Metadata Documents](#client-id-metadata-documents) | [client-metadata.md](client-metadata.md#caching) |
| `400 invalid_dpop_proof` | The DPoP proof is invalid: `htm`/`htu` do not match the request, `iat` outside `proofLifetime`, a reused `jti`, a key other than the bound one, or no proof where the client, resource or bound token requires one | Send a fresh proof per request, signed by the bound key | [dpop.md](dpop.md#proof-checks) |
| `400 use_dpop_nonce` | `requireNonce` is set and the proof has no current nonce | Retry with the nonce from the `DPoP-Nonce` header | [dpop.md](dpop.md#server-nonces) |
| `invalid_request` with a DPoP proof | A proof for a grant or target that cannot bind (ID-JAG target without `dpop: true`, JWT bearer redemption); a DPoP-bound subject token in a resource exchange | Leave out the proof, or use the JWT-DPoP grant | [dpop.md](dpop.md#which-grants-bind-tokens), [id-jag-dpop.md](id-jag-dpop.md#error-codes) |
| `invalid_request` in a token exchange | No exchange source for the subject token's resource or connector, an inactive or foreign subject token, a chain longer than four hops | Add the exchange source to the resource grant | [token-exchange.md](token-exchange.md#errors) |
| `invalid_authorization_details` | Details that are malformed, of an unknown type, beyond the grant, or sent to a grant that does not support them | Send details only for types the resource lists | [rar.md](rar.md) |
| `500 server_error` | Storage, replay store or signing keys unavailable. Dex fails closed | Check storage; the log names the failing step | [replay-protection.md](replay-protection.md#observability) |

## Authorization endpoint

Errors after the client and redirect URI are verified are redirected to the
client with `state` and `iss`. Earlier failures are shown as a page.

| Error | Likely cause | Fix | Details |
| --- | --- | --- | --- |
| `invalid_target` | `resource` is not configured, or the client has no `authorization_code` grant for it | Register the resource and grant | [resources.md](resources.md#interactive-authorization) |
| `invalid_scope` | A resource scope without `resource`, or outside the grant; identity scopes without `openid` | Send `resource`; request granted scopes | [resources.md](resources.md#interactive-authorization) |
| `invalid_request` | A resource request without S256 PKCE, or with a `response_type` other than `code`; a malformed `max_age` | Use the code flow with S256 | [resources.md](resources.md#interactive-authorization) |
| `request_uri_not_supported` | The client sent `request_uri` (OIDC Core §6.2). Discovery states `request_uri_parameter_supported: false` | Send the parameters directly | [upgrading.md](upgrading.md#authorization-endpoint) |
| `request_not_supported` | The client sent a `request` object | Send the parameters directly | |
| `login_required` | `prompt=none` without a usable session; another user than the `id_token_hint` user is signed in | Retry without `prompt=none`; drop a stale hint | [step-up.md](step-up.md#requests) |
| `unmet_authentication_requirements` | `acr_values` that no configured connector or MFA can meet, a stale upstream `auth_time` | Configure `authenticationContext`; see the outcomes table | [step-up.md](step-up.md#outcomes) |
| `access_denied` | The user denied consent, or an authorization control disables the principal or client | Expected; or `ENABLE` the target | [lifecycle.md](lifecycle.md#lifecycle-matrix) |
| `400` or `503` page for a metadata client | Invalid client ID, `redirect_uri` not in the document, document unavailable | See [Client ID Metadata Documents](#client-id-metadata-documents) | [client-metadata.md](client-metadata.md#errors) |

**Consent page every time.** Expected when:

- sessions are disabled (`DEX_SESSIONS_ENABLED`): Dex remembers no consent;
- the request asks for more scope on the resource than was approved;
- the request carries authorization details, which are approved per request;
- the client is a metadata client with a loopback redirect, or its document
  changed (a new version asks again);
- the request is a device authorization.

`skipApprovalScreen` does not skip the approval of an API resource
([resources.md](resources.md#interactive-authorization)).

**Consent page shown again after approving.** A metadata client's document
changed between showing the page and the approval, for example because
replicas hold different cached copies. Dex shows the page for the current
version. If it keeps changing, the document varies between fetches; fix it
at the client's host ([client-metadata.md](client-metadata.md#consent)).

**Approval page lacks the resource or the device warning.** A custom
`approval.html` from upstream Dex. Update it ([templates.md](templates.md)).

## Device flow

| Error | Likely cause | Fix | Details |
| --- | --- | --- | --- |
| `401 invalid_client` on a poll | The poll has no `client_id`, or a confidential client polls without its credentials | Authenticate on every poll | [device-flow.md](device-flow.md#binding) |
| `invalid_grant` on a poll | Another client, or the same client ID from another source, polls the code; the code is unknown; the tokens were already released; the resource policy changed since the approval | Poll with the client the code was issued to | [device-flow.md](device-flow.md#binding) |
| `expired_token` | The device code expired, or was written by an earlier version | Start the flow again | [device-flow.md](device-flow.md#upgrading) |
| `access_denied` on a poll | The user refused, or withdrew consent before the release | Start again if intended | [device-flow.md](device-flow.md#refusal) |
| `unauthorized_client` at `/device/code` | The device code grant is not in `oauth2.grantTypes`, or not allowed for the client | Enable the grant | [device-flow.md](device-flow.md#device-authorization-errors) |
| `400 invalid_request` at `/device/code` | Credentials in the query string, or an unparsable body | Send credentials in the body or Basic header | [device-flow.md](device-flow.md#device-authorization-errors) |
| `429` at the user-code page | Too many invalid codes from one address. Behind an untrusted proxy all users share its allowance | Configure `web.clientRemoteIP` | [device-flow.md](device-flow.md#user-code-entry-limits) |
| `403` at the user-code page | The code was posted from another site | Enter the code on Dex's own page | [device-flow.md](device-flow.md#phishing) |
| Approval "does nothing", the user is asked for the code again | The approval link was opened in another browser than the one that entered the code | Enter the code in the browser that approves | [device-flow.md](device-flow.md#phishing) |

## Introspection

| Response | Likely cause | Fix | Details |
| --- | --- | --- | --- |
| `401 invalid_client` | The caller sent no or wrong credentials, or is a public client | Use a confidential client | [introspection.md](introspection.md#how-a-request-is-decided) |
| `403 unauthorized_client`, log `introspection denied: client has no introspection permission` | No `authorization.introspection.enabled` | Add the policy | [introspection.md](introspection.md#configuration) |
| `{"active":false}`, log `introspection: token not visible to caller` | The token's client or resource is not listed. Resource-bound tokens need `accessTokenResources`; refresh tokens need `refreshTokenClients` | List it | [introspection.md](introspection.md#how-a-request-is-decided) |
| `{"active":false}` | Expired; revoked or disabled by a control; replaced by a later authorization; session of a session-bound client ended; resource, client or grant removed; a metadata client whose document fails terminally | Check the token's state; none of these is an error of the caller | [lifecycle.md](lifecycle.md#enforcement-points), [resources.md](resources.md#introspection) |
| `500 server_error` | Storage or signing keys unavailable. Never reported as inactive | Check storage | [introspection.md](introspection.md#how-a-request-is-decided) |

## Client ID Metadata Documents

The log line `client metadata rejected` carries the `reason`:

| Reason | Cause |
| --- | --- |
| `invalid_client_id_url` | Not an `https` URL with a path, has a query or fragment, longer than 384 characters |
| `metadata_client_not_allowed` | The URL is in neither `allowedClients` nor `allowedDomains`; nothing was fetched |
| `reserved_client_id_url` | The URL equals Dex's issuer, a resource, a trusted issuer or a configured ID-JAG audience |
| `metadata_disallowed_destination` | The host resolves to a non-public address (SSRF protection) |
| `metadata_untrusted_certificate` | The host's certificate does not verify |
| `metadata_redirect` | The URL answers with a redirect; serve the document directly |
| `metadata_unexpected_status` | A status other than `200` (`403`, `408`, `429` and `5xx` are transient) |
| `metadata_content_type`, `metadata_too_large` | Not JSON, or more than 5 KiB |
| `metadata_malformed` | Invalid JSON, duplicate members, no `client_id` |
| `metadata_client_id_mismatch` | `client_id` in the document differs from the URL. Revokes the client's grants |
| `metadata_invalid_redirect_uris` | A redirect URI that is not `https` or `http` on loopback, or not ASCII |
| `metadata_forbidden_property` | A `client_secret`, or private or symmetric keys in `jwks` |
| `metadata_unusable_authentication` | A shared-secret method, both `jwks` and `jwks_uri`, `private_key_jwt` without keys or not in `confidentialClients` |
| `metadata_unsupported_grant_or_response_types` | No grant or response type left after the policy |
| `metadata_fetch_failed` | A network failure or timeout (transient); a host name that does not exist (terminal) |
| `metadata_fetch_capacity`, `reserved_client_id_check_failed` | Transient: fetch slots busy, or the resource store could not be read |

Terminal reasons answer `401 invalid_client`, transient ones
`503 temporarily_unavailable`. A failure is remembered for 30 seconds per
URL, so a fixed document takes effect after that
([client-metadata.md](client-metadata.md#document-rules),
[client-metadata.md](client-metadata.md#caching)).
