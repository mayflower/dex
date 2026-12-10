# Client authentication

Tracking: [mayflower/dex#1](https://github.com/mayflower/dex/issues/1) · Implemented in
[mayflower/dex#18](https://github.com/mayflower/dex/issues/18) and
[mayflower/dex#6](https://github.com/mayflower/dex/issues/6) (`private_key_jwt`).

Dex authenticates OAuth 2.0 clients ([RFC 6749 §2.3](https://www.rfc-editor.org/rfc/rfc6749.html#section-2.3))
in one shared component, `server/clientauth`. The token endpoint, the device
authorization endpoints and the introspection endpoint use it; none of them
parses credentials itself.

## Supported methods

| Method | How the client presents it | Result |
| --- | --- | --- |
| `client_secret_basic` | HTTP `Authorization: Basic` header with the URL-encoded client ID and secret | Confidential client authenticated |
| `client_secret_post` | `client_id` and `client_secret` form parameters | Confidential client authenticated |
| `private_key_jwt` | `client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer` and a signed `client_assertion` ([RFC 7523 §2.2](https://www.rfc-editor.org/rfc/rfc7523.html#section-2.2)) | Confidential client authenticated |
| `none` | `client_id` form parameter only | Public client **identified**, not authenticated |

The component returns the resolved client, the method used and whether the
client was *authenticated*. Only a confidential client that proved possession
of its secret or private key is authenticated. A public client is never authenticated, even
when it presents a secret that matches its registration: it cannot keep that
secret confidential.

Each grant declares what it requires:

| Grant / endpoint | Requirement |
| --- | --- |
| `client_credentials` | Authenticated confidential client |
| `authorization_code`, `refresh_token`, `password`, `token-exchange` | Authenticated confidential client, or an identified public client |
| ID-JAG issuance (`token-exchange` with `requested_token_type=…id-jag`) | Authenticated confidential client |
| Resource token exchange (`token-exchange` with `resource`, [token-exchange.md](token-exchange.md)) | Authenticated confidential client |
| `device_code` polling | Authenticated confidential client, or an identified public client; only the client the device code was issued to ([device-flow.md](device-flow.md)) |
| `/device/code` | Authenticated confidential client, or an identified public client |
| Device callback (browser) | No client credentials; the client authenticates when it polls |

## Behavior changes

The following requests were accepted by earlier Dex versions and are now
rejected. [upgrading.md](upgrading.md) collects the behavior changes of all
features.

| Request | Before | Now | Configuration correction |
| --- | --- | --- | --- |
| A client registered **without** `public: true` and **without** a secret sends only `client_id` (or an empty `client_secret`) | Accepted: the empty registered secret matched the empty supplied secret | `401 invalid_client` | Mark the client `public: true` if it cannot keep a secret, or give it a secret and send it |
| Credentials in the `Authorization: Basic` header **and** a `client_secret` form parameter | Basic header silently won | `400 invalid_request` | Send the secret in one place only |
| `Authorization: Basic` names one client and the `client_id` form parameter another | Basic header silently won | `400 invalid_request` | Send one client identifier |
| A credential parameter (`client_id`, `client_secret`, …) is repeated | First value used | `400 invalid_request` | Send each parameter once |
| A malformed `Authorization: Basic` header (bad base64, no `:`, bad percent-encoding), also together with form credentials | Header ignored, form credentials used | `401 invalid_client` | Fix or drop the header |
| `client_assertion` / `client_assertion_type` parameters alongside a secret | Ignored | `400 invalid_request` | Use one method |
| `client_assertion` from a client that has no `private_key_jwt` registration | Ignored | `401 invalid_client` | Register the client's keys (below) or drop the assertion |
| A public client that has a registered secret uses `client_credentials` with that secret | `400 unauthorized_client` from the grant | `401 invalid_client` from the shared authentication phase | Register a confidential client for service use |
| A device polls `grant_type=…device_code` without `client_id`, or a confidential client polls without its credentials | Accepted: the device code identified the request | `401 invalid_client` | Send the client's authentication with every poll (RFC 8628 §3.4) |
| A client polls a device code issued to another client | Accepted | `invalid_grant` | — |
| A single-valued token-endpoint parameter (`grant_type`, `scope`, `code`, `subject_token`, …) is repeated | First value used | `400 invalid_request` | Send each parameter once; only `resource` and `audience` may repeat |

A public client without a secret that sends `Authorization: Basic` with an
empty password (as `golang.org/x/oauth2` does with `AuthStyleInHeader` and no
secret) is still accepted: like `client_id` alone, it identifies the client
and proves nothing.

Parameters sent without a value are treated as if they were omitted, as
RFC 6749 §3.1 and §3.2 require: `client_secret=` next to Basic credentials,
or an empty `client_assertion_type`, no longer counts as a second method. A
token request without `grant_type`, and a `client_assertion` without
`client_assertion_type`, now get `400 invalid_request` (a missing
parameter) instead of `unsupported_grant_type` and `invalid_client`. At the
token endpoint and the introspection endpoint every parameter may appear
once; only `resource` (RFC 8707) and `audience` (RFC 8693) may repeat, and a
repeated `authorization_details` is `invalid_authorization_details`
(RFC 9396).

The token and introspection endpoints send every `401 invalid_client` with
`WWW-Authenticate: Basic realm="dex"`, the challenge for the only
`Authorization` scheme a client authenticates with (RFC 6749 §5.2). They set
it with `clientauth.Challenge`. A failed authentication always answers
`Invalid client credentials.`: an unknown client, a wrong credential, a
method the client may not use and a public client where authentication is
required cannot be told apart, so the response does not reveal which clients
exist or how they are registered.

Error responses never echo credential values. Storage failures while resolving
a client return `500 server_error` and never fall back to treating the client as
public.

## Method policy per client

A client may restrict the methods it accepts with `authentication.methods`.
Without it the methods follow from the registration as before: a public
client uses `none`, a client with a secret uses `client_secret_basic` or
`client_secret_post`. With it, any other method is rejected with
`401 invalid_client`, also when the presented credentials would be correct.
A client registered for `private_key_jwt` only cannot fall back to a secret.

```yaml
staticClients:
- id: billing-service
  name: Billing
  authentication:
    methods: [private_key_jwt]
    # Either inline keys …
    jwks:
      keys:
      - kty: EC
        crv: P-256
        kid: billing-2026-01
        x: f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU
        "y": x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0   # quote "y": YAML reads a bare y as true
    # … or a key URL (not both):
    # jwksURI: https://billing.example.com/.well-known/jwks.json
    signingAlgs: [ES256]   # optional; default: every asymmetric algorithm below
```

The same policy is available through the gRPC API
(`Client.authentication`, `UpdateClientReq.authentication` /
`clear_authentication`). A client created through the API with
`private_key_jwt` as its only method gets no generated secret.

Configuration is validated at startup and on every API write:

- methods are `none`, `client_secret_basic`, `client_secret_post` or
  `private_key_jwt`; `none` only for public clients, `private_key_jwt` only
  for confidential ones, secret methods only with a registered secret;
- `private_key_jwt` needs exactly one of `jwks` and `jwksURI`; keys and
  algorithms without `private_key_jwt` are rejected;
- `jwks` holds public keys only, at most 16;
- `jwksURI` is `https` (plain `http` only for loopback hosts);
- `signingAlgs` are among RS256/384/512, PS256/384/512, ES256/384/512 and
  EdDSA. `none` and HMAC algorithms are never accepted.

## private_key_jwt

Dex verifies a client assertion as RFC 7523 §3 requires, with the changes of
RFC 10070 §4. The checks, in order, all fail with `401 invalid_client`; the
reason is logged (`client assertion rejected`, `reason=…`) and never returned:

| Check | Source |
| --- | --- |
| The client is registered for `private_key_jwt`, is confidential, and the endpoint has the authenticator configured | Local policy |
| The assertion is a JWS in compact serialization (the JSON serialization is rejected) | RFC 7519 §7.2 |
| The JWS uses an allowed asymmetric algorithm (the client's `signingAlgs`, else the global list); exactly one signature | RFC 7523 §3; RFC 8725 §3.1 |
| `typ` is absent, `JWT`, or `client-authentication+jwt` (`application/` prefix allowed). Other explicit types, such as `oauth-id-jag+jwt` or `at+jwt`, are rejected | RFC 10070 §4; RFC 8725 §3.11 |
| The signature verifies with a key registered for the client. `kid`, `alg` and `use` must match when present. `jku`, `x5u`, `jwk` and `x5c` headers are ignored | RFC 7523 §3 item 9 |
| `iss` and `sub` both equal the client ID | RFC 7523 §3 items 1–2 |
| `aud` is Dex's issuer as its **only** value (string or one-element array). The token endpoint URL is not accepted | RFC 10070 §4 |
| `exp` is present and not past; `nbf` and `iat`, if present, are not in the future (one minute of clock skew). Each is a JSON number, not necessarily an integer, between 0 and 253402300799 (year 9999); a string or an out-of-range value rejects the assertion | RFC 7523 §3 items 4–6; RFC 7519 §2 |
| `jti` is present and has not been used before by this client | RFC 7523 §3 item 7 |

The logged reasons:

| Reason | Meaning |
| --- | --- |
| `private_key_jwt_unavailable` | the endpoint has no issuer, key resolver or replay store configured for `private_key_jwt` |
| `method_not_allowed` | the client is public or not registered for `private_key_jwt` |
| `malformed_assertion` | larger than 16 KiB, not a compact JWS with one signature, an unparseable payload, a `jti` longer than the replay store allows, or replay state that cannot be prepared |
| `disallowed_algorithm` | a JWS algorithm the client (or the global list) does not allow |
| `incompatible_type` | an explicit `typ` other than `JWT` or `client-authentication+jwt` |
| `invalid_signature` | no registered key verifies the signature, or the keys are unavailable |
| `issuer_subject_mismatch` | `iss` or `sub` is not the client ID |
| `invalid_audience` | `aud` is not Dex's issuer as its only value |
| `missing_claim` | no `exp` or no `jti` |
| `expired` | `exp` is past, beyond the clock skew |
| `lifetime_too_long` | `exp` is more than 10 minutes ahead |
| `not_yet_valid` | `nbf` or `iat` is in the future, beyond the clock skew |
| `replayed` | the `jti` was already consumed |

Local requirements beyond the RFCs:

| Requirement | Value | Why |
| --- | --- | --- |
| `jti` | required | RFC 7523 makes it optional; Dex needs it for replay protection |
| Maximum `exp` | now + 10 minutes | bounds how long replay state is kept |
| Maximum assertion size | 16 KiB | bounds work on unverified input |
| A `client_id` parameter, if sent | must equal `iss` | `400 invalid_request` otherwise |
| Assertion plus `client_secret` or Basic credentials | rejected | `400 invalid_request`; one method per request |

### Replay protection

An assertion is single-use. Its `jti` is recorded in the shared replay store
([replay-protection.md](replay-protection.md), profile `client_assertion`) when
the operation completes: after the grant has validated the request and before
it changes state (code redemption, refresh rotation, token issuance), after the
caller check on introspection, when the device code is created and on every
device poll (a `private_key_jwt` device signs a new assertion per poll). An
assertion presented to a request that fails earlier is not consumed. Two
concurrent presentations of one assertion, also on different replicas sharing
storage, result in exactly one success. A replay store failure returns
`500 server_error` and never accepts the assertion.

### Key retrieval (`jwksURI`)

Keys from a `jwksURI` are fetched with a 5 s timeout, without following
redirects, and with a 64 KiB response limit. A fetched key set is cached for
10 minutes. When a signature does not verify with the cached keys, Dex
refetches once to pick up a rotated key, at most every 30 seconds per URL, so
assertions with unknown keys cannot drive traffic to the client's server. The
fetch does not depend on the request that triggered it: a caller that
disconnects cannot make it fail. When refetches fail, the last key set stays
in use for at most 30 minutes (three cache periods) after its last successful
fetch; then the client's assertions fail until its key endpoint answers again,
so a client can withdraw a key by taking its endpoint down. A key set that
cannot be fetched, or that contains private keys, fails the request with
`invalid_client`. The HTTP transport can be replaced in the server
configuration (`ClientKeysHTTPClient`); the timeout and the redirect rule
apply to it as well.

`jwksURI` values of registered clients are set by administrators. Dex does not
restrict the addresses they resolve to, so an internal key service works. Key
URLs from client metadata documents are fetched with the restricted client of
[client-metadata.md](client-metadata.md#fetching).

### Device flow

`/device/code` authenticates the client, including `private_key_jwt`, and
the device code is bound to that client and its source. The client
authenticates again, with its own credentials, every time it polls the token
endpoint (RFC 8628 §3.4); a confidential client without them gets
`invalid_client`, and another client gets `invalid_grant`. The browser-side
device callback carries no client credentials and no longer needs any: it
only records the user's approval, and the tokens are issued to the polling
client. Nothing the client presented is stored. Earlier versions stored the
client secret with the device request, authenticated the client at the
callback with it and released the tokens to any poll with the device code
([device-flow.md](device-flow.md#upgrading)).

### Client metadata documents

Clients are resolved through the shared client lookup
([client-metadata.md](client-metadata.md)): registered clients first, then,
when enabled, Client ID Metadata Documents. A metadata failure that is
temporary returns `503 temporarily_unavailable`; any other returns
`401 invalid_client`. The key URLs of metadata clients are fetched with the
restricted HTTP client.

`clientauth.AuthenticationFromMetadata` derives a policy from client metadata
as draft-ietf-oauth-client-id-metadata-document-03 §5 specifies: the plural
`token_endpoint_auth_methods_supported` takes precedence; a singular
`token_endpoint_auth_method` must then be one of its values; without either the
method is `none`; shared-secret methods and `jwks` together with `jwks_uri` are
rejected, and so is a `jwks` with private or symmetric keys, whatever the
method (§4.1).

### Discovery

`token_endpoint_auth_methods_supported` lists `client_secret_basic`,
`client_secret_post`, `private_key_jwt` and, last, `none` for public clients
(registered clients, and [metadata clients](client-metadata.md), which
always use S256 PKCE). Anthropic
documents that Claude uses a metadata document only when `none` is listed.
`introspection_endpoint_auth_methods_supported` lists the three
authenticating methods;
`token_endpoint_auth_signing_alg_values_supported` and
`introspection_endpoint_auth_signing_alg_values_supported` list the asymmetric
algorithms above.

### Audit

Token events record `client.auth_method=private_key_jwt`. A failed assertion
produces a `failure` event with reason `invalid_client`. The assertion itself
is never logged.
