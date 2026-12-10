# Sender-constrained tokens with DPoP (RFC 9449)

Tracking: [mayflower/dex#13](https://github.com/mayflower/dex/issues/13) · Part of
[mayflower/dex#1](https://github.com/mayflower/dex/issues/1).

A DPoP-bound access token is useless without the private key of the client
that obtained it. The client proves possession of the key with a signed
*proof* (a `dpop+jwt`) on every request. DPoP applies to every access token
request, regardless of grant type (RFC 9449 §5): whenever a token request
carries a proof, Dex binds the tokens it issues to that key
([which grants bind tokens](#which-grants-bind-tokens)):

- the access token carries the key's RFC 7638 thumbprint as `cnf.jkt`;
- the ID token issued with it carries the same `cnf.jkt`. Relying parties
  ignore the claim, but Dex never accepts such an ID token as a bearer
  credential at introspection or UserInfo;
- the token response says `token_type: DPoP`;
- the refresh token is stored with the thumbprint and is redeemed only with
  a proof of the same key.

DPoP is **on by default**. A client that sends no proof gets bearer tokens as
before, so existing clients are unaffected. Clients and resources can require
DPoP.

## Client flow

1. Optionally bind the authorization code to the key: send
   `dpop_jkt=<thumbprint>` with the authorization request (RFC 9449 §10). The
   code is then redeemed only with a proof of that key. PKCE (S256 for
   resource requests) and client authentication stay required. With
   `dpop_jkt`, and for clients that require DPoP, the authorization request
   must use `response_type=code`: tokens from the front channel cannot be
   bound.
2. Redeem the code at the token endpoint with a `DPoP` header:

   ```http
   POST /dex/token HTTP/1.1
   Host: dex.example.com
   Authorization: Basic …                 (confidential clients; DPoP does not replace it)
   DPoP: eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7…
   Content-Type: application/x-www-form-urlencoded

   grant_type=authorization_code&code=…&code_verifier=…&redirect_uri=…
   ```

   ```json
   {"access_token": "eyJ…", "token_type": "DPoP", "expires_in": 600, "refresh_token": "…"}
   ```

3. Refresh with a fresh proof of the **same** key. A bound refresh token
   presented without a proof fails with `invalid_dpop_proof`, with a proof
   of another key with `invalid_grant`. Neither attempt rotates the token.
4. Call resources with `Authorization: DPoP <token>` and a proof that also
   carries `ath`, the hash of the access token.

A client authentication key (`private_key_jwt`) and the DPoP key are
independent; they may be the same key or different ones.

### Key continuity

RFC 9449 §5 requires key continuity on refresh for public clients only. Dex
enforces it for **every** client: a refresh token is bound to the key it was
first used with, for public and confidential clients alike. This is stricter
than the RFC. A refresh token issued without DPoP becomes bound by its first
refresh with a proof; from then on that key is required. A refresh that fails
after this first binding, for example because the upstream identity provider
is unavailable, takes the binding back. Whoever holds an unbound refresh token
can bind it to their own key; that is no worse than holding a bearer refresh
token, which can be rotated away from its owner. Binding does not replace
rotation: a public client's bound refresh token still rotates on every
refresh ([resources.md](resources.md#rotation-and-reuse)).

## Proof checks

Every proof is checked as RFC 9449 §4.3 prescribes:

| Check | Rule |
| --- | --- |
| Header | exactly one `DPoP` header, at most 8 KiB |
| `typ` | `dpop+jwt` |
| `alg` | an asymmetric algorithm from `dpop_signing_alg_values_supported`; never `none` or HMAC |
| `jwk` | a public key matching `alg` (RSA 2048 to 8192 bits, curve per `alg`); no private parts |
| Serialization | compact JWS only |
| Signature | verifies with the embedded key |
| `htm` | the request method, exactly |
| Claims | exactly one JSON object; anything after it is refused |
| `htu` | the endpoint URL Dex derives from its configured issuer, compared without query and fragment after RFC 3986 syntax- and scheme-based normalization (RFC 9449 §4.3): case of scheme and host, percent-encoding, dot segments (`/dex/./token` and `/dex/x/../token` name `/dex/token`), default port and empty path. An encoded slash (`%2F`) stays data, never a separator. Forwarded headers are never trusted. |
| `iat` | a NumericDate (RFC 7519 §2): a JSON number, also non-integer or in exponent notation (`1700000000.5`, `1.7e9`); a JSON string is refused. Not older than the proof lifetime (default 2 minutes), at most 1 minute in the future. |
| `jti` | present, at most 256 characters, accepted **once** across all replicas ([replay-protection.md](replay-protection.md), profile `dpop`) |
| `ath` | at resources (UserInfo): the base64url SHA-256 of the access token. The token endpoint does not use it. |
| `nonce` | when nonces are required: a current Dex nonce |

A refused proof answers `400 invalid_dpop_proof` at the token endpoint and
`401` with `WWW-Authenticate: DPoP error="invalid_dpop_proof"` at a resource.
When the proof cannot be judged because replay storage or Dex's signing keys
(needed to check a nonce) are unavailable, the answer is `500 server_error`,
never an invalid proof or a nonce challenge.
**A refused proof consumes nothing**: the authorization code stays
redeemable and the refresh token does not rotate. The proof's `jti` is
recorded together with the client assertion, after the proof, client
authentication, scopes and the credential's key binding have been checked and
before the grant itself runs; a request the grant then refuses has used its
proof, and a retry needs a fresh one (RFC 9449 §11.1).

## Server nonces

With `requireNonce: true` the token endpoint demands a server nonce
(RFC 9449 §8). A proof without a current nonce is answered with
`400 use_dpop_nonce` and a `DPoP-Nonce` header; the client retries with a
fresh proof carrying the nonce. Successful responses carry the next nonce.

A nonce is a short JWS (`typ: dpop-nonce+jwt`) signed with Dex's signing
keys. Every replica accepts the nonces of the others without shared nonce
state, and a client cannot predict one. Nonces are not single-use: the proof's
`jti` already is. A nonce is valid for the configured `nonceLifetime`. After
the lifetime is shortened, nonces issued under the longer lifetime are
rejected outright (`use_dpop_nonce`), even if they are younger than the new
lifetime; the client retries with the nonce of the challenge.

### Browser clients

When CORS is enabled (`web.allowedOrigins`), Dex adds `DPoP` to the allowed
request headers and exposes `DPoP-Nonce` and `WWW-Authenticate`, so browser
clients can send proofs and read nonces and challenges.

## Configuration

```yaml
oauth2:
  dpop:
    # disabled: true           # ignore DPoP headers; every token is a bearer token
    algorithms: [ES256, EdDSA] # default: ES/RS/PS 256/384/512 and EdDSA
    proofLifetime: 2m          # at most 5m
    requireNonce: false
    nonceLifetime: 5m          # at most 30m

staticClients:
  - id: agent
    secret: …
    authorization:
      dpop:
        required: true         # the client obtains only DPoP-bound tokens

resources:
  - id: https://orders.example.com/api
    scopes: [orders.read]
    requireDPoP: true          # Dex issues only DPoP-bound tokens for it
    grants: …
```

The gRPC API carries the same settings: `ClientAuthorization.dpop.required`
and `Resource.require_dpop`. Every storage backend persists them. A static
client or resource that requires DPoP while `oauth2.dpop.disabled` is set fails
the configuration check at startup; one managed through the gRPC API then gets
no tokens (`invalid_request`).

Discovery advertises the accepted algorithms as
`dpop_signing_alg_values_supported`; with DPoP disabled the field is absent.

## Which grants bind tokens

Every grant at the token endpoint verifies a proof it is sent; an invalid
proof is `400 invalid_dpop_proof` (or `use_dpop_nonce`) for every grant.

| Grant | With a proof | Client or resource requires DPoP |
| --- | --- | --- |
| `authorization_code` | bound tokens, `token_type: DPoP` | proof required (`invalid_dpop_proof`) |
| `refresh_token` | bound tokens; key continuity | proof required |
| `client_credentials` | bound access token (and ID token), also for a resource | proof required |
| `password` | bound access, ID and refresh tokens; key continuity on refresh | proof required |
| `urn:ietf:params:oauth:grant-type:device_code` | the poll that releases the tokens binds them, refresh token included; every poll needs a fresh proof | proof required on that poll; a resource with `requireDPoP` is served |
| Token exchange: identity exchange (`connector_id`, no resource) | the issued access or ID token carries `cnf.jkt`; `token_type: DPoP` for an access token, `N_A` for an ID token (RFC 8693 §2.2.1) | proof required |
| Token exchange: resource exchange and delegation | bound access token for the resource | proof required |
| ID-JAG issuance (token exchange) | an ID-JAG bound to the key, for targets with `dpop: true` ([id-jag-dpop.md](id-jag-dpop.md)) | proof required |
| JWT bearer (ID-JAG redemption) | bound access token; a bound ID-JAG is refused | proof required |
| JWT-DPoP (bound ID-JAG redemption) | always: the proof must match the ID-JAG's `cnf.jkt` | met |
| Implicit and hybrid (`response_type` with `token` or `id_token`) | not possible: refused with `invalid_request` when `dpop_jkt` is sent or the client requires DPoP | |

Without a proof every grant issues bearer tokens as before. A bearer token is
never presented as sender-constrained: it has no `cnf` and its `token_type`
stays `bearer`/`Bearer`. Requiring DPoP on a resource makes Dex refuse every
token for it that it cannot bind. A grant that cannot bind its tokens refuses
a request with a proof (`invalid_request`) rather than silently answer with a
bearer token; every grant Dex serves at the token endpoint binds, so this is
only the fail-closed default for a grant added later.

With DPoP disabled, `dpop_jkt` is refused, since such a code could never be
redeemed. A `DPoP` header on an ID-JAG exchange, a JWT bearer or WAG
redemption is refused with `invalid_request`; the other grants ignore it, as a
server without DPoP support does, and answer `token_type: Bearer`
(RFC 9449 §5 makes the client check `token_type`).

A bound token is never exchanged for an unbound one: resource token exchange
refuses a DPoP-bound subject token (`invalid_request`), and ID-JAG issuance
accepts a DPoP-bound ID token or refresh token only with a proof of its key
and then binds the ID-JAG to it ([id-jag-dpop.md](id-jag-dpop.md)).

## Resources

### UserInfo

Dex's UserInfo endpoint is a DPoP-aware resource (RFC 9449 §7):

- a bound token is accepted only with the `DPoP` scheme and a proof of its
  key for `GET`/`POST` on the UserInfo URL, including `ath`;
- a bearer token is accepted only with the `Bearer` scheme;
- `WWW-Authenticate` challenges name both schemes and the accepted
  algorithms. An error (`invalid_token`) is put only on the challenge of the
  scheme the request used; the other scheme is still offered, without an
  error (RFC 9449 §7.2, Figure 18);
- a request with more than one credential, that is several `Authorization`
  header fields or several credentials folded into one, is ambiguous:
  `400 invalid_request`, with the error on both challenges (RFC 9449 §7.2,
  Figure 19).

### Your API

A resource server validates the access token as before
([resources.md](resources.md#validating-at-the-resource)) and additionally:

1. requires `Authorization: DPoP` when the token has `cnf.jkt` (and refuses
   the `DPoP` scheme for tokens without it);
2. verifies the proof as above for its own method and URL, with `ath` the hash
   of the presented token;
3. compares the proof key's thumbprint with `cnf.jkt`;
4. records the proof's `jti` for the proof lifetime and rejects repeats.

`server/dpop.Verifier` implements steps 2–4 and can be reused by Go resource
servers; `tokens.APIAccessTokenValidator` exposes the binding as
`claims.JKT()`. `TestDPoPReferenceResource` is a complete reference resource:
a stolen access token is refused as a bearer token, without a proof, with the
thief's key, with a replayed proof and with a proof for another token, method
or URL. The same holds after a refresh, and a stolen refresh token yields
nothing without the key.

## Introspection

Introspection ([introspection.md](introspection.md)) preserves the binding:
bound access and refresh tokens report `cnf: {"jkt": "…"}` and
`token_type: DPoP`. Bearer tokens report `token_type: Bearer` and no
`cnf`. A resource server that introspects must still check the proof itself.

## Audit

A token request whose proof passed every check, including the replay check,
records the key's thumbprint as `dpop_jkt` ([audit.md](audit.md)). Proofs,
nonces and tokens are never recorded. A refused proof names no key; its event
carries the reason `invalid_dpop_proof` or `use_dpop_nonce`.

## Boundaries

- WAG output binding: [wag.md](wag.md#dpop-output-binding). DPoP-bound ID-JAGs:
  [id-jag-dpop.md](id-jag-dpop.md).
- Client ID Metadata Documents cannot yet declare
  `dpop_bound_access_tokens`; [metadata clients](client-metadata.md) can
  still use DPoP voluntarily, and resources can require it.
- `UpdateResource` replaces the whole record, so a gRPC client built before
  these fields existed clears `require_dpop` when it updates a resource.
  `UpdateClient` keeps a client's `authorization` unless the request sends
  one; such an older client clears `dpop.required` only when it replaces
  `authorization`.
- Bearer tokens issued for a resource before it switched to `requireDPoP`
  stay valid until they expire.
- Dex does not act as a proxy or gateway that enforces DPoP in front of other
  services.
