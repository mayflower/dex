# Getting started: protect an MCP server or API with Dex

This guide sets up the main use case of this fork. A user signs in to an
agent or MCP client, approves access to one API, and the client calls the API
with an access token issued for that API alone. The API, here an MCP server,
validates the token locally or asks Dex.

The pieces:

| Piece | Role | Configured as |
| --- | --- | --- |
| MCP server or API | The protected resource | a `resources` entry |
| MCP client or agent | Asks the user for access | a Client ID Metadata Document, or a static client |
| Dex | Signs the user in, asks for consent, issues the token | this configuration |

For the other scenarios (ID-JAGs, workload agents, delegation, step-up, the
browser playground), see [examples/agent-identity](../../examples/agent-identity/README.md).

## 1. Register the resource

A resource has an exact identifier, the scopes it defines and grants that
name the clients allowed to obtain them. A resource without grants admits no
one ([resources.md](resources.md#registering-a-resource)).

```yaml
resources:
  - id: https://mcp.example.com/mcp      # the MCP server's URL; compared byte for byte
    name: Example MCP server             # shown on the consent page
    scopes: [tools.read, tools.call]
    accessTokenLifetime: 10m             # 1m … 24h; default 10m
    grants:
      - clientID: https://client.example.net/oauth/client.json   # a metadata client (step 2)
        grantTypes: [authorization_code]
        scopes: [tools.read, tools.call]
      - clientID: desktop-agent                                  # a registered client
        grantTypes: [authorization_code]
        scopes: [tools.read]
```

Use the identifier your clients send as `resource`. MCP clients send the
MCP server's URL. A `resource` that is not configured, or that the client has
no grant for, is refused with `invalid_target`.

## 2. Register the client

### MCP clients: Client ID Metadata Documents

MCP clients identify themselves with an `https` URL that serves their
metadata, so they need no registration at Dex. Enable the resolver:

```yaml
oauth2:
  clientIDMetadataDocuments:
    enabled: true
    # Accept only the clients you trust; without this every https URL can
    # start a login through Dex.
    allowedClients:
      - https://client.example.net/oauth/client.json
```

The client's document at `https://client.example.net/oauth/client.json`
looks like this:

```json
{
  "client_id": "https://client.example.net/oauth/client.json",
  "client_name": "Example agent",
  "redirect_uris": ["http://127.0.0.1/callback"],
  "token_endpoint_auth_method": "none"
}
```

Such a client is public and uses S256 PKCE. It gets API access only through
a resource grant that names its URL, as in step 1. Dex fetches the document
with a restricted HTTP client that reaches only public addresses
([client-metadata.md](client-metadata.md#fetching)), so the document must be
reachable from Dex on the internet.

### Registered clients

A client you control can be registered instead:

```yaml
staticClients:
  - id: desktop-agent
    name: Desktop agent
    public: true                              # no secret; PKCE protects the code
    redirectURIs: ['http://127.0.0.1/callback']   # loopback: any port is accepted
```

A confidential client gets a `secret`, or `private_key_jwt`
([client-authentication.md](client-authentication.md#method-policy-per-client)).

## 3. Let the resource server introspect (optional)

A resource server that wants Dex to check each token needs its own
confidential client with an introspection permission for the resource:

```yaml
staticClients:
  - id: mcp-server
    name: Example MCP server
    secret: mcp-server-secret
    authorization:
      introspection:
        enabled: true
        accessTokenResources: [https://mcp.example.com/mcp]
```

Listing the resource in `accessTokenResources` lets this client see the
tokens issued for it, and nothing else
([introspection.md](introspection.md#configuration)).

## 4. Start Dex

A minimal configuration combines the snippets with a connector. This one
uses the local password database and memory storage, which suits a test and
nothing else:

```yaml
issuer: http://127.0.0.1:5556/dex
storage:
  type: memory
web:
  http: 127.0.0.1:5556

oauth2:
  grantTypes: [authorization_code, refresh_token]
  clientIDMetadataDocuments:
    enabled: true

enablePasswordDB: true
staticPasswords:
  - email: alice@example.com
    hash: "$2a$10$2b2cU8CPhOTaGrs1HRQuAueS7JTT5ZHsHSzYiFPm1leZck7Mc8T4W"   # "password"
    username: alice
    userID: 08a8684b-db88-4b73-90a9-3cd1661f5466

resources:
  # step 1
staticClients:
  # steps 2 and 3
```

```sh
go build -o bin/dex ./cmd/dex
DEX_SESSIONS_ENABLED=true ./bin/dex serve config.yaml
```

With sessions enabled (`DEX_SESSIONS_ENABLED=true`, optionally a `sessions:`
section), Dex remembers a user's consent per client and resource. Without
them it asks on every authorization. In production, use persistent storage
shared by all replicas ([upgrading.md](upgrading.md#storage)), TLS and a real
connector.

## 5. The client obtains a token

The MCP server answers an unauthenticated request with `401` and
`WWW-Authenticate: Bearer resource_metadata="…"`, and serves protected
resource metadata (RFC 9728) that names Dex's issuer in
`authorization_servers`. Dex publishes its metadata at
`<issuer>/.well-known/openid-configuration`.

The client then runs the authorization code flow with S256 PKCE and the
resource indicator:

```http
GET /dex/auth?response_type=code
   &client_id=https%3A%2F%2Fclient.example.net%2Foauth%2Fclient.json
   &redirect_uri=http%3A%2F%2F127.0.0.1%3A8976%2Fcallback
   &scope=tools.read%20offline_access
   &resource=https%3A%2F%2Fmcp.example.com%2Fmcp
   &code_challenge=…&code_challenge_method=S256&state=…
```

The user signs in and sees the consent page. It names the client, the
resource and each requested permission
([resources.md](resources.md#interactive-authorization)). For a metadata
client it also shows the host of the client ID and the host the response is
sent to ([client-metadata.md](client-metadata.md#consent)). Dex redirects
back with `code`, `state` and `iss`.

```http
POST /dex/token
Content-Type: application/x-www-form-urlencoded

grant_type=authorization_code&client_id=https%3A%2F%2Fclient.example.net%2Foauth%2Fclient.json
&code=…&code_verifier=…&redirect_uri=http%3A%2F%2F127.0.0.1%3A8976%2Fcallback
&resource=https%3A%2F%2Fmcp.example.com%2Fmcp
```

```json
{"access_token": "eyJ…", "token_type": "Bearer", "expires_in": 600,
 "refresh_token": "…", "scope": "tools.read"}
```

`openid` is optional; with it, the response also has an ID token for the
client. `offline_access` adds a refresh token bound to the resource and the
approved scopes ([resources.md](resources.md#refresh-tokens)). The refresh
tokens of public clients rotate on every refresh.

## 6. The resource server validates the token

The access token is an RFC 9068 JWT:

```json
{"typ": "at+jwt", "alg": "RS256", "kid": "…"}
{"iss": "http://127.0.0.1:5556/dex", "aud": "https://mcp.example.com/mcp",
 "client_id": "https://client.example.net/oauth/client.json",
 "sub": "CiQwOGE4…", "scope": "tools.read",
 "iat": 1796929022, "exp": 1796929622, "jti": "fc36ae14-…"}
```

**Local validation.** Check that `typ` is `at+jwt`, that the signature
verifies against the keys at `jwks_uri` from Dex's discovery, that `iss` is
Dex's issuer exactly, that `aud` is your resource identifier exactly, that
the token has not expired, and that `scope` holds what the call needs
([resources.md](resources.md#validating-at-the-resource)). Refuse ID tokens
and tokens for other resources. A revoked or disabled authorization stays
valid offline until the token expires
([lifecycle.md](lifecycle.md#timing)).

**Introspection.** Alternatively, ask Dex with the client from step 3:

```sh
curl -s -u mcp-server:mcp-server-secret http://127.0.0.1:5556/dex/token/introspect \
  --data-urlencode token="$ACCESS_TOKEN"
```

```json
{"active": true, "aud": "https://mcp.example.com/mcp", "scope": "tools.read",
 "client_id": "https://client.example.net/oauth/client.json", "sub": "CiQwOGE4…",
 "token_type": "Bearer", "token_use": "access_token", …}
```

Introspection reflects revocation and disablement at the next call
([lifecycle.md](lifecycle.md#timing)). A token the caller may not see, or
that is no longer valid, is `{"active": false}`.

On a missing scope, answer `403` with `insufficient_scope` so the client can
ask for more. The user is then asked for consent again.

## 7. Bind tokens to the client's key (optional)

With DPoP (RFC 9449), a stolen access or refresh token is useless without the
client's private key. DPoP is on by default: a client that sends a `DPoP`
proof to the token endpoint gets bound tokens, with `token_type: DPoP` and
`cnf.jkt` in the access token. To require it for the resource:

```yaml
resources:
  - id: https://mcp.example.com/mcp
    requireDPoP: true
    # …
```

The resource server then also checks the proof on each call
([dpop.md](dpop.md#your-api)).

## Next steps

- [security.md](security.md): what each setting trusts and grants.
- [troubleshooting.md](troubleshooting.md): error codes and their causes.
- [templates.md](templates.md): if you use a custom theme.
- [rar.md](rar.md): permissions on single objects instead of whole scopes.
- [step-up.md](step-up.md): require a recent or multi-factor login.
- [device-flow.md](device-flow.md#api-resources): the same for devices
  without a browser.
