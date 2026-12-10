# Agent identity examples

Runnable configurations for the agent roles of
[docs/agent-identity](../../docs/agent-identity/README.md). Each uses memory
storage and the `mockCallback` development connector, which signs every user
in as the same test user. They are local examples, not production
configurations: no TLS, no persistent storage, a plaintext gRPC port.

`TestAgentIdentityExamples` (`cmd/dex/examples_test.go`) builds `dex`,
starts these files unchanged except for their ports, and runs the flows
below, so the examples stay in step with the code:

```sh
go test ./cmd/dex -run TestAgentIdentityExamples -v
```

| File | Role | Listens on |
| --- | --- | --- |
| [`idjag-issuer.yaml`](idjag-issuer.yaml) | Dex as enterprise IdP issuing ID-JAGs ([id-jag.md](../../docs/agent-identity/id-jag.md)) | `127.0.0.1:5556` |
| [`idjag-resource-as.yaml`](idjag-resource-as.yaml) | Dex as authorization server of an API, accepting the IdP's ID-JAGs ([id-jag-acceptance.md](../../docs/agent-identity/id-jag-acceptance.md)) | `127.0.0.1:5566` |
| [`agents.yaml`](agents.yaml) | Dex accepting workload identities (WAG, [wag.md](../../docs/agent-identity/wag.md)) and user-to-agent delegation ([delegation.md](../../docs/agent-identity/delegation.md)) | `127.0.0.1:5576`, gRPC `127.0.0.1:5577` |

Start a role with `dex serve examples/agent-identity/<file>`. The commands
below use `curl` and `jq`.

## ID-JAG: enterprise IdP and resource authorization server

Start both, `idjag-issuer.yaml` and `idjag-resource-as.yaml`.

1. The agent signs the user in at the IdP: open
   `http://127.0.0.1:5556/dex/auth?client_id=agent&response_type=code&scope=openid%20email&redirect_uri=http://127.0.0.1:5555/callback&code_challenge=<S256 challenge>&code_challenge_method=S256&state=x`
   and redeem the code from the redirect (any OAuth library does this):

   ```sh
   curl -s -u agent:agent-secret http://127.0.0.1:5556/dex/token \
     -d grant_type=authorization_code -d code=$CODE -d code_verifier=$VERIFIER \
     -d redirect_uri=http://127.0.0.1:5555/callback | jq -r .id_token > id_token
   ```

2. It exchanges the ID token for an ID-JAG for the tasks authorization server
   (no `connector_id` needed):

   ```sh
   curl -s -u agent:agent-secret http://127.0.0.1:5556/dex/token \
     -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
     -d requested_token_type=urn:ietf:params:oauth:token-type:id-jag \
     -d subject_token_type=urn:ietf:params:oauth:token-type:id_token \
     --data-urlencode subject_token@id_token \
     -d audience=http://127.0.0.1:5566/dex -d resource=https://tasks.example.com/api \
     -d scope=tasks.read | jq -r .access_token > id_jag
   ```

3. It redeems the ID-JAG under its registration at the tasks authorization
   server, and the API introspects the token:

   ```sh
   curl -s -u agent-at-tasks:agent-at-tasks-secret http://127.0.0.1:5566/dex/token \
     -d grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer \
     --data-urlencode assertion@id_jag | jq -r .access_token > access_token
   curl -s -u tasks-api:tasks-api-secret http://127.0.0.1:5566/dex/token/introspect \
     --data-urlencode token@access_token
   ```

## Workload agents and user delegation

Start `agents.yaml`. It trusts a Workload Identity Provider at
`http://127.0.0.1:5590` whose JWKS is served at `/jwks`; run your agent
platform there, or let the test play it. A WAG is an ES256 JWT with
`typ: oauth-wag+jwt`, `iss: http://127.0.0.1:5590`, `sub: report-agent`,
`aud: http://127.0.0.1:5576/dex`, `iat`, `exp` (at most a minute later) and a
fresh `jti`.

1. The report agent redeems a WAG for itself, without an OAuth client:

   ```sh
   curl -s http://127.0.0.1:5576/dex/token \
     -d grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer \
     --data-urlencode assertion@wag -d resource=https://tasks.example.com/api
   ```

2. A user signs in to the assistant for API access (code flow with
   `client_id=assistant-app`, `scope=tasks.read`,
   `resource=https://tasks.example.com/api`, S256 PKCE). Its access token's
   `sub` (from introspection) identifies the user.

3. The user's consent to let `report-agent` act for them is recorded as a
   delegation through the gRPC API (`api/v2/api.proto`), for example with
   [grpcurl](https://github.com/fullstorydev/grpcurl):

   ```sh
   grpcurl -plaintext -import-path api/v2 -proto api.proto -d '{"delegation": {
       "client_id": "assistant-app", "subject": "<user sub>",
       "actor": {"issuer": "http://127.0.0.1:5590", "subject": "report-agent"},
       "resource": "https://tasks.example.com/api", "scopes": ["tasks.read"],
       "expiry": <unix seconds>}}' 127.0.0.1:5577 api.Dex/CreateDelegation
   ```

4. The assistant exchanges the user's token and a WAG of the agent that
   carries `client_id: assistant-app`:

   ```sh
   curl -s -u assistant-app:assistant-app-secret http://127.0.0.1:5576/dex/token \
     -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
     -d subject_token_type=urn:ietf:params:oauth:token-type:access_token \
     --data-urlencode subject_token@user_token \
     -d actor_token_type=urn:ietf:params:oauth:token-type:jwt \
     --data-urlencode actor_token@actor_wag \
     -d resource=https://tasks.example.com/api -d scope=tasks.read
   ```

   Introspection of the result shows the user as `sub`, `assistant-app` as
   `client_id` and the agent as `act`.
