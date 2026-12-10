# Agent identity examples

Runnable configurations for the agent roles of
[docs/agent-identity](../../docs/agent-identity/README.md). All of them are
local examples, not production configurations: memory storage, no TLS, a
plaintext gRPC port. The [playground](#playground) is for trying the
browser-facing features by hand, with a password, consent and TOTP. The
other examples use the `mockCallback` development connector, which signs
every user in as the same test user, and are driven with `curl`.

`TestAgentIdentityExamples` (`cmd/dex/examples_test.go`) builds `dex`,
starts these files unchanged except for their ports, and runs the flows
below, so the examples stay in step with the code:

```sh
go test ./cmd/dex -run TestAgentIdentityExamples -v
```

| File | Role | Listens on |
| --- | --- | --- |
| [`playground.yaml`](playground.yaml) | Dex for trying resource consent, authorization details, step-up with TOTP and DPoP in the browser, with the example app ([below](#playground)) | `127.0.0.1:5556`, gRPC `127.0.0.1:5557` |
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
   `resource=https://tasks.example.com/api`, S256 PKCE) and approves the
   Tasks API on the consent page. `skipApprovalScreen` does not skip the
   consent to an API resource; only consent the user gave before does, and
   Dex remembers consent only with sessions enabled
   (`DEX_SESSIONS_ENABLED=true`). Its access token's `sub` (from
   introspection) identifies the user.

   To let the assistant act on one task instead of all of them, the request
   carries `authorization_details` instead of a scope, for example
   `[{"type":"https://tasks.example.com/task","actions":["update"],"identifier":"task-7"}]`
   ([rar.md](../../docs/agent-identity/rar.md)). The consent page lists the
   detail, and the token carries it in `authorization_details`.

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

## Playground

`playground.yaml` runs one Dex with the browser-facing features together:

- a reports API ([resources.md](../../docs/agent-identity/resources.md))
  with the scopes `reports.read` and `reports.write`, behind a consent page;
- a report detail type for single reports
  ([rar.md](../../docs/agent-identity/rar.md));
- step-up ([step-up.md](../../docs/agent-identity/step-up.md)): a password
  login is `urn:example:acr:pwd`, TOTP on top is `urn:example:acr:mfa`;
- DPoP ([dpop.md](../../docs/agent-identity/dpop.md));
- protected introspection
  ([introspection.md](../../docs/agent-identity/introspection.md)) for the
  example app and the API.

The [example app](../example-app/README.md) is the client. With `--demo-api`
it also plays the reports API: it introspects each token as `reports-api`
and enforces its own policy. Reading a report needs `reports.read`.
Exporting one needs `reports.write`, or a detail for that report, and a
multi-factor login at most five minutes old.

Start both, from the repository root:

```sh
go build -o bin/dex ./cmd/dex
(cd examples && go build -o ../bin/example-app ./example-app)
DEX_SESSIONS_ENABLED=true ./bin/dex serve examples/agent-identity/playground.yaml
./bin/example-app --demo-api --grpc-addr 127.0.0.1:5557   # in a second terminal
```

Open `http://127.0.0.1:5555` and sign in as `admin@example.com` with the
password `password`. The front page's **Playground** card starts each
scenario below with the right parameters. The **Authorization request
options** under the browser flows set them by hand. After each one, the
token page shows the token type, the granted scope, the authorization
details and the access token's claims. **Call the demo API** calls the
reports API with the token.

1. **Resource consent.** Run *Read reports*. Dex shows the password form,
   then a consent page that names the Reports API and its permission. The
   access token's `aud` is the API, its `acr` is `urn:example:acr:pwd`.
   Reading `q3-sales` works. Exporting it fails with `403
   insufficient_scope`, and the page offers to request `reports.write`,
   which asks for consent again.
2. **Authorization details.** Run *Export one report*. The consent page
   lists the detail: exporting `q3-sales`, and nothing else. The token
   carries it in `authorization_details`. Exporting `q3-sales` now fails
   differently, with `401 insufficient_user_authentication`. Exporting
   `q4-sales` stays `403`.
3. **Step-up.** On that `401`, choose **Step up**. The app re-authorizes
   with the challenge's `acr_values` and `max_age`. Dex reuses your session
   and goes straight to TOTP. The first time, it enrolls TOTP: scan the QR
   code or enter the key shown below it in an authenticator app (or
   `oathtool --totp -b <key>`). Dex then refuses with
   `unmet_authentication_requirements`, because a factor enrolled during the
   request proves nothing beyond the password. Step up again and enter a
   code, then approve the detail again: the consent page follows the TOTP
   whenever a request carries authorization details, which are approved
   per request and never remembered. The new token has `acr`
   `urn:example:acr:mfa` and `amr` `pwd`, `otp`, `mfa`, and the export
   works.
4. **Freshness.** Wait past `max_age`, or start the app with
   `--demo-api-max-age 1m` to wait less. Refreshing keeps the token's
   `auth_time` (refresh is not an authentication), so the export is
   challenged again. Stepping up again asks only for TOTP, then for the
   approval of the detail: a second factor during the request is a fresh
   authentication.
5. **DPoP.** Run *Read reports with DPoP*. The token type is `DPoP`, and
   `cnf.jkt` in the access token names the browser's key. The API accepts it
   with a proof of that key. Choose the scheme *Bearer* to call it as
   someone who copied the token would: `401 invalid_token`. The refresh
   token is bound too: refreshing works only from this browser.
6. **Introspection and audit.** *Token tools → Introspection* shows what Dex
   says about each token. Dex's log has an audit event for every login,
   consent, authorization and token request, with the resource, the
   requested and established `acr`, and the outcome
   ([audit.md](../../docs/agent-identity/audit.md)).

The example app's **gRPC API** page (`--grpc-addr`) shows the user's MFA
enrollment and consents, and can revoke them to start over. Everything is
kept in memory: restarting Dex starts from scratch.

ID-JAG, workload grants and delegation have no browser flow. The `curl`
walkthroughs above cover them.
