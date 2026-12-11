# User-to-agent delegation

Tracking: [mayflower/dex#1](https://github.com/mayflower/dex/issues/1) · Implemented in
[mayflower/dex#12](https://github.com/mayflower/dex/issues/12).

An application (an OAuth client) lets one of its users hand a task to an
agent. The agent gets a narrowly scoped access token **for that user** at one
resource. The token names the user (`sub`), the application (`client_id`)
and the agent (`act`) separately. Dex issues it only when a recorded
**delegation** binds exactly that user, client, agent and resource.

## Profile and its status

This is an explicitly **local profile** of the RFC 8693 token exchange. It
combines:

- RFC 8693 §2.1 (`actor_token`) and §4.1 (`act` claim);
- a Workload Authorization Grant ([wag.md](wag.md), WAG draft -02) as the
  proof of the agent's identity;
- Dex's own delegation records.

There is no standardized, interoperable user-to-agent delegation yet. ID-JAG
draft -06 §9.10 leaves `actor_token` processing open, and WAG -02 covers
workloads acting for themselves. Dex claims interoperability only for the
combinations tested here ([interop.md](interop.md)), with Dex as the only
issuer of the user's token and the delegated token.

## The delegation

A delegation is the user's explicit permission. It is recorded through the
gRPC API by the operator, or by a consent service with API credentials after
the user has agreed. Neither the user's token, the client's credentials nor
a valid WAG creates one.

| Field | Meaning |
| --- | --- |
| `client_id` | the application that may request delegated tokens; it needs a token-exchange grant for the resource |
| `subject` | the user's Dex subject (the `sub` of the user's tokens) |
| `actor` | the agent: `issuer` (a Workload Identity Provider trusted for `wag`), `tenant` (that issuer's tenant partition, empty without one) and `subject` (the agent's `sub` at the issuer) |
| `resource` | the Dex resource delegated tokens are for |
| `scopes` | the most a delegated token may carry; defined by the resource |
| `onward` | whether this agent may delegate onward (below) |
| `expiry` | end of validity, at most 366 days after creation; required |

```text
CreateDelegation {client_id: "assistant-app", subject: "<user's sub>",
                  actor: {issuer: "https://agents.example.com", subject: "agent-1"},
                  resource: "https://tasks.example.com/api", scopes: ["tasks.read"],
                  expiry: <unix seconds>}
→ id: "dlg-…"
```

- The ID is derived from client, user, actor and resource. There is at most
  one delegation per binding, and the ID is the **revocation reference**.
- To change scopes or validity, delete and create it again.
- `GetDelegation`, `ListDelegations` and `DeleteDelegation` complete the API.
  Every mutation is an `admin` audit event.
- Delegations are stored by every backend (memory, SQL, ent, etcd,
  Kubernetes `delegations.dex.coreos.com`). Expired delegations grant nothing
  and are removed by whoever created them.

## Request

The application asks for the delegated token with the user's access token
and the agent's WAG:

```http
POST /token HTTP/1.1
Authorization: Basic <assistant-app credentials>
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:token-exchange
&subject_token=<the user's Dex access token issued to assistant-app>
&subject_token_type=urn:ietf:params:oauth:token-type:access_token
&actor_token=<WAG of agent-1, typ oauth-wag+jwt, aud = Dex, client_id = assistant-app>
&actor_token_type=urn:ietf:params:oauth:token-type:jwt
&resource=https://tasks.example.com/api
&scope=tasks.read
```

```json
{
  "access_token": "eyJ...", "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
  "token_type": "Bearer", "expires_in": 600, "scope": "tasks.read"
}
```

It is a resource token exchange ([token-exchange.md](token-exchange.md)) with
an actor. Everything the resource exchange requires still applies:

- the client authenticates and holds a token-exchange grant for the resource;
- the subject token's resource is an exchange source of that grant, and the
  requested scopes lie within the scopes it maps to;
- the subject token is still active.

In addition:

1. **Client.** The subject token was issued to the requesting client. A
   client never acts for a user with a token another client obtained, even
   if it holds a delegation for that user.
2. **Actor.** The `actor_token` is a WAG, verified with the same trust and
   claim checks as a WAG redemption ([wag.md](wag.md#validation)): trusted
   issuer and tenant, signature, Dex as its only audience, lifetime. A WAG
   carrying `cnf`, `act` or `authorization_details` is refused (the request
   may still carry an `authorization_details` parameter, below). In addition:
   - it must carry a `client_id` claim naming the requesting client. The
     agent's issuer thereby binds the WAG to the client it hands it to, and
     WAG redemption refuses any WAG with `client_id`: a client holding the
     agent's WAG for a delegated exchange cannot obtain the agent's own
     workload tokens with it;
   - it must not carry `aud_tenant`: the user's token, not the agent,
     determines the account.
3. **Delegation.** The delegation for (client, user, agent, resource)
   exists and is valid now. The agent is identified by its verified issuer,
   tenant and subject, never by the client or by the WAG's `nickname`.
4. **Scopes.** Each requested scope is within the delegation and, when the
   WAG has a `scope` claim, within that claim too. RFC 9396
   `authorization_details` ([rar.md](rar.md)) may narrow a scope to single
   objects. They must lie within the subject token's authority, and the
   scope that each detail narrows must be within the delegation and the
   WAG's `scope` claim. Otherwise the request fails with
   `invalid_authorization_details`. The delegated token carries the
   details, and introspection reports them alongside `act`.
5. **Controls.** Authorization controls ([lifecycle.md](lifecycle.md)) on the
   user, the client, the user-client relationship, every delegation
   reference of the chain and the agent are checked.
6. **Replay.** The WAG is consumed **last**. A refused request leaves it
   unconsumed; a WAG serves one exchange.

Without `resource`, with `connector_id`, for an ID-JAG request
(`requested_token_type` ID-JAG) or with an `actor_token_type` other than
`…:jwt`, an actor token is refused (`invalid_request`), never ignored.

## The delegated token

```json
{
  "iss": "https://dex.example.com",
  "sub": "<the user's sub>",
  "aud": "https://tasks.example.com/api",
  "client_id": "assistant-app",
  "scope": "tasks.read",
  "act": {"iss": "https://agents.example.com", "sub": "agent-1"},
  "delegations": ["dlg-…"],
  "exchanged_from": [{"client_id": "assistant-app", "aud": "https://tasks.example.com/api", "iat": 1765360000}],
  "iat": 1765360100, "exp": 1765360700, "jti": "…"
}
```

- `sub` is the user, unchanged. `client_id` is the application. `act` is the
  agent: its issuer, its tenant if the issuer is partitioned, and its
  subject there. There is no `azp`.
- `delegations` lists the revocation references, current actor first.
  Resource servers can ignore it.
- The lifetime is the smallest of the resource's token lifetime, the subject
  token's remaining lifetime, the delegation's remaining validity and five
  minutes, the bound of the agent's own tokens ([wag.md](wag.md#lifetime)).
- No refresh token and no ID token are issued. A delegated token is not a
  UserInfo credential.
- **Sender binding is never removed.** A DPoP-bound subject token cannot be
  exchanged. A request with a DPoP proof gets a delegated token bound to the
  proof's key (`token_type: DPoP`, [dpop.md](dpop.md#which-grants-bind-tokens));
  a resource with `requireDPoP` refuses an exchange without a proof
  (`invalid_dpop_proof`). Without a proof, delegated tokens are bearer
  tokens for resources that permit them.

Introspection reports `sub`, `client_id`, `scope`, `aud` and `act`. A
delegated token is active only while:

- every delegation it rests on exists, binds that user, client and actor,
  was created no later than the token was issued, and has not expired; the
  current delegation is for the token's resource and still covers its
  scopes;
- no control disables or revokes the user, the client, their relationship,
  a delegation reference or any actor of the chain;
- the tokens it was exchanged from are active
  ([token-exchange.md](token-exchange.md)).

## Onward delegation

A delegated token can be the subject token of a further delegated exchange
by the same client, with another agent's WAG:

```json
"act": {"iss": "https://agents.example.com", "sub": "agent-2",
        "act": {"iss": "https://agents.example.com", "sub": "agent-1"}},
"delegations": ["dlg-agent-2…", "dlg-agent-1…"]
```

- The current actor's delegation must permit it (`onward: true`), and the
  new agent needs **its own** delegation from the user for that client and
  the target resource. The target may be another resource when the client's
  token-exchange grant maps the delegated token's resource to it.
- The outermost `act` is the current actor. Nested actors are history for
  audit; they are not authorization subjects, but disabling one of them, or
  cancelling its delegation, retires the chain.
- At most three actors (`tokens.MaxDelegationDepth`). An agent that already
  appears in the chain is refused (no cycles); this includes an agent
  exchanging its own delegated token again, which needs the user's token
  instead.
- A delegated token is never exchanged without an actor token: that would
  drop the actor.

## Cancellation and its bounds

| Action | New exchanges | Issued delegated tokens at introspection | Tokens validated locally (JWT) |
| --- | --- | --- | --- |
| `DeleteDelegation` (cancel the task) | refused | inactive at once, including onward tokens built on it; the API also revokes the reference, so a delegation created again with the same binding revives none of them | valid until expiry |
| `DISABLE` on the `delegation` reference | refused until `ENABLE` | inactive | valid until expiry |
| `REVOKE` on the `delegation` reference | allowed with new tokens | tokens issued before are inactive | valid until expiry |
| `DISABLE` on the agent (`principal`, `principal_kind: workload`) | refused for every delegation to it | inactive | valid until expiry |
| `DISABLE`/`REVOKE` on the user, client or user-client relationship | refused | inactive | valid until expiry |

Another user's delegation to the same agent is unaffected by any of these
except the agent and client controls. A resource server that validates
delegated tokens locally accepts them until they expire, at most five
minutes. Resource servers that need immediate cancellation introspect.

## Errors

| Error | Cause |
| --- | --- |
| `invalid_request` | no delegation; delegation expired; subject token issued to another client, or one that describes no user (a `client_credentials` token); invalid, foreign, unbound (`client_id`) or replayed WAG, or one with `aud_tenant`, `cnf`, `act`; onward delegation not permitted, too deep or cyclic; delegated subject token without actor; actor token outside a resource exchange; wrong `actor_token_type`; DPoP-bound subject token (RFC 8693 §2.2.2) |
| `invalid_scope` | scope beyond the delegation, the WAG's `scope` claim or the subject token's mapped ceiling |
| `invalid_authorization_details` | details that are malformed, beyond the subject token, or narrowing a scope that the delegation or the WAG does not carry ([rar.md](rar.md)) |
| `invalid_grant` | an authorization control disables the user, client, delegation reference or agent |
| `invalid_target`, `unauthorized_client`, `401 invalid_client` | as for every resource exchange |
| `server_error` | delegation, control or replay state unavailable (fails closed) |
| `503 temporarily_unavailable` | the agent issuer's key endpoint is unreachable and no cached key verifies the WAG ([assertion-trust.md](assertion-trust.md#key-sets)) |

## External actors

ID-JAGs and WAGs that carry an `act` claim are **refused**: `invalid_grant`
when redeemed, `invalid_request` as an actor token.
No trust or policy contract exists for actors asserted by a foreign issuer,
and dropping the claim would issue a token as if the subject had acted
alone. Accepting them would need an explicit, per-issuer delegation profile
that validates the claim's shape and the issuer's authority to assert it.

## Audit

A delegated exchange is a `token` event for the token-exchange grant. It
records:

- the user as `principal`;
- the client;
- the agent's subject as `actor`, with its issuer and tenant as
  `assertion_issuer` and `assertion_tenant`;
- the `delegation` references of the chain, current first, space-separated;
- the resource and the granted scopes.

Subject tokens, WAGs and issued tokens are never recorded
([audit.md](audit.md)).

## Not included

- Dex does not run the consent dialog or keep a task or agent directory. A
  consent service records delegations through the API.
- Only WAGs prove the actor. Dex access tokens of an agent, ID-JAGs or
  upstream tokens are not actor tokens.
- No DPoP-bound delegated tokens.

## Upstream direction

Generic RFC 8693 actor processing (verified actor token, `act` with nested
history, bounded chains, delegation references in lifecycle checks) is not
proposed upstream for now. RFC 8693 defines `actor_token` and `act` but
leaves the decision whether an actor may act for a subject to the
authorization server; its only in-protocol signal is `may_act` (§4.4). The
agent proposals that would standardize that decision are individual drafts
that differ: user consent to a named agent during authorization
(`requested_actor`, draft-oauth-ai-agents-on-behalf-of-user), claim
conventions for agents acting for users
(draft-mcguinness-oauth-actor-profile, whose `sub`/`client_id`/`act.sub`
split this profile already follows) and attenuated delegation chains
(draft-asor-wimse-agent-delegation-chain). A proposal follows once a working
group adopts an approach. The WAG-as-actor composition and the
delegation record are this deployment profile. They are isolated
(`server/grants/delegation.go`, `server/delegation`, `storage.Delegation`)
and not claimed as upstream or cross-provider semantics.
