# Agent identity and authorization

Operator and developer documentation for extending Dex into an agent identity
and authorization server. The plan and its work packages are tracked in
[mayflower/dex#1](https://github.com/mayflower/dex/issues/1).

| Topic | Issue | Document |
| --- | --- | --- |
| Shared client authentication | [#18](https://github.com/mayflower/dex/issues/18) | [client-authentication.md](client-authentication.md) |
| Protected token introspection | [#19](https://github.com/mayflower/dex/issues/19) | [introspection.md](introspection.md) |
| Replay protection | [#5](https://github.com/mayflower/dex/issues/5) | [replay-protection.md](replay-protection.md) |
| Authorization audit events | [#14](https://github.com/mayflower/dex/issues/14) | [audit.md](audit.md) |
| Interoperability matrix | [#15](https://github.com/mayflower/dex/issues/15) | [interop.md](interop.md) |
| Runnable examples of the agent roles | [#15](https://github.com/mayflower/dex/issues/15) | [examples/agent-identity](../../examples/agent-identity/README.md) |
| Assertion trust and principal resolution | [#4](https://github.com/mayflower/dex/issues/4) | [assertion-trust.md](assertion-trust.md) |
| Resource-bound API access tokens | [#20](https://github.com/mayflower/dex/issues/20) | [resources.md](resources.md) |
| Interactive resource authorization and consent | [#2](https://github.com/mayflower/dex/issues/2) | [resources.md](resources.md#interactive-authorization) |
| Resource-bound refresh tokens | [#3](https://github.com/mayflower/dex/issues/3) | [resources.md](resources.md#refresh-tokens) |
| `private_key_jwt` client authentication | [#6](https://github.com/mayflower/dex/issues/6) | [client-authentication.md](client-authentication.md#private_key_jwt) |
| Client ID Metadata Documents: resolver and interactive flow | [#7](https://github.com/mayflower/dex/issues/7), [#21](https://github.com/mayflower/dex/issues/21) | [client-metadata.md](client-metadata.md) |
| Authorization lifecycle: disablement and revocation | [#8](https://github.com/mayflower/dex/issues/8) | [lifecycle.md](lifecycle.md) |
| Device authorization bound to the client and API resource | [#22](https://github.com/mayflower/dex/issues/22) | [device-flow.md](device-flow.md) |
| Token exchange for API resources with explicit ceilings | [#23](https://github.com/mayflower/dex/issues/23) | [token-exchange.md](token-exchange.md) |
| ID-JAG issuance with per-target policies and authenticated client binding | [#9](https://github.com/mayflower/dex/issues/9) | [id-jag.md](id-jag.md) |
| ID-JAG redemption through the JWT bearer grant with local authorization | [#10](https://github.com/mayflower/dex/issues/10) | [id-jag-acceptance.md](id-jag-acceptance.md) |
| Sender-constrained tokens with DPoP (RFC 9449) | [#13](https://github.com/mayflower/dex/issues/13) | [dpop.md](dpop.md) |
| DPoP-bound ID-JAGs and the JWT-DPoP grant | [#24](https://github.com/mayflower/dex/issues/24) | [id-jag-dpop.md](id-jag-dpop.md) |
| Workload authorization grants (WAG) from local and remote agent platforms | [#11](https://github.com/mayflower/dex/issues/11) | [wag.md](wag.md) |
| User-to-agent delegation with verified actors across exchanges | [#12](https://github.com/mayflower/dex/issues/12) | [delegation.md](delegation.md) |
| Rich Authorization Requests (RFC 9396) for object/action permissions | [#16](https://github.com/mayflower/dex/issues/16) | [rar.md](rar.md) |
| Step-up authentication: verified freshness and assurance (RFC 9470) | [#17](https://github.com/mayflower/dex/issues/17) | [step-up.md](step-up.md) |
