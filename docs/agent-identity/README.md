# Agent identity and authorization

Operator and developer documentation for extending Dex into an agent identity
and authorization server. The plan and its work packages are tracked in
[mayflower/dex#1](https://github.com/mayflower/dex/issues/1).

## Start here

- [getting-started.md](getting-started.md): protect an MCP server or API
  with Dex, end to end.
- [upgrading.md](upgrading.md): replacing upstream Dex or an earlier build of
  this fork. Behavior changes, storage migrations, rollout and rollback.

## Operating

- [security.md](security.md): what each trust setting grants, and which
  limits depend on the deployment.
- [troubleshooting.md](troubleshooting.md): error codes and log reasons, their
  causes and fixes.
- [templates.md](templates.md): new template fields for custom themes.

## Features

| Topic | Issue | Document |
| --- | --- | --- |
| Shared client authentication | [#18](https://github.com/mayflower/dex/issues/18) | [client-authentication.md](client-authentication.md) |
| Protected token introspection | [#19](https://github.com/mayflower/dex/issues/19) | [introspection.md](introspection.md) |
| Replay protection | [#5](https://github.com/mayflower/dex/issues/5) | [replay-protection.md](replay-protection.md) |
| Authorization audit events | [#14](https://github.com/mayflower/dex/issues/14) | [audit.md](audit.md) |
| Interoperability matrix | [#15](https://github.com/mayflower/dex/issues/15) | [interop.md](interop.md) |
| Runnable examples of the agent roles | [#15](https://github.com/mayflower/dex/issues/15) | [examples/agent-identity](../../examples/agent-identity/README.md) |
| Playground for trying the browser-facing features by hand | [#25](https://github.com/mayflower/dex/issues/25) | [examples/agent-identity](../../examples/agent-identity/README.md#playground) |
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
| Standards conformance audit: behavior changes | [#26](https://github.com/mayflower/dex/issues/26) | [upgrading.md](upgrading.md#behavior-changes) |

## Status and limitations

All work packages of [#1](https://github.com/mayflower/dex/issues/1) are
implemented on the `production` branch, based on upstream `dexidp/dex` at
[c38a23cb](https://github.com/dexidp/dex/commit/c38a23cb687da4bbd5db3496ecdc521e53821146).
[interop.md](interop.md) pins the protocol versions and lists the evidence
for each role. Where a row names independent clients or resources, they
verify actual enforcement. Other rows test Dex against itself or at
component level, and say so.

Live integrations against third-party providers have not been run, because
they need credentials this repository does not have.
[interop.md](interop.md#live-vendor-integrations) says how to run them. Until
one is recorded, provider behavior counts as covered by fixtures only.

Upgrading from upstream Dex changes behavior without any configuration:
introspection requires an authorized caller, a `resource` parameter is
honored or refused with `invalid_target`, `skipApprovalScreen` no longer
skips the consent to an API resource, refresh tokens of public clients always
rotate and reuse ends the grant, and a standards audit
([#26](https://github.com/mayflower/dex/issues/26)) made inherited upstream
behavior conform. On etcd and Kubernetes, old and new replicas must not run
together. [upgrading.md](upgrading.md) lists every change, the storage
migrations and a checklist. With an ES256 signer, RS256 is missing from
discovery; keep the default RS256 signer unless all relying parties accept
ES256 ([upgrading.md](upgrading.md#id-token-signing-algorithm)).

## Upstream contribution status

Nothing from this work has been proposed to `dexidp/dex` yet. Branches for
the candidates below are prepared in this repository as `upstream/NN-name`
(for example `upstream/09-resources`): each starts from upstream's `master`,
carries the commits of its prerequisites unchanged, and is ready for one
upstream pull request. [upstream-prs.md](upstream-prs.md) has the pull
request descriptions, the submission order and the steps still open before
each pull request. The DEP drafts are in [docs/enhancements](../enhancements/). Upstream
[PR #4611](https://github.com/dexidp/dex/pull/4611), merged, provides the
ID-JAG issuer that [#9](https://github.com/mayflower/dex/issues/9) extends.
[PR #4842](https://github.com/dexidp/dex/pull/4842) was closed without merge
and served only as prior design evidence. Contributions follow Dex's
[contribution and DEP process](https://github.com/dexidp/dex/blob/master/CONTRIBUTING.md)
as small, focused changes. No single combined agent-IdP contribution is
planned. Upstream acceptance is not assumed.

| Capability | Status | Reason |
| --- | --- | --- |
| Shared client authentication, `private_key_jwt` (#18, #6) | candidate, not yet proposed | standard (RFC 6749, RFC 7523/10070), no deployment policy |
| Protected introspection (#19) | candidate, not yet proposed | RFC 7662 §2.1; upstream likely needs a transition release ([note](introspection.md#upstream-contribution-note)) |
| Replay storage (#5) | candidate, not yet proposed | generic primitive used by several standards |
| Resource registry, RFC 9068 tokens, resource-bound code/refresh/device/exchange (#20, #2, #3, #22, #23) | candidate, not yet proposed (DEP) | standard mechanics (RFC 8707, RFC 9068, RFC 8693); significant feature, needs a DEP; draft: [resource-registry-2026-12-10.md](../enhancements/resource-registry-2026-12-10.md) |
| DPoP (#13) | candidate, not yet proposed | RFC 9449 |
| Client ID Metadata Documents (#7, #21) | candidate, not yet proposed (DEP) | draft-03; needs a DEP while the draft moves; draft: [cimd-2026-12-10.md](../enhancements/cimd-2026-12-10.md) |
| ID-JAG issuance extensions and redemption, JWT-DPoP (#9, #10, #24) | candidate, not yet proposed | extends the merged upstream issuer; drafts (ID-JAG -06, JWT-DPoP -02) |
| WAG redemption, generic part (#11): clientless JWT bearer redemption of typed workload assertions, workload grants on resources, single-use replay and lifecycle checks | candidate, not yet proposed (DEP) | see [wag.md](wag.md#upstream-proposal); draft: [workload-authorization-grant-2026-12-10.md](../enhancements/workload-authorization-grant-2026-12-10.md) |
| WAG provider profile (#11) | retained locally for now | pinned draft-02 revision with vendor-beta behavior |
| Assertion trust, lifecycle controls, audit (#4, #8, #14) | candidate, not yet proposed | general facilities; issuer/tenant registrations stay deployment configuration |
| Generic RFC 8693 actor processing (#12): verified actor token, nested `act`, bounded chains | deferred | RFC 8693 leaves the actor authorization to the server and the agent proposals are individual drafts; see [delegation.md](delegation.md#upstream-direction) |
| Delegation records and WAG-as-actor composition (#12) | retained locally for now | deployment profile; agent task contracts are not Dex's |
| RAR and step-up protocol behavior (#16, #17) | candidate, not yet proposed | RFC 9396, RFC 9470; detail types and assurance mappings stay configuration |
| Interop harness and examples (#15) | retained locally | evidence for this fork's matrix |
