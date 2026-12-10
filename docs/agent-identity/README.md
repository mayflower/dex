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

## Status and limitations

All work packages of [#1](https://github.com/mayflower/dex/issues/1) are
implemented on `master`, based on upstream `dexidp/dex` at
[c38a23cb](https://github.com/dexidp/dex/commit/c38a23cb687da4bbd5db3496ecdc521e53821146).
[interop.md](interop.md) pins the protocol versions and lists the evidence
for each role. Where a row names independent clients or resources, they
verify actual enforcement. Other rows test Dex against itself or at
component level, and say so.

Live integrations against third-party providers have not been run, because
they need credentials this repository does not have.
[interop.md](interop.md#live-vendor-integrations) says how to run them. Until
one is recorded, provider behavior counts as covered by fixtures only.

Protecting the introspection endpoint is an intentional compatibility
change. See the [upgrade steps](introspection.md#upgrade-steps).

A standards audit against the pinned texts
([#26](https://github.com/mayflower/dex/issues/26)) also changed behavior
Dex inherited from upstream, to conform: `id_token_hint` is enforced on
every request, `prompt=none` never shows a page, a denied consent redirects
`access_denied` to the client, repeated or empty request parameters follow
RFC 6749 §3.1, `invalid_client` after Basic is `401` with a challenge, the
password grant answers wrong credentials with `invalid_grant`, the identity
token exchange returns RFC 8693 error codes and `token_type: N_A` for ID
tokens, authorization codes live 10 minutes, a replayed code revokes the
refresh token issued from it, and public clients' refresh tokens always
rotate. `reuseInterval` defaults to `3s`. A `resource` parameter (RFC 8707),
which upstream ignored, is now honored or refused: a value that is not a
configured resource is `invalid_target` at `/auth` and the token endpoint,
also when no resources are configured, rather than an ordinary token the
client would take for one bound to that resource ([resources.md](resources.md)).
Clients that always send `resource`, such as MCP clients, need their resource
configured. Each document states the details.

**Upgrading from upstream Dex or an earlier version of this fork.** Every
new field is optional and has a migration (SQL, ent) or is optional JSON
(etcd, Kubernetes), so existing clients, tokens and sessions keep working.
On **etcd and Kubernetes**, do not run old and new replicas side by side:
those backends store whole objects, and an old replica that updates one
writes it back without the fields it does not know. A refresh token rotated
by an old replica loses its DPoP binding, resource, authorization details and
authentication context; a client updated by one loses `authorization` and
`authentication`. Stop the old replicas before the new ones start (for
example the Kubernetes `Recreate` strategy), and do not roll back once
the new fields are in use. The SQL and ent backends update only the columns
an old replica knows, so a rolling upgrade keeps the new fields there.

Dex signs every ID token with its signer's single key and algorithm. With an
ES256 signer (`signer.config.algorithm: ES256`, or a Vault EC key), RS256 is
missing from `id_token_signing_alg_values_supported`, which OIDC Discovery
1.0 §3 requires, and relying parties that verify only RS256 cannot verify
Dex's ID tokens. Signing with RS256 alongside would need a second signing key
in every key storage backend and in Vault, so Dex instead logs a warning at
startup. Keep the default RS256 signer unless all relying parties accept
ES256.

## Upstream contribution status

Nothing from this work has been proposed to `dexidp/dex` yet. Upstream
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
| Resource registry, RFC 9068 tokens, resource-bound code/refresh/device/exchange (#20, #2, #3, #22, #23) | candidate, not yet proposed (DEP) | standard mechanics (RFC 8707, RFC 9068, RFC 8693); significant feature, needs a DEP |
| DPoP (#13) | candidate, not yet proposed | RFC 9449 |
| Client ID Metadata Documents (#7, #21) | candidate, not yet proposed | draft-03; needs a DEP while the draft moves |
| ID-JAG issuance extensions and redemption, JWT-DPoP (#9, #10, #24) | candidate, not yet proposed | extends the merged upstream issuer; drafts (ID-JAG -06, JWT-DPoP -02) |
| WAG redemption, generic part (#11): clientless JWT bearer redemption of typed workload assertions, workload grants on resources, single-use replay and lifecycle checks | candidate, not yet proposed (DEP) | see [wag.md](wag.md#upstream-proposal) |
| WAG provider profile (#11) | retained locally for now | pinned draft-02 revision with vendor-beta behavior |
| Assertion trust, lifecycle controls, audit (#4, #8, #14) | candidate, not yet proposed | general facilities; issuer/tenant registrations stay deployment configuration |
| Generic RFC 8693 actor processing (#12): verified actor token, nested `act`, bounded chains | candidate, not yet proposed | see [delegation.md](delegation.md#upstream-direction) |
| Delegation records and WAG-as-actor composition (#12) | retained locally for now | deployment profile; agent task contracts are not Dex's |
| RAR and step-up protocol behavior (#16, #17) | candidate, not yet proposed | RFC 9396, RFC 9470; detail types and assurance mappings stay configuration |
| Interop harness and examples (#15) | retained locally | evidence for this fork's matrix |
