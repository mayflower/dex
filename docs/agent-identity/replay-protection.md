# Replay protection

Tracking: [mayflower/dex#1](https://github.com/mayflower/dex/issues/1) · Implemented in
[mayflower/dex#5](https://github.com/mayflower/dex/issues/5).

Client assertions, workload authorization grants (WAG) and DPoP proofs are
single-use inputs. A process-local "seen" map cannot stop two Dex replicas from
accepting the same input concurrently. Dex therefore records accepted inputs in
its configured storage with one atomic insert, so exactly one replica wins.

The primitive is `server/replay`. It implements storage and concurrency
semantics only; JWT verification, grant authorization and DPoP validation stay
with the features that consume it (#6, #21, #22).

## Two steps: prepare and consume

| Step | Where it runs | Touches storage |
| --- | --- | --- |
| `Prepare(profile, key, notAfter)` | In the validator, after signature, time, trust and policy checks succeeded | No |
| `Consume(pending)` | At the end of the authorized operation, before the token or protected response is returned | Yes, one atomic insert |

Because `Prepare` is stateless, an input that fails any check (bad signature,
wrong audience, unauthorized resource, expired) can never use up the replay
identifier of a later valid request.

`Consume` returns:

| Result | Meaning | What the consumer does |
| --- | --- | --- |
| `nil` | First acceptance | Issue the token |
| `ErrReplayed` | Accepted before, on any replica | Reject with the profile's error (for example `invalid_grant`, `invalid_client`, `invalid_dpop_proof`) |
| `ErrUnavailable` | Storage failed | **Fail closed**: `500 server_error`; never treat it as a cache miss |
| `ErrExpired` | Validity ended between prepare and consume | Reject as expired |

Consumed input is never restored. If issuance fails after `Consume`, the client
has to present a fresh assertion or proof. This makes retries safe: a retry with
the same input is rejected as a replay instead of being accepted twice.

## Profiles

Each protocol profile has a fixed, typed namespace and its own single-use
decision. No claim of the input can choose the namespace.

| Profile | Namespace | Single use | Key context | Maximum retention |
| --- | --- | --- | --- | --- |
| Client assertion (RFC 7523, local profile) | `client_assertion` | yes | issuer + client | 1 h |
| WAG (Anthropic acceptance rules) | `wag` | yes | issuer + tenant/client | 1 h |
| DPoP proof (RFC 9449 §11.1) | `dpop` | yes | issuer + proof-key thumbprint | 10 min |
| ID-JAG | `id_jag` | **no** by default: reuse within the lifetime is permitted; **yes** for an issuer with `singleUse: true` | issuer + tenant | 1 h |

The ID-JAG profile exists so that ID-JAG never inherits single use by
accident. For a reusable ID-JAG, consuming records nothing and always
succeeds. An `assertionTrust` entry with `singleUse: true` makes its
issuer's ID-JAGs single use ([id-jag-dpop.md](id-jag-dpop.md#replay-policy)).

## What is stored

- **Only a digest.** The stored ID is SHA-256 over a versioned,
  length-prefixed encoding of namespace, issuer, context and identifier: always
  64 hex characters. Raw assertions, tokens, proofs and identifiers are never
  stored or logged. Length prefixes make the encoding injective: moving bytes
  between issuer, context and identifier yields a different key and cannot forge
  another namespace. A key is not needed, because replay identifiers are not
  secret, and an unkeyed digest needs no secret shared between replicas.
- **Bounded input.** Identifiers over 256 bytes and issuer or context values
  over 2048 bytes are rejected.
- **Bounded retention.** A validator accepts an input until its validity end
  plus the profile's clock skew. The entry is kept 5 minutes longer
  (`replay.GCGrace`): its stored expiry is validity end + clock skew +
  5 minutes. An input that would have to be remembered longer than the
  profile's maximum retention is rejected (`ErrLifetimeTooLong`) instead of being
  forgotten early. Garbage collection therefore can never re-admit a
  still-valid input, however often it runs.
- Expired entries are removed by Dex's regular garbage collection, and the
  run's log line reports `replay_entries`. Every run collects all expired
  entries. The Kubernetes backend lists them in pages of 500, following the
  API server's continue tokens, and so does every other kind it collects.
  etcd reads replay entries in pages of 500 keys. Entries therefore do not
  pile up, however many replay-protected requests arrive between runs.

## Authorization codes and refresh tokens

Authorization codes and refresh tokens do not use this primitive. A code is
consumed by its atomic deletion. A refresh token is rotated by an atomic
update of its stored row. Their replay detection and the revocation it
triggers are described in [resources.md](resources.md#rotation-and-reuse)
and [resources.md](resources.md#authorization-codes). Both work through
shared storage, so they apply across replicas.

### Clock assumption

Each replica decides with its own clock whether an input is still valid, and
garbage collection deletes entries with the clock of whichever replica runs
it. Without the grace, a replica whose clock runs ahead could delete an entry
that a replica running behind still needs, and that replica would then accept
the input a second time. The grace covers that: **the clocks of all replicas
must differ by less than 5 minutes**. Keep them synchronized (NTP); a larger
skew reopens the replay window on the slower replica. The grace only delays
cleanup, so it costs storage for a few more minutes and never makes a
validator accept anything it would otherwise refuse.

## Storage guarantees

| Backend | Atomic mechanism | Shared across replicas |
| --- | --- | --- |
| SQL: Postgres, MySQL | Primary-key insert on `replay_entry` | Yes |
| SQL: SQLite3 | Primary-key insert | Only processes on the same host and file |
| ent: Postgres, MySQL, SQLite3 | Unique ID insert | As for SQL |
| etcd | Transaction compare on create revision | Yes |
| Kubernetes CRDs | API server name uniqueness (409 Conflict); new CRD `replayentries.dex.coreos.com` | Yes |
| memory | Process mutex | No: the memory backend shares no state at all and is for single-process use and tests only |

Every backend implements the same atomic insert, so there is no per-process
fallback and no silent downgrade. With the Kubernetes backend and
`crdHandling: check`, apply `scripts/manifests/crds/replayentries.yaml` before
upgrading.

The SQL migration adds the table `replay_entry` with an index on `expiry`.
The upgrade notes of all features are in [upgrading.md](upgrading.md).

## Observability

`dex_replay_checks_total{namespace, result}` counts decisions. `result` is one of
`accepted`, `replayed`, `reusable`, `storage_error` or `rejected` (key bounds or
time checks failed in `Prepare`). Both labels come from fixed sets. A storage
failure is also logged as `replay protection storage failure`, with the
namespace but without the identifier.

## Verification

- Storage conformance (`ReplayEntry`, `ReplayEntryConcurrentCreate`) runs on
  every backend's test suite.
- `server/replay` `TestCleanupNeverReadmits` and
  `TestCleanupUnderReplicaClockSkew` collect garbage at every step of an
  input's window, the latter with the clock of a replica 4 minutes ahead; the
  input is never accepted twice.
- `server/replay` `TestMultiInstanceRace` opens two independent storage
  connections per real backend (Postgres, MySQL 8, ent/Postgres, etcd; enabled
  through the usual `DEX_*` test variables). They race 16 writers for the same
  input in 10 rounds; exactly one wins each round. After both instances are
  closed, a restarted instance still rejects every consumed input.
