# Kubernetes Secret Encryption Key Rotation Validator

A dependency-free simulator and invariant validator for envelope-encryption
KEK rotation of Kubernetes-style Secrets, exercised against the worst-case
interleaving of KMS primary/standby failover, etcd snapshot restore, stale
replicas, and in-flight rewrites of ciphertext.

## Why this exists

During a rotation several failures can interleave:

- one replica already writes with the new KEK while another still serves an
  object from a local DEK/ciphertext cache;
- a revoked KEK is asked to wrap a brand-new DEK;
- an etcd snapshot restores objects that only an old KMS provider instance
  can decrypt, or whose key ID no longer matches their ciphertext;
- a KMS outage tempts the system into plaintext or wrong-key responses;
- a crash halfway through migration risks half-migrated objects.

This repository models each component deterministically, injects those
faults, and asserts the safety invariants rather than relying on hope.

## Architecture

| Module | Responsibility |
| --- | --- |
| `src/kms.js` | Primary/standby KMS providers, KEK lifecycle (`ACTIVE`/`DRAINING`/`REVOKED`/`ESCROWED`), bounded in-flight semaphore, failover, escrow unwrap. |
| `src/store.js` | Versioned etcd-like KV, policy document with optimistic revision, write fencing against stale KEKs, snapshot/restore with a monotonic fencing epoch, quarantine. |
| `src/envelope.js` | AES-256-GCM envelope encryption. AAD binds the full identity tuple `(name, version, gen, keyID, contentVersion, contentHash)`. |
| `src/replica.js` | API Server replica: bounded DEK and ciphertext caches, epoch/version-validated cache use, fail-closed reads, stale-policy write retry. |
| `src/controller.js` | Phased rotation, bounded migration backlog, resumable/rollback/escrow flows, cross-provider revocation. |
| `src/mutex.js` | Per-Secret async mutex serialising client writes and migration read-modify-write transactions. |
| `src/bounded-cache.js`, `src/bounded-queue.js` | Real, enforced memory ceilings (LRU eviction / hard-limit rejection). |
| `src/cluster.js` | Wires replicas, store, KMS and controller; snapshot/restore reconciliation. |
| `src/metrics.js` | Success-rate accounting and bounded client retries. |
| `src/validator.js` | Standalone CLI that runs every invariant scenario and prints PASS/FAIL. |

## Rotation state machine

1. **Prepare** — create a new KEK on the active provider and replicate it to
   the standby. No data changes yet, so this phase is freely retryable.
2. **Cutover** — atomically publish a new policy revision: new writes use the
   new KEK; the old KEK moves to `DRAINING` (decrypt-only). Both key IDs
   remain readable.
3. **Migrate** — every old-generation object is decrypted and re-encrypted in
   a per-Secret locked transaction. Each object stays a single, complete
   envelope; there is never a half-migrated record.
4. **Revoke** — only after zero old-generation objects remain, the old KEK is
   revoked on every provider that holds it, and the policy returns to
   `stable` with a single read key.

A KMS outage during migration parks the policy at `reconciling` (all objects
still whole), and `resume()` continues from durable state. `rollback(gen)`
reverses a cutover before revocation; `escrowRecover(name)` is the explicit,
audited break-glass path for an object restored under an already-revoked KEK.

## Invariants and where they are proven

| # | Invariant | Enforcement | Tests |
| --- | --- | --- | --- |
| I1 | One gen + keyID + contentVersion per Secret version | GCM AAD identity tuple, version CAS | `01`, `10` |
| I2 | Revoked KEK cannot take new writes | store fence on policy key + key state; LRU/epoch cache invalidation | `02` |
| I3 | Every successful read is a full decrypt of current content | version/epoch-validated caches, no cross-request plaintext cache | `01`, `03`, `10` |
| I4 | Failed rotation leaves only whole, recoverable objects | phased policy, `reconciling` + `resume` | `05` |
| I5 | KMS down never returns plaintext or a wrong key | fail-closed KMS, warm DEK still fully decrypts, cold path errors | `03` |
| I6 | All replicas converge within 10 s | pub/sub policy/epoch fan-out, atomic revision | `06` |
| I7 | Snapshot restore cannot serve stale/old-key data | monotonic epoch wipes caches; revoked-key objects quarantined; escrow recovery | `04`, `05` |
| I8 | keyID/ciphertext mismatch and AAD tampering fail | GCM auth tag + keyID equality + AAD binding | `08` |
| I9 | Real memory ceilings for DEK, ciphertext, backlog, KMS queue | LRU limits, bounded backlog, KMS semaphore | `08` |
| I10 | Plaintext persistence is impossible | store rejects non-envelope records | `08` |
| I11 | Privileged Secret success rate >= 99.9% under faults | DEK caching + bounded retries; unaffected Secrets stay available | `07`, validator |

## Running

```bash
npm test          # 21 node:test cases, no external dependencies
npm run validate  # end-to-end invariant report (exit code 1 on any failure)
```

Requires Node.js >= 20 (uses the built-in test runner and Web Crypto APIs).
