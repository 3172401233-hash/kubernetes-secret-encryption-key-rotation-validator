import test from "node:test";
import { assert, assertCacheBounds, buildCluster } from "./helpers.js";
import { CorruptRecordError, KeyIDMismatchError } from "../src/errors.js";

test("DEK, ciphertext, backlog and KMS queues all have real enforced memory ceilings", async () => {
  const { cluster } = await buildCluster({
    secrets: 2,
    dekCacheLimit: 4,
    cipherCacheLimit: 4,
    backlogLimit: 8,
    kmsQueueLimit: 4,
  });
  for (let i = 0; i < 60; i++) {
    await cluster.write(`bulk-${i}`, `payload-${i}`);
  }
  for (let i = 0; i < 60; i++) {
    await cluster.read(`bulk-${i}`).catch(() => {});
  }
  assertCacheBounds(cluster);
  assert.ok(cluster.replicas[0].dekCache.stats.evictions > 0);
  assert.ok(cluster.replicas[0].cipherCache.stats.evictions > 0);
  cluster.close();
});

test("tampered key ID cannot decrypt a ciphertext bound to another key", async () => {
  const { cluster } = await buildCluster({ secrets: 1 });
  const entry = cluster.store.getSecret("secret-0");
  const tampered = structuredClone(entry.record);
  tampered.wrappedDek.keyID = "KEK-imposter";
  await assert.rejects(
    () =>
      import("../src/envelope.js").then(({ decryptRecord }) =>
        decryptRecord(cluster.kms.provider, tampered),
      ),
    (err) => err instanceof KeyIDMismatchError,
  );
  cluster.close();
});

test("AAD tampering (wrong version or generation) fails authenticated decryption", async () => {
  const { cluster } = await buildCluster({ secrets: 1 });
  const entry = cluster.store.getSecret("secret-0");
  const tampered = structuredClone(entry.record);
  tampered.version += 1;
  await assert.rejects(
    () =>
      import("../src/envelope.js").then(({ decryptRecord }) =>
        decryptRecord(cluster.kms.provider, tampered),
      ),
    (err) => err instanceof CorruptRecordError || err instanceof KeyIDMismatchError,
  );
  cluster.close();
});

test("no record can ever be persisted in plaintext", async () => {
  const { cluster } = await buildCluster({ secrets: 1 });
  assert.throws(
    () =>
      cluster.store.putSecret("x", { format: "v1", ciphertext: null, plaintext: true }),
    /PlaintextDowngrade/,
  );
  cluster.close();
});
