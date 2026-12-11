import test from "node:test";
import { assert, buildCluster } from "./helpers.js";
import { decryptRecord } from "../src/envelope.js";

test("interleaved client writes and repeated rotations never corrupt an envelope", async () => {
  const { cluster } = await buildCluster({
    secrets: 20,
    dekCacheLimit: 16,
    cipherCacheLimit: 16,
    backlogLimit: 512,
    kmsQueueLimit: 32,
  });
  const writers = Array.from({ length: 6 }, (_, worker) =>
    (async () => {
      for (let i = 0; i < 60; i++) {
        const name = `secret-${i % 20}`;
        try {
          if (i % 3 === 0) await cluster.write(name, `w${worker}-${i}`);
          else await cluster.read(name);
        } catch {
          /* retryable client-side jitter */
        }
      }
    })(),
  );

  for (let round = 0; round < 4; round++) {
    await cluster.rotate();
    if (round === 1) await cluster.kms.failover();
  }
  await Promise.all(writers);

  assert.equal(cluster.store.getPolicy().phase, "stable");
  for (const entry of cluster.store.listAll()) {
    assert.equal(entry.record.version, entry.version);
    await decryptRecord(cluster.kms.provider, entry.record, {
      expected: {
        name: entry.name,
        version: entry.version,
        gen: entry.record.gen,
        keyID: entry.record.keyID,
        contentVersion: entry.record.contentVersion,
      },
    });
  }
  cluster.close();
});
