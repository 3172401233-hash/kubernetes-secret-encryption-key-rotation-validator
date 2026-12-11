import test from "node:test";
import { assert, assertAllOnGen, buildCluster } from "./helpers.js";

test("all replicas converge on the rotation result within 10 seconds", async () => {
  const { cluster, pairs } = await buildCluster({ secrets: 20 });
  const deadline = 10_000;
  const start = Date.now();
  await cluster.rotate();
  const elapsed = Date.now() - start;
  assert.ok(elapsed < deadline, `rotation took ${elapsed}ms`);

  await new Promise((resolve) => setImmediate(resolve));
  const policy = cluster.store.getPolicy();
  for (const replica of cluster.replicas) {
    assert.equal(replica.policy.revision, policy.revision);
    assert.equal(replica.policy.gen, policy.gen);
    assert.equal(replica.policy.writeKeyID, policy.writeKeyID);
    assert.equal(replica.storeEpoch, cluster.store.epoch);
  }
  await assertAllOnGen(cluster, policy.gen);
  cluster.close();
});

test("convergence bound holds with concurrent client writes and a failover", async () => {
  const { cluster } = await buildCluster({ secrets: 10 });
  const writers = Array.from({ length: 4 }, (_, worker) =>
    (async () => {
      for (let i = 0; i < 25; i++) {
        try {
          await cluster.write(`hot-secret-${worker}`, `v${i}`);
        } catch {
          /* retryable client jitter */
        }
      }
    })(),
  );
  const start = Date.now();
  const rotation = cluster.rotate();
  setTimeout(() => cluster.kms.failover(), 15);
  await rotation;
  await Promise.all(writers);
  assert.ok(Date.now() - start < 10_000);
  assert.equal(cluster.store.getPolicy().phase, "stable");
  cluster.close();
});
