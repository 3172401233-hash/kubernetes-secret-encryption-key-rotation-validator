import test from "node:test";
import { assert, buildCluster } from "./helpers.js";
import { QuarantineError } from "../src/errors.js";

test("snapshot restore bumps the fencing epoch and wipes every replica cache", async () => {
  const { cluster, pairs } = await buildCluster({ secrets: 3 });
  await cluster.read(pairs[0][0]);
  assert.ok(cluster.replicas.every((replica) => replica.cipherCache.size > 0));

  const snapshot = cluster.snapshot();
  await cluster.write(pairs[0][0], "after-snapshot");
  cluster.restore(snapshot);
  cluster.reconcileAfterRestore();

  assert.ok(cluster.replicas.every((replica) => replica.cipherCache.size === 0));
  assert.ok(cluster.replicas.every((replica) => replica.dekCache.size === 0));
  const restored = await cluster.read(pairs[0][0]);
  assert.equal(restored.plaintext, pairs[0][1]);
  cluster.close();
});

test("objects restored under a revoked KEK are quarantined, never silently served stale", async () => {
  const { cluster, pairs } = await buildCluster({ secrets: 3 });
  const preRotationSnapshot = cluster.snapshot();
  await cluster.rotate();
  assert.equal(cluster.store.getPolicy().phase, "stable");

  cluster.restore(preRotationSnapshot);
  cluster.reconcileAfterRestore();

  await assert.rejects(
    () => cluster.read(pairs[0][0]),
    (err) => err instanceof QuarantineError,
  );
  assert.equal(
    cluster.store.getQuarantineReason(pairs[0][0]).includes("revoked"),
    true,
  );
  cluster.close();
});
