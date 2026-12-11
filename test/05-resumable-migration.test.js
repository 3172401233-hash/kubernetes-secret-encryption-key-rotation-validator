import test from "node:test";
import { assert, buildCluster } from "./helpers.js";

test("KMS outage mid-rotation leaves only fully-encrypted objects and resumes to completion", async () => {
  const { cluster, pairs } = await buildCluster({
    secrets: 12,
    maxAttempts: 2,
    concurrency: 2,
  });
  cluster.kms.primary.setLatency(8);
  cluster.kms.standby.setLatency(8);
  let observed = 0;
  cluster.controller.faults.beforeMigrate = async () => {
    observed++;
    if (observed === 3) {
      cluster.kms.primary.setHealthy(false);
      cluster.kms.standby.setHealthy(false);
    }
  };

  await cluster.rotate();
  const paused = cluster.store.getPolicy();
  assert.equal(paused.phase, "reconciling");
  assert.ok(cluster.store.listByGen(1).length > 0);

  for (const entry of cluster.store.listAll()) {
    assert.equal(entry.record.format, "v1");
    assert.ok([1, 2].includes(entry.record.gen));
    assert.equal(entry.record.wrappedDek.keyID, entry.record.keyID);
  }

  cluster.kms.primary.setHealthy(true);
  cluster.kms.standby.setHealthy(true);
  await cluster.resume();
  assert.equal(cluster.store.getPolicy().phase, "stable");
  for (const [name, value] of pairs) {
    assert.equal((await cluster.read(name)).plaintext, value);
  }
  cluster.close();
});

test("escrow recovery can rescue a quarantined restored object without enabling new revoked-key writes", async () => {
  const { cluster, pairs } = await buildCluster({ secrets: 2 });
  const preRotationSnapshot = cluster.snapshot();
  await cluster.rotate();
  const revokedKeyID = [...preRotationSnapshot.store.keyStates].find(
    ([, state]) => state === "REVOKED",
  )?.[0];
  const oldKeyID = preRotationSnapshot.store.policy.writeKeyID;
  assert.equal(cluster.store.keyState(oldKeyID), "REVOKED");

  cluster.restore(preRotationSnapshot);
  cluster.reconcileAfterRestore();
  const name = pairs[0][0];

  await assert.rejects(() => cluster.read(name), /quarantined/);
  const recovered = await cluster.controller.escrowRecover(name);
  assert.equal(recovered.record.keyID, cluster.store.getPolicy().writeKeyID);
  assert.equal((await cluster.read(name)).plaintext, pairs[0][1]);
  cluster.close();
});
