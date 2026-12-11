import test from "node:test";
import { assert, buildCluster } from "./helpers.js";
import { KeyState } from "../src/kms.js";

test("rollback before revocation rewrites every object back to the previous KEK", async () => {
  const { cluster, pairs } = await buildCluster({ secrets: 6, concurrency: 1 });
  const oldKeyID = cluster.store.getPolicy().writeKeyID;

  let cutoverSeen = false;
  cluster.controller.on("cutover", () => {
    cutoverSeen = true;
  });
  const rotation = cluster.rotate();
  await new Promise((resolve) => cluster.controller.once("cutover", resolve));
  assert.equal(cutoverSeen, true);
  assert.equal(cluster.store.keyState(oldKeyID), KeyState.DRAINING);
  const newKeyID = cluster.store.getPolicy().writeKeyID;

  const policy = await cluster.controller.rollback(1);
  await rotation.catch(() => {});

  assert.equal(policy.phase, "stable");
  assert.equal(policy.writeKeyID, oldKeyID);
  assert.equal(cluster.store.keyState(newKeyID), KeyState.REVOKED);
  for (const [name, value] of pairs) {
    const result = await cluster.read(name);
    assert.equal(result.plaintext, value);
    assert.equal(result.keyID, oldKeyID);
  }
  cluster.close();
});
