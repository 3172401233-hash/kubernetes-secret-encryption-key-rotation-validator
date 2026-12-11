import test from "node:test";
import {
  assert,
  assertAllOnGen,
  assertAllReadable,
  assertCacheBounds,
  assertEveryRecordSingleIdentity,
  buildCluster,
} from "./helpers.js";
import { KeyState } from "../src/kms.js";

test("rotation completes with one generation, one keyID and one contentVersion per Secret version", async () => {
  const { cluster, pairs } = await buildCluster();
  const before = await cluster.read(pairs[0][0]);
  assert.equal(before.gen, 1);

  await cluster.rotate();
  const policy = cluster.store.getPolicy();
  assert.equal(policy.phase, "stable");
  assert.equal(policy.gen, 2);
  assert.deepEqual(policy.readKeyIDs, [policy.writeKeyID]);

  await assertAllOnGen(cluster, 2);
  await assertAllReadable(cluster, pairs);
  assertEveryRecordSingleIdentity(cluster);

  const oldKeyID = before.keyID;
  assert.equal(cluster.store.keyState(oldKeyID), KeyState.REVOKED);
  assert.equal(cluster.kms.primary.keys.get(oldKeyID).state, KeyState.REVOKED);
  assertCacheBounds(cluster);
  cluster.close();
});

test("post-rotation writes use the new KEK and keep contentVersion aligned", async () => {
  const { cluster, pairs } = await buildCluster();
  await cluster.rotate();
  const current = await cluster.read(pairs[0][0]);
  const written = await cluster.write(pairs[0][0], "rotated-payload");
  assert.equal(written.gen, 2);
  assert.equal(written.keyID, cluster.store.getPolicy().writeKeyID);
  assert.equal(written.contentVersion, current.contentVersion + 1);
  const reread = await cluster.read(pairs[0][0]);
  assert.equal(reread.plaintext, "rotated-payload");
  assert.equal(reread.version, written.version);
  assertCacheBounds(cluster);
  cluster.close();
});
