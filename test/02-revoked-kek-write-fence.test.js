import test from "node:test";
import { assert, buildCluster } from "./helpers.js";
import { FencedWriteError } from "../src/errors.js";
import { encryptRecord, newDEK } from "../src/envelope.js";
import { KeyState } from "../src/kms.js";

test("a revoked/draining KEK can never fence in a new write at the store layer", async () => {
  const { cluster } = await buildCluster({ secrets: 2 });
  const oldPolicy = cluster.store.getPolicy();
  const oldKeyID = oldPolicy.writeKeyID;

  await cluster.rotate();
  assert.equal(cluster.store.keyState(oldKeyID), KeyState.REVOKED);

  const staleRecord = await encryptRecord({
    kms: { wrap: async () => Buffer.from("stale-wrap") },
    name: "secret-0",
    version: 99,
    gen: 1,
    keyID: oldKeyID,
    contentVersion: 1,
    plaintext: "stale",
    dek: newDEK(),
  });
  staleRecord.wrappedDek.keyID = oldKeyID;
  assert.throws(
    () => cluster.store.putSecret("secret-0", staleRecord),
    (err) => err instanceof FencedWriteError,
  );
  cluster.close();
});

test("replica holding a stale policy retries against the current write key instead of using a revoked KEK", async () => {
  const { cluster } = await buildCluster({ secrets: 2 });
  await cluster.rotate();
  const staleReplica = cluster.replicas[0];
  staleReplica.policy = { ...cluster.store.getPolicy(), gen: 1, writeKeyID: "stale" };

  const result = await staleReplica.write("secret-1", "fresh-value");
  assert.equal(result.gen, cluster.store.getPolicy().gen);
  assert.equal(result.keyID, cluster.store.getPolicy().writeKeyID);
  const readBack = await cluster.read("secret-1");
  assert.equal(readBack.plaintext, "fresh-value");
  cluster.close();
});
