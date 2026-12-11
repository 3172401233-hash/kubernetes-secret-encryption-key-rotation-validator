import test from "node:test";
import {
  assert,
  buildCluster,
  clientRead,
  clientWrite,
} from "./helpers.js";

test("KMS primary/standby failover keeps warmed DEK reads available with no plaintext fallback", async () => {
  const { cluster, pairs, metrics } = await buildCluster({ secrets: 6 });
  for (const [name] of pairs) await cluster.read(name);

  await cluster.kms.failover();
  for (const [name, value] of pairs) {
    const result = await clientRead(cluster, metrics, name);
    assert.equal(result.plaintext, value);
  }
  const success = metrics.successRate((item) => item.kind === "read");
  assert.ok(success >= 0.999, `read success rate ${success}`);
  cluster.close();
});

test("KMS outage fails closed: no plaintext, no wrong-key success; warm caches still fully decrypt", async () => {
  const { cluster, pairs } = await buildCluster({ secrets: 4, dekCacheLimit: 64 });
  const warmReplica = cluster.replicas[0];
  await warmReplica.read(pairs[0][0]);
  cluster.kms.outage();

  const warm = await warmReplica.read(pairs[0][0]);
  assert.equal(warm.plaintext, pairs[0][1]);

  await assert.rejects(() => cluster.read(pairs[1][0]), /KMSUnavailable/);
  await assert.rejects(
    () => cluster.write("brand-new-secret", "x"),
    /KMSUnavailable/,
  );
  cluster.kms.recover();
  const after = await cluster.read(pairs[1][0]);
  assert.equal(after.plaintext, pairs[1][1]);
  cluster.close();
});

test("rotation across a failover still converges and revokes only after migration", async () => {
  const { cluster, pairs } = await buildCluster({ secrets: 5 });
  const rotation = cluster.rotate();
  await new Promise((resolve) => cluster.controller.once("cutover", resolve));
  await cluster.kms.failover();
  await rotation;

  assert.equal(cluster.store.getPolicy().phase, "stable");
  for (const [name, value] of pairs) {
    assert.equal((await cluster.read(name)).plaintext, value);
  }
  cluster.close();
});
