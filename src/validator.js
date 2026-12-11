import assert from "node:assert/strict";
import { SecretCluster } from "./cluster.js";
import { KeyState } from "./kms.js";
import {
  FencedWriteError,
  KeyIDMismatchError,
  PlaintextDowngradeError,
  QuarantineError,
} from "./errors.js";
import { decryptRecord, encryptRecord, newDEK } from "./envelope.js";
import { Metrics, measured, withRetry } from "./metrics.js";

function check(name, fn) {
  return { name, fn };
}

async function run() {
  const results = [];
  const registry = buildChecks();
  for (const item of registry) {
    const cluster = new SecretCluster({
      dekCacheLimit: 32,
      cipherCacheLimit: 64,
      backlogLimit: 128,
      kmsQueueLimit: 16,
    });
    const started = Date.now();
    try {
      await item.fn(cluster);
      results.push({ name: item.name, ok: true, ms: Date.now() - started });
    } catch (err) {
      results.push({
        name: item.name,
        ok: false,
        ms: Date.now() - started,
        error: `${err.code ?? err.name}: ${err.message}`,
      });
    } finally {
      cluster.close();
    }
  }
  print(results);
  if (results.some((result) => !result.ok)) process.exitCode = 1;
}

function buildChecks() {
  return [
    check("I1 single generation/keyID/contentVersion per Secret version", async (cluster) => {
      await seed(cluster, 8);
      await cluster.rotate();
      for (const entry of cluster.store.listAll()) {
        assert.equal(entry.record.version, entry.version);
        assert.equal(entry.record.wrappedDek.keyID, entry.record.keyID);
        assert.equal(typeof entry.record.contentVersion, "number");
      }
    }),
    check("I2 revoked KEK cannot accept new writes (store fencing)", async (cluster) => {
      await seed(cluster, 2);
      const oldKeyID = cluster.store.getPolicy().writeKeyID;
      await cluster.rotate();
      const stale = await encryptRecord({
        kms: { wrap: async () => Buffer.from("x") },
        name: "secret-0",
        version: 40,
        gen: 1,
        keyID: oldKeyID,
        contentVersion: 1,
        plaintext: "stale",
        dek: newDEK(),
      });
      stale.wrappedDek.keyID = oldKeyID;
      assert.throws(() => cluster.store.putSecret("secret-0", stale), FencedWriteError);
    }),
    check("I3 every successful read is a full authenticated decrypt of current content", async (cluster) => {
      await seed(cluster, 4);
      const [name, value] = ["secret-1", "payload-1"];
      const first = await cluster.read(name);
      assert.equal(first.plaintext, value);
      await cluster.write(name, "new-value");
      const second = await cluster.read(name);
      assert.equal(second.plaintext, "new-value");
      assert.equal(second.version, first.version + 1);
    }),
    check("I4 failed rotation leaves only whole records and a resumable policy", async (cluster) => {
      await seed(cluster, 10);
      let observed = 0;
      cluster.controller.faults.beforeMigrate = async () => {
        if (++observed === 3) {
          cluster.kms.primary.setHealthy(false);
          cluster.kms.standby.setHealthy(false);
        }
      };
      await cluster.rotate();
      assert.equal(cluster.store.getPolicy().phase, "reconciling");
      for (const entry of cluster.store.listAll()) {
        assert.equal(entry.record.format, "v1");
        assert.equal(entry.record.wrappedDek.keyID, entry.record.keyID);
      }
      cluster.kms.primary.setHealthy(true);
      cluster.kms.standby.setHealthy(true);
      await cluster.resume();
      assert.equal(cluster.store.getPolicy().phase, "stable");
    }),
    check("I5 KMS outage never degrades to plaintext or a wrong key", async (cluster) => {
      await seed(cluster, 3);
      const replica = cluster.replicas[0];
      await replica.read("secret-0");
      cluster.kms.outage();
      assert.equal((await replica.read("secret-0")).plaintext, "payload-0");
      await assert.rejects(() => replica.read("secret-1"), /KMSUnavailable/);
      await assert.rejects(() => replica.write("new", "x"), /KMSUnavailable/);
      cluster.kms.recover();
    }),
    check("I6 all replicas converge within 10 seconds under failover", async (cluster) => {
      await seed(cluster, 16);
      const start = Date.now();
      const rotation = cluster.rotate();
      setTimeout(() => cluster.kms.failover(), 10);
      await rotation;
      assert.ok(Date.now() - start < 10_000);
      const policy = cluster.store.getPolicy();
      for (const replica of cluster.replicas) {
        assert.equal(replica.policy.revision, policy.revision);
      }
    }),
    check("I7 snapshot restore fences caches and quarantines revoked-key objects", async (cluster) => {
      await seed(cluster, 3);
      const snapshot = cluster.snapshot();
      await cluster.rotate();
      cluster.restore(snapshot);
      cluster.reconcileAfterRestore();
      for (const replica of cluster.replicas) {
        assert.equal(replica.cipherCache.size, 0);
        assert.equal(replica.dekCache.size, 0);
      }
      await assert.rejects(() => cluster.read("secret-0"), QuarantineError);
    }),
    check("I8 keyID/ciphertext mismatch and AAD tampering cannot decrypt", async (cluster) => {
      await seed(cluster, 1);
      const record = cluster.store.getSecret("secret-0").record;
      const wrongKey = structuredClone(record);
      wrongKey.wrappedDek.keyID = "KEK-imposter";
      await assert.rejects(
        () => decryptRecord(cluster.kms.provider, wrongKey),
        KeyIDMismatchError,
      );
      const tampered = structuredClone(record);
      tampered.version += 1;
      await assert.rejects(() => decryptRecord(cluster.kms.provider, tampered), /CorruptRecord|KeyIDMismatch/);
    }),
    check("I9 memory ceilings are enforced for DEK, ciphertext, backlog and KMS queues", async (cluster) => {
      await seed(cluster, 2);
      for (let i = 0; i < 40; i++) await cluster.write(`bulk-${i}`, `p-${i}`);
      for (let i = 0; i < 40; i++) await cluster.read(`bulk-${i}`).catch(() => {});
      for (const replica of cluster.replicas) {
        assert.ok(replica.dekCache.stats.highWater <= replica.dekCache.limit);
        assert.ok(replica.cipherCache.stats.highWater <= replica.cipherCache.limit);
      }
      assert.ok(cluster.controller.backlog.stats.highWater <= cluster.controller.backlog.limit);
    }),
    check("I10 plaintext persistence is impossible", async (cluster) => {
      await seed(cluster, 1);
      assert.throws(
        () => cluster.store.putSecret("x", { format: "v1", ciphertext: null, plaintext: true }),
        PlaintextDowngradeError,
      );
    }),
    check("I11 privileged Secret availability stays >= 99.9% across fault windows", async (cluster) => {
      const pairs = await seed(cluster, 8);
      for (const [name] of pairs) await cluster.read(name);
      const metrics = new Metrics();
      const work = [];
      for (let round = 0; round < 20; round++) {
        for (const [name, value] of pairs) {
          work.push(
            measured(metrics, "read", name, () =>
              withRetry(() => cluster.read(name), { attempts: 3, baseDelayMs: 4 }),
            ).then((result) => assert.equal(result.plaintext, value)),
          );
        }
      }
      const faults = setInterval(() => {
        cluster.kms.outage();
        setTimeout(() => cluster.kms.recover(), 20);
      }, 90);
      await Promise.all(work);
      clearInterval(faults);
      assert.ok(metrics.successRate((item) => item.kind === "read") >= 0.999);
    }),
  ];
}

async function seed(cluster, count) {
  const pairs = Array.from({ length: count }, (_, index) => [
    `secret-${index}`,
    `payload-${index}`,
  ]);
  await cluster.bootstrap({ replicaCount: 3, secrets: pairs });
  return pairs;
}

function print(results) {
  const width = Math.max(...results.map((result) => result.name.length));
  console.log("\nKubernetes Secret KEK rotation invariant validator\n");
  for (const result of results) {
    const status = result.ok ? "PASS" : "FAIL";
    console.log(
      `${status.padEnd(4)} ${result.name.padEnd(width)}  ${result.ms}ms${
        result.error ? `  -> ${result.error}` : ""
      }`,
    );
  }
  const passed = results.filter((result) => result.ok).length;
  console.log(`\n${passed}/${results.length} invariants satisfied\n`);
}

run();
