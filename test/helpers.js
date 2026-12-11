import assert from "node:assert/strict";
import { SecretCluster } from "../src/cluster.js";
import { Metrics, measured, withRetry } from "../src/metrics.js";

export async function buildCluster({ secrets = 8, replicas = 3, ...options } = {}) {
  const cluster = new SecretCluster(options);
  const pairs = Array.from({ length: secrets }, (_, index) => [
    `secret-${index}`,
    `payload-${index}`,
  ]);
  await cluster.bootstrap({ replicaCount: replicas, secrets: pairs });
  return { cluster, pairs, metrics: new Metrics() };
}

export async function clientRead(cluster, metrics, name) {
  return measured(metrics, "read", name, () =>
    withRetry(() => cluster.read(name), { attempts: 3, baseDelayMs: 5 }),
  );
}

export async function clientWrite(cluster, metrics, name, value, expectedVersion) {
  return measured(metrics, "write", name, () =>
    withRetry(() => cluster.write(name, value, expectedVersion), {
      attempts: 3,
      baseDelayMs: 5,
    }),
  );
}

export async function assertAllReadable(cluster, pairs) {
  for (const [name, value] of pairs) {
    const result = await cluster.read(name);
    assert.equal(result.plaintext, value);
  }
}

export function assertCacheBounds(cluster) {
  for (const replica of cluster.replicas) {
    assert.ok(replica.dekCache.size <= replica.dekCache.limit);
    assert.ok(replica.cipherCache.size <= replica.cipherCache.limit);
    assert.ok(replica.dekCache.stats.highWater <= replica.dekCache.limit);
    assert.ok(replica.cipherCache.stats.highWater <= replica.cipherCache.limit);
  }
  assert.ok(cluster.controller.backlog.size <= cluster.controller.backlog.limit);
  assert.ok(cluster.controller.backlog.stats.highWater <= cluster.controller.backlog.limit);
  assert.ok(cluster.kms.primary.sem.inFlight <= cluster.kms.primary.sem.limit);
  assert.ok(cluster.kms.standby.sem.inFlight <= cluster.kms.standby.sem.limit);
}

export function assertEveryRecordSingleIdentity(cluster) {
  for (const entry of cluster.store.listAll()) {
    const { record } = entry;
    assert.equal(record.format, "v1");
    assert.equal(record.version, entry.version);
    assert.equal(record.wrappedDek.keyID, record.keyID);
    assert.equal(typeof record.gen, "number");
    assert.equal(typeof record.contentVersion, "number");
  }
}

export async function assertAllOnGen(cluster, gen) {
  const entries = cluster.store.listAll();
  assert.ok(entries.length > 0);
  for (const entry of entries) {
    assert.equal(entry.record.gen, gen, `${entry.name} still on gen ${entry.record.gen}`);
  }
}

export { assert };
