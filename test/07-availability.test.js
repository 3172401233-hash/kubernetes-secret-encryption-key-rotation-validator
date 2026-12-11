import test from "node:test";
import {
  assert,
  buildCluster,
  clientRead,
  clientWrite,
} from "./helpers.js";

test("privileged Secret read/write success rate stays at or above 99.9% across fault windows", async () => {
  const { cluster, pairs, metrics } = await buildCluster({ secrets: 10 });
  for (const [name] of pairs) await cluster.read(name);

  const workload = [];
  for (let round = 0; round < 40; round++) {
    for (const [name, value] of pairs) {
      workload.push(
        clientRead(cluster, metrics, name).then((result) =>
          assert.equal(result.plaintext, value),
        ),
      );
    }
    workload.push(
      clientWrite(cluster, "hot", `round-${round}`).catch(() => {}),
    );
  }

  const faultTimer = setInterval(() => {
    cluster.kms.outage();
    setTimeout(() => cluster.kms.recover(), 30);
  }, 120);
  await Promise.all(workload);
  clearInterval(faultTimer);

  const rate = metrics.successRate((item) => item.kind === "read");
  assert.ok(rate >= 0.999, `privileged read success rate ${rate}`);
  const writeRate = metrics.successRate((item) => item.kind === "write");
  assert.ok(writeRate >= 0.999, `write success rate ${writeRate}`);
  cluster.close();
});

test("unaffected Secrets remain fully available while one object is quarantined", async () => {
  const { cluster, pairs } = await buildCluster({ secrets: 4 });
  cluster.store.quarantine(pairs[0][0], "synthetic-drill");
  await assert.rejects(() => cluster.read(pairs[0][0]), /quarantined/);
  for (const [name, value] of pairs.slice(1)) {
    const result = await cluster.read(name);
    assert.equal(result.plaintext, value);
  }
  cluster.close();
});
