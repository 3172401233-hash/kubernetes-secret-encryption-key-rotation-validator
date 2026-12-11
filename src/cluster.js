import { RotationController } from "./controller.js";
import { KMSCluster } from "./kms.js";
import { KeyedMutex } from "./mutex.js";
import { APIServerReplica } from "./replica.js";
import { EtcdStore } from "./store.js";

export class SecretCluster {
  constructor(options = {}) {
    this.store = new EtcdStore();
    this.kms = new KMSCluster({ queueLimit: options.kmsQueueLimit ?? 64 });
    this.writeMutex = new KeyedMutex();
    this.controller = new RotationController(this.store, this.kms, {
      ...options,
      writeMutex: this.writeMutex,
    });
    this.replicas = [];
    this.options = options;
    this._rr = 0;
  }

  async bootstrap({ replicaCount = 3, secrets = [] } = {}) {
    const keyID = await this.kms.createReplicatedKey();
    await this.controller.initialize(keyID);
    for (let i = 0; i < replicaCount; i++) {
      this.replicas.push(
        new APIServerReplica(`apiserver-${i}`, this.store, this.kms, this.options),
      );
    }
    for (const [name, value] of secrets) {
      await this.pickReplica().write(name, value);
    }
    return this.store.getPolicy();
  }

  pickReplica() {
    const replica = this.replicas[this._rr % this.replicas.length];
    this._rr++;
    return replica;
  }

  async write(name, value, expectedVersion) {
    return this.writeMutex.run(name, () =>
      this.pickReplica().write(name, value, expectedVersion),
    );
  }

  async read(name) {
    return this.pickReplica().read(name);
  }

  rotate() {
    return this.controller.rotate();
  }

  resume() {
    return this.controller.resume();
  }

  snapshot() {
    const kmsSnapshot = {
      primary: this.kms.primary.snapshotKeys(),
      standby: this.kms.standby.snapshotKeys(),
      activeProvider: this.kms.active === this.kms.primary ? "primary" : "standby",
    };
    return { store: this.store.snapshot(), kms: kmsSnapshot };
  }

  restore(snapshot) {
    this.store.restore(snapshot.store);
    this.kms.primary.restoreKeys(snapshot.kms.primary);
    this.kms.standby.restoreKeys(snapshot.kms.standby);
    this.kms.active =
      snapshot.kms.activeProvider === "standby" ? this.kms.standby : this.kms.primary;
  }

  reconcileAfterRestore() {
    const policy = this.store.getPolicy();
    if (!policy) return null;
    const known = new Set([
      ...policy.readKeyIDs,
      ...this.store._keyStates.keys(),
    ]);
    for (const keyID of known) {
      const provider = this.kms.providerFor(keyID);
      if (!provider.keys.has(keyID)) continue;
      const kmsState = provider.keys.get(keyID).state;
      const storeState = this.store.keyState(keyID);
      if (kmsState !== storeState) {
        this.store.setKeyState(keyID, kmsState);
      }
    }
    return policy;
  }

  close() {
    for (const replica of this.replicas) replica.close();
  }
}
