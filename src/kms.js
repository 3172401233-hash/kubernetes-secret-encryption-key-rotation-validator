import { randomBytes } from "node:crypto";
import {
  KMSBusyError,
  KMSUnavailableError,
  RevokedKeyError,
  UnknownKeyError,
} from "./errors.js";

export const KeyState = Object.freeze({
  ACTIVE: "ACTIVE",
  DRAINING: "DRAINING",
  REVOKED: "REVOKED",
  ESCROWED: "ESCROWED",
});

const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

class Semaphore {
  constructor(limit) {
    this.limit = limit;
    this.inFlight = 0;
    this.stats = { max: 0, rejected: 0 };
  }

  async acquire() {
    if (this.inFlight >= this.limit) {
      this.stats.rejected++;
      throw new KMSBusyError();
    }
    this.inFlight++;
    this.stats.max = Math.max(this.stats.max, this.inFlight);
  }

  release() {
    this.inFlight = Math.max(0, this.inFlight - 1);
  }
}

export class KMSProvider {
  constructor(id) {
    this.id = id;
    this.keys = new Map();
    this.healthy = true;
    this.latencyMs = 0;
    this.sem = new Semaphore(64);
    this.calls = { generate: 0, wrap: 0, unwrap: 0, escrow: 0 };
  }

  setHealthy(healthy) {
    this.healthy = healthy;
  }

  setLatency(ms) {
    this.latencyMs = ms;
  }

  async _gate(keyID, allowStates) {
    if (!this.healthy) throw new KMSUnavailableError(`${this.id} is unreachable`);
    if (this.latencyMs > 0) await delay(this.latencyMs);
    const key = this.keys.get(keyID);
    if (!key) throw new UnknownKeyError(keyID);
    if (!allowStates.includes(key.state)) throw new RevokedKeyError(keyID);
    return key;
  }

  async createKey() {
    if (!this.healthy) throw new KMSUnavailableError(`${this.id} is unreachable`);
    await this.sem.acquire();
    try {
      if (this.latencyMs > 0) await delay(this.latencyMs);
      const keyID = `KEK-${randomBytes(6).toString("hex")}`;
      this.keys.set(keyID, {
        id: keyID,
        state: KeyState.ACTIVE,
        material: randomBytes(32),
      });
      this.calls.generate++;
      return keyID;
    } finally {
      this.sem.release();
    }
  }

  async wrap(keyID, dek) {
    await this.sem.acquire();
    try {
      const key = await this._gate(keyID, [KeyState.ACTIVE]);
      this.calls.wrap++;
      return this._aesWrap(key.material, dek);
    } finally {
      this.sem.release();
    }
  }

  async unwrap(keyID, wrappedDek) {
    await this.sem.acquire();
    try {
      const key = await this._gate(keyID, [KeyState.ACTIVE, KeyState.DRAINING]);
      this.calls.unwrap++;
      return this._aesUnwrap(key.material, wrappedDek);
    } finally {
      this.sem.release();
    }
  }

  async markDraining(keyID) {
    const key = await this._gate(keyID, [KeyState.ACTIVE]);
    key.state = KeyState.DRAINING;
  }

  async revoke(keyID) {
    const key = await this._gate(keyID, [KeyState.DRAINING, KeyState.ACTIVE]);
    key.state = KeyState.REVOKED;
  }

  async escrowUnwrap(keyID, wrappedDek) {
    await this.sem.acquire();
    try {
      if (!this.healthy) throw new KMSUnavailableError(`${this.id} is unreachable`);
      const key = this.keys.get(keyID);
      if (!key) throw new UnknownKeyError(keyID);
      if (key.state !== KeyState.REVOKED) {
        throw new RevokedKeyError(keyID);
      }
      key.state = KeyState.ESCROWED;
      this.calls.escrow++;
      const dek = this._aesUnwrap(key.material, wrappedDek);
      key.state = KeyState.REVOKED;
      return dek;
    } finally {
      this.sem.release();
    }
  }

  _aesWrap(material, dek) {
    const label = Buffer.from("KMSWRAP1");
    const out = Buffer.alloc(label.length + dek.length);
    label.copy(out, 0);
    for (let i = 0; i < dek.length; i++) {
      out[label.length + i] = material[i % material.length] ^ dek[i];
    }
    return out;
  }

  _aesUnwrap(material, wrapped) {
    const label = Buffer.from("KMSWRAP1");
    if (wrapped.subarray(0, label.length).equals(label) === false) {
      throw new UnknownKeyError("wrapped DEK label mismatch");
    }
    const body = wrapped.subarray(label.length);
    const dek = Buffer.alloc(body.length);
    for (let i = 0; i < body.length; i++) {
      dek[i] = material[i % material.length] ^ body[i];
    }
    return dek;
  }

  snapshotKeys() {
    const copy = new Map();
    for (const [id, key] of this.keys) {
      copy.set(id, { ...key, material: Buffer.from(key.material) });
    }
    return copy;
  }

  restoreKeys(snapshot) {
    for (const [id, snapshotKey] of snapshot) {
      const current = this.keys.get(id);
      if (!current) {
        this.keys.set(id, snapshotKey);
        continue;
      }
      const rank = { ACTIVE: 0, DRAINING: 1, REVOKED: 2, ESCROWED: 3 };
      if (rank[current.state] < rank[snapshotKey.state]) {
        current.state = snapshotKey.state;
      }
    }
  }
}

export class KMSCluster {
  constructor({ queueLimit = 64 } = {}) {
    this.primary = new KMSProvider("kms-primary");
    this.standby = new KMSProvider("kms-standby");
    this.standby.healthy = false;
    this.active = this.primary;
    this.failovers = 0;
    this.queueLimit = queueLimit;
    this.primary.sem = new Semaphore(queueLimit);
    this.standby.sem = new Semaphore(queueLimit);
  }

  async replicateToStandby(keyID) {
    const key = this.primary.keys.get(keyID);
    if (!key) throw new UnknownKeyError(keyID);
    this.standby.keys.set(keyID, {
      ...key,
      material: Buffer.from(key.material),
    });
  }

  async failover() {
    const old = this.active;
    const next = old === this.primary ? this.standby : this.primary;
    old.setHealthy(false);
    next.setHealthy(true);
    this.active = next;
    this.failovers++;
  }

  async createReplicatedKey() {
    const keyID = await this.active.createKey();
    if (this.active === this.primary) await this.replicateToStandby(keyID);
    return keyID;
  }

  get provider() {
    return this.active;
  }

  providerFor(keyID) {
    if (this.active.keys.has(keyID)) return this.active;
    if (this.primary.keys.has(keyID)) return this.primary;
    if (this.standby.keys.has(keyID)) return this.standby;
    return this.active;
  }

  outage(provider = this.active) {
    provider.setHealthy(false);
  }

  recover(provider = this.active) {
    provider.setHealthy(true);
  }
}
