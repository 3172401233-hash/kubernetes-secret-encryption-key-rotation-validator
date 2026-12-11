import { EventEmitter } from "node:events";
import {
  FencedWriteError,
  KeyIDMismatchError,
  PlaintextDowngradeError,
  PolicyConflictError,
} from "./errors.js";
import { KeyState } from "./kms.js";

export class EtcdStore extends EventEmitter {
  constructor() {
    super();
    this.setMaxListeners(0);
    this._data = new Map();
    this._policy = null;
    this._keyStates = new Map();
    this._quarantine = new Map();
    this.epoch = 0;
    this.stats = { writes: 0, rejectedWrites: 0, restores: 0 };
  }

  registerKey(keyID, state = KeyState.ACTIVE) {
    this._keyStates.set(keyID, state);
  }

  setKeyState(keyID, state) {
    if (!this._keyStates.has(keyID)) {
      this._keyStates.set(keyID, state);
      return;
    }
    this._keyStates.set(keyID, state);
    this.emit("keystate", { keyID, state, epoch: this.epoch });
  }

  keyState(keyID) {
    return this._keyStates.get(keyID);
  }

  putPolicy(policy, expectedRevision) {
    if (this._policy && expectedRevision !== this._policy.revision) {
      throw new PolicyConflictError(
        `policy revision ${expectedRevision} != current ${this._policy.revision}`,
      );
    }
    if (!this._policy && expectedRevision !== 0) {
      throw new PolicyConflictError("no policy exists yet");
    }
    const next = { ...policy, revision: (this._policy?.revision ?? 0) + 1 };
    this._policy = next;
    this.emit("policy", { policy: next, epoch: this.epoch });
    return next;
  }

  getPolicy() {
    return this._policy ? structuredClone(this._policy) : null;
  }

  _assertWriteFence(record) {
    if (record.format !== "v1" || !record.ciphertext || record.plaintext === true) {
      throw new PlaintextDowngradeError("only fully encrypted records may be persisted");
    }
    const policy = this._policy;
    if (!policy) throw new FencedWriteError("no encryption policy installed");
    if (record.gen !== policy.gen || record.keyID !== policy.writeKeyID) {
      this.stats.rejectedWrites++;
      throw new FencedWriteError(
        `fenced write: record gen/key ${record.gen}/${record.keyID} vs policy ${policy.gen}/${policy.writeKeyID}`,
      );
    }
    const state = this._keyStates.get(record.keyID);
    if (state !== KeyState.ACTIVE) {
      this.stats.rejectedWrites++;
      throw new FencedWriteError(`write key ${record.keyID} state is ${state}`);
    }
    if (record.keyID !== record.wrappedDek?.keyID) {
      throw new KeyIDMismatchError("record keyID does not match wrapped DEK keyID");
    }
  }

  putSecret(name, record, { expectedVersion, fence = true, finalVersion } = {}) {
    const existing = this._data.get(name);
    if (expectedVersion !== undefined && existing?.version !== expectedVersion) {
      throw new PolicyConflictError(
        `version conflict on ${name}: expected ${expectedVersion}, got ${existing?.version ?? 0}`,
      );
    }
    if (fence) this._assertWriteFence(record);
    const version = finalVersion ?? (existing?.version ?? 0) + 1;
    const entry = {
      name,
      version,
      record,
      updatedAt: Date.now(),
    };
    this._data.set(name, entry);
    this._quarantine.delete(name);
    this.stats.writes++;
    this.emit("secret", { name, version, gen: record.gen, epoch: this.epoch });
    return structuredClone(entry);
  }

  getSecret(name) {
    const entry = this._data.get(name);
    return entry ? structuredClone(entry) : null;
  }

  getQuarantineReason(name) {
    return this._quarantine.get(name);
  }

  quarantine(name, reason) {
    if (!this._quarantine.has(name)) {
      this._quarantine.set(name, reason);
      this.emit("quarantine", { name, reason, epoch: this.epoch });
    }
  }

  clearQuarantine(name) {
    this._quarantine.delete(name);
  }

  listByGen(gen) {
    const out = [];
    for (const entry of this._data.values()) {
      if (entry.record.gen === gen && !this._quarantine.has(entry.name)) {
        out.push(structuredClone(entry));
      }
    }
    return out;
  }

  listAll() {
    return [...this._data.values()].map((entry) => structuredClone(entry));
  }

  snapshot() {
    return {
      epoch: this.epoch,
      data: structuredClone([...this._data.entries()]),
      policy: structuredClone(this._policy),
      keyStates: [...this._keyStates.entries()],
      quarantine: [...this._quarantine.entries()],
      takenAt: Date.now(),
    };
  }

  restore(snapshot) {
    this._data = new Map(structuredClone(snapshot.data));
    this._policy = structuredClone(snapshot.policy);
    const restoredKeyStates = new Map(snapshot.keyStates);
    for (const [keyID, state] of restoredKeyStates) {
      if (!this._keyStates.has(keyID)) this._keyStates.set(keyID, state);
    }
    this._quarantine = new Map(snapshot.quarantine ?? []);
    this.epoch += 1;
    this.stats.restores++;
    this.emit("restore", { epoch: this.epoch, snapshotEpoch: snapshot.epoch });
  }
}
