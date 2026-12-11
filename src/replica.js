import { BoundedLruCache } from "./bounded-cache.js";
import { QuarantineError, RevokedKeyError } from "./errors.js";
import { decryptRecord, encryptRecord, newDEK } from "./envelope.js";

export class APIServerReplica {
  constructor(id, store, kmsCluster, options = {}) {
    this.id = id;
    this.store = store;
    this.kms = kmsCluster;
    this.policy = store.getPolicy();
    this.storeEpoch = store.epoch;
    this.dekCache = new BoundedLruCache(options.dekCacheLimit ?? 256, `${id}:dek`);
    this.cipherCache = new BoundedLruCache(
      options.cipherCacheLimit ?? 512,
      `${id}:cipher`,
    );
    this.stats = { reads: 0, writes: 0, readFailures: 0, writeFailures: 0, policyRefreshes: 0 };

    this._onPolicy = ({ policy, epoch }) => this._absorbPolicy(policy, epoch);
    this._onRestore = ({ epoch }) => this._handleRestore(epoch);
    this._onKeyState = ({ keyID, state, epoch }) => this._handleKeyState(keyID, state, epoch);
    store.on("policy", this._onPolicy);
    store.on("restore", this._onRestore);
    store.on("keystate", this._onKeyState);
  }

  _absorbPolicy(policy, epoch) {
    this.policy = structuredClone(policy);
    this.storeEpoch = epoch;
    this.stats.policyRefreshes++;
  }

  _handleRestore(epoch) {
    this.storeEpoch = epoch;
    this.policy = this.store.getPolicy();
    this.dekCache.clear();
    this.cipherCache.clear();
    this.stats.policyRefreshes++;
  }

  _handleKeyState(keyID, state, epoch) {
    this.storeEpoch = epoch;
    if (state === "REVOKED") {
      this.dekCache.purgeWhere((meta) => meta.keyID === keyID);
      this.cipherCache.purgeWhere((meta) => meta.recordKeyID === keyID);
    }
  }

  _assertCurrentEpoch() {
    if (this.storeEpoch !== this.store.epoch) {
      this._handleRestore(this.store.epoch);
    }
  }

  async _getDEK(keyID, wrappedDek) {
    const cacheKey = `${keyID}:${wrappedDek}`;
    const cached = this.dekCache.get(cacheKey);
    if (cached) return cached.value;
    const dek = await this.kms.provider.unwrap(keyID, Buffer.from(wrappedDek, "base64"));
    this.dekCache.set(cacheKey, dek, { keyID });
    return dek;
  }

  async read(name) {
    this._assertCurrentEpoch();
    this.stats.reads++;
    const reason = this.store.getQuarantineReason(name);
    if (reason) throw new QuarantineError(name, reason);
    const entry = this.store.getSecret(name);
    if (!entry) return null;

    const cached = this.cipherCache.get(name);
    let record = entry.record;
    if (
      cached &&
      cached.meta.version === entry.version &&
      cached.meta.epoch === this.store.epoch &&
      cached.meta.contentVersion === record.contentVersion &&
      cached.meta.gen === record.gen
    ) {
      record = cached.value;
    } else {
      this.cipherCache.set(name, record, {
        version: entry.version,
        epoch: this.store.epoch,
        contentVersion: record.contentVersion,
        gen: record.gen,
        recordKeyID: record.keyID,
      });
    }

    const keyState = this.store.keyState(record.keyID);
    if (keyState === "REVOKED") {
      this.store.quarantine(name, `record references revoked KEK ${record.keyID}`);
      this.stats.readFailures++;
      throw new QuarantineError(name, `record references revoked KEK ${record.keyID}`);
    }
    if (this.policy && !this.policy.readKeyIDs.includes(record.keyID)) {
      this.stats.readFailures++;
      throw new RevokedKeyError(record.keyID);
    }

    const dek = await this._getDEK(record.keyID, record.wrappedDek.blob);
    let plaintext;
    try {
      plaintext = await decryptRecord(this.kms.provider, record, {
        dek,
        expected: {
          name,
          version: entry.version,
          gen: record.gen,
          keyID: record.keyID,
          contentVersion: record.contentVersion,
        },
      });
    } catch (err) {
      if (err.code === "KMSUnavailable" || err.code === "KMSBusy") {
        this.stats.readFailures++;
      } else {
        this.store.quarantine(name, err.code);
        this.stats.readFailures++;
      }
      throw err;
    }
    return {
      name,
      version: entry.version,
      contentVersion: record.contentVersion,
      gen: record.gen,
      keyID: record.keyID,
      plaintext,
      replica: this.id,
    };
  }

  async write(name, plaintext, expectedVersion) {
    this._assertCurrentEpoch();
    this.stats.writes++;
    try {
      return await this._writeOnce(name, plaintext, expectedVersion);
    } catch (err) {
      if (err.code === "FencedWrite" || err.code === "PolicyConflict") {
        this.policy = this.store.getPolicy();
        try {
          return await this._writeOnce(name, plaintext, expectedVersion);
        } catch (retryErr) {
          this.stats.writeFailures++;
          throw retryErr;
        }
      }
      this.stats.writeFailures++;
      throw err;
    }
  }

  async _writeOnce(name, plaintext, expectedVersion) {
    const policy = this.store.getPolicy();
    if (!policy) throw new RevokedKeyError("none");
    const existing = this.store.getSecret(name);
    const version = (existing?.version ?? 0) + 1;
    const contentVersion = (existing?.record.contentVersion ?? 0) + 1;
    const dek = newDEK();
    const record = await encryptRecord({
      kms: this.kms.provider,
      name,
      version,
      gen: policy.gen,
      keyID: policy.writeKeyID,
      contentVersion,
      plaintext,
      dek,
    });
    const entry = this.store.putSecret(name, record, { expectedVersion });
    this.cipherCache.set(name, record, {
      version: entry.version,
      epoch: this.store.epoch,
      contentVersion,
      gen: policy.gen,
      recordKeyID: policy.writeKeyID,
    });
    return {
      name,
      version: entry.version,
      contentVersion,
      gen: policy.gen,
      keyID: policy.writeKeyID,
      replica: this.id,
    };
  }

  close() {
    this.store.off("policy", this._onPolicy);
    this.store.off("restore", this._onRestore);
    this.store.off("keystate", this._onKeyState);
  }
}
