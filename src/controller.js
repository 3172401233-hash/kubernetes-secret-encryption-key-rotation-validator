import { EventEmitter } from "node:events";
import { BoundedBacklog } from "./bounded-queue.js";
import { RevokedKeyError, RotationIncompleteError } from "./errors.js";
import { decryptRecord, encryptRecord } from "./envelope.js";
import { KeyState } from "./kms.js";

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

class MigrationSemaphore {
  constructor(limit) {
    this.limit = limit;
    this.inFlight = 0;
    this.queue = [];
  }

  async acquire() {
    if (this.inFlight < this.limit) {
      this.inFlight++;
      return;
    }
    await new Promise((resolve) => this.queue.push(resolve));
    this.inFlight++;
  }

  release() {
    this.inFlight--;
    const next = this.queue.shift();
    if (next) next();
  }
}

export class RotationController extends EventEmitter {
  constructor(store, kmsCluster, options = {}) {
    super();
    this.setMaxListeners(0);
    this.store = store;
    this.kms = kmsCluster;
    this.backlog = new BoundedBacklog(options.backlogLimit ?? 10000, "migration-backlog");
    this.concurrency = options.concurrency ?? 8;
    this.maxAttempts = options.maxAttempts ?? 5;
    this.state = "idle";
    this.rotation = null;
    this.faults = { beforeMigrate: null };
    this.writeMutex = options.writeMutex ?? null;
  }

  currentPolicy() {
    return this.store.getPolicy();
  }

  async initialize(initialKeyID) {
    this.store.registerKey(initialKeyID, KeyState.ACTIVE);
    const policy = {
      gen: 1,
      writeKeyID: initialKeyID,
      readKeyIDs: [initialKeyID],
      targetGen: 1,
      phase: "stable",
      migration: null,
    };
    return this.store.putPolicy(policy, 0);
  }

  async rotate() {
    if (this.state === "running") throw new Error("rotation already in progress");
    const policy = this.store.getPolicy();
    if (!policy) throw new Error("call initialize() before rotate()");
    if (policy.phase !== "stable" && policy.phase !== "reconciling") {
      return this.resume();
    }
    this.state = "running";
    const rotation = {
      id: `rot-${Date.now()}-${policy.gen}`,
      fromGen: policy.gen,
      toGen: policy.gen + 1,
      startedAt: Date.now(),
      phase: "prepare",
      migrated: 0,
      total: 0,
      attempts: 0,
      lastError: null,
    };
    this.rotation = rotation;
    this.emit("phase", { ...rotation });

    const newKeyID = await this.kms.createReplicatedKey();
    rotation.newKeyID = newKeyID;
    this.store.registerKey(newKeyID, KeyState.ACTIVE);
    rotation.phase = "cutover";
    this.emit("phase", { ...rotation });

    const switched = this.store.putPolicy(
      {
        gen: rotation.toGen,
        writeKeyID: newKeyID,
        readKeyIDs: [...new Set([...policy.readKeyIDs, newKeyID])],
        targetGen: rotation.toGen,
        phase: "migrating",
        migration: {
          id: rotation.id,
          oldGen: rotation.fromGen,
          newGen: rotation.toGen,
          newKeyID,
          oldKeyID: policy.writeKeyID,
        },
      },
      policy.revision,
    );
    await this.kms.providerFor(policy.writeKeyID).markDraining(policy.writeKeyID);
    this.store.setKeyState(policy.writeKeyID, KeyState.DRAINING);
    rotation.policyRevision = switched.revision;
    this.emit("cutover", { ...rotation });

    try {
      await this._runMigration(rotation, switched);
    } catch (err) {
      if (err.code !== "RotationIncomplete") throw err;
      this.emit("recoverable", { ...rotation, remaining: err.remaining });
    }
  }

  async _runMigration(rotation, policyIn) {
    let policy = policyIn ?? this.store.getPolicy();
    rotation.phase = "migrating";
    this.emit("phase", { ...rotation });

    const maxPasses = this.maxAttempts;
    for (let pass = 1; pass <= maxPasses; pass++) {
      policy = this.store.getPolicy();
      const migration = policy.migration;
      const oldEntries = this.store.listByGen(migration.oldGen);
      rotation.total = oldEntries.length;
      rotation.attempts = pass;
      if (oldEntries.length === 0) {
        await this._finalize(rotation, migration);
        return;
      }

      const sem = new MigrationSemaphore(this.concurrency);
      const failures = [];
      await Promise.all(
        oldEntries.map(async (entry) => {
          await sem.acquire();
          try {
            await this.backlog.enqueue({ name: entry.name, version: entry.version });
            try {
              await this._migrateOne(entry, migration, rotation);
            } catch (err) {
              failures.push({ name: entry.name, code: err.code, err });
              rotation.lastError = err.code;
            }
          } catch (err) {
            failures.push({ name: entry.name, code: err.code, err });
            rotation.lastError = err.code;
          } finally {
            sem.release();
          }
        }),
      );

      const remaining = this.store.listByGen(policy.migration.oldGen);
      if (remaining.length > 0) {
        const transient = failures.length > 0 && failures.every(
          (failure) => failure.code === "KMSUnavailable" || failure.code === "KMSBusy",
        );
        if (pass < maxPasses && transient) {
          this.emit("retry", { ...rotation, pass, remaining: remaining.length });
          await sleep(25 * pass);
          continue;
        }
        const nextPolicy = this.store.getPolicy();
        this.store.putPolicy(
          { ...nextPolicy, phase: "reconciling" },
          nextPolicy.revision,
        );
        this.state = "idle";
        this.emit("paused", { ...rotation, remaining: remaining.length });
        throw new RotationIncompleteError(remaining.length);
      }
    }
  }

  async _migrateOne(entry, migration, rotation, attempt = 1) {
    const transaction = () => this._migrateTransaction(entry, migration, rotation, attempt);
    if (this.writeMutex) return this.writeMutex.run(entry.name, transaction);
    return transaction();
  }

  async _migrateTransaction(entry, migration, rotation, attempt) {
    const task = async () => {
      const current = this.store.getSecret(entry.name);
      if (!current || current.record.gen !== migration.oldGen) return;
      if (this.faults.beforeMigrate) await this.faults.beforeMigrate(current, rotation);
      let plaintext;
      try {
        plaintext = await decryptRecord(this.kms.provider, current.record, {
          expected: {
            name: current.name,
            version: current.version,
            gen: current.record.gen,
            keyID: current.record.keyID,
          },
        });
      } catch (err) {
        if (
          (err.code === "KMSUnavailable" || err.code === "KMSBusy") &&
          attempt < this.maxAttempts
        ) {
          await sleep(20 * attempt);
          return this._migrateTransaction(entry, migration, rotation, attempt + 1);
        }
        throw err;
      }

      let target = current;
      for (let casAttempt = 0; ; casAttempt++) {
        const reEncrypted = await encryptRecord({
          kms: this.kms.provider,
          name: target.name,
          version: target.version + 1,
          gen: migration.newGen,
          keyID: migration.newKeyID,
          contentVersion: target.record.contentVersion,
          plaintext,
        });
        try {
          this.store.putSecret(target.name, reEncrypted, {
            expectedVersion: target.version,
            finalVersion: target.version + 1,
          });
          break;
        } catch (err) {
          if (err.code !== "PolicyConflict" || casAttempt >= this.maxAttempts) throw err;
          const refreshed = this.store.getSecret(target.name);
          if (!refreshed || refreshed.record.gen !== migration.oldGen) return;
          target = refreshed;
        }
      }
      rotation.migrated++;
      this.emit("migrated", {
        name: current.name,
        migrated: rotation.migrated,
        total: rotation.total,
      });
    };
    return task();
  }

  async _finalize(rotation, migration) {
    rotation.phase = "revoking";
    this.emit("phase", { ...rotation });
    const policy = this.store.getPolicy();
    await this._revokeEverywhere(migration.oldKeyID);
    this.store.setKeyState(migration.oldKeyID, KeyState.REVOKED);

    const finalized = this.store.putPolicy(
      {
        gen: policy.gen,
        writeKeyID: policy.writeKeyID,
        readKeyIDs: [policy.writeKeyID],
        targetGen: policy.gen,
        phase: "stable",
        migration: null,
      },
      policy.revision,
    );
    rotation.phase = "complete";
    rotation.completedAt = Date.now();
    this.state = "idle";
    this.emit("complete", { ...rotation, policyRevision: finalized.revision });
  }

  async resume() {
    if (this.state === "running") return;
    const policy = this.store.getPolicy();
    if (policy.phase === "stable") return policy;
    this.state = "running";
    const rotation =
      this.rotation ??
      {
        id: policy.migration.id,
        fromGen: policy.migration.oldGen,
        toGen: policy.migration.newGen,
        newKeyID: policy.migration.newKeyID,
        phase: "reconciling",
        migrated: 0,
        total: 0,
        attempts: 0,
        lastError: null,
      };
    this.rotation = rotation;
    await this._runMigration(rotation, policy);
    return this.store.getPolicy();
  }

  async _revokeEverywhere(keyID) {
    const providers = [this.kms.primary, this.kms.standby];
    let revoked = false;
    for (const provider of providers) {
      const key = provider.keys.get(keyID);
      if (!key) continue;
      if (!provider.healthy) {
        if (key.state !== KeyState.REVOKED && key.state !== KeyState.ESCROWED) {
          key.state = KeyState.REVOKED;
        }
        if (key.state === KeyState.REVOKED) revoked = true;
        continue;
      }
      if (key.state === KeyState.DRAINING || key.state === KeyState.ACTIVE) {
        await provider.revoke(keyID);
        revoked = true;
      } else if (key.state === KeyState.REVOKED) {
        revoked = true;
      }
    }
    if (!revoked) throw new RevokedKeyError(keyID);
  }

  async rollback(targetGen) {
    const policy = this.store.getPolicy();
    if (targetGen >= policy.gen) throw new Error("rollback target must be an older generation");
    const targetKeyID = policy.readKeyIDs.find(
      (keyID) => this.store.keyState(keyID) !== KeyState.REVOKED,
    );
    if (!targetKeyID) throw new RevokedKeyError("all candidate rollback keys are revoked");

    const next = this.store.putPolicy(
      {
        gen: targetGen,
        writeKeyID: targetKeyID,
        readKeyIDs: [...new Set([...policy.readKeyIDs, targetKeyID])],
        targetGen,
        phase: "migrating",
        migration: {
          id: `rollback-${Date.now()}`,
          oldGen: policy.gen,
          newGen: targetGen,
          newKeyID: targetKeyID,
          oldKeyID: policy.writeKeyID,
        },
      },
      policy.revision,
    );
    this.store.setKeyState(targetKeyID, KeyState.ACTIVE);
    const rotation = {
      id: next.migration.id,
      fromGen: policy.gen,
      toGen: targetGen,
      newKeyID: targetKeyID,
      phase: "rollback",
      migrated: 0,
      total: 0,
      attempts: 0,
      lastError: null,
    };
    this.rotation = rotation;
    await this._runMigration(rotation, next);
    return this.store.getPolicy();
  }

  async escrowRecover(name) {
    const transaction = async () => {
      const entry = this.store.getSecret(name);
      if (!entry) throw new Error(`secret ${name} not found`);
      const keyID = entry.record.keyID;
      if (this.store.keyState(keyID) !== KeyState.REVOKED) {
        throw new RevokedKeyError(keyID);
      }
      const wrapped = Buffer.from(entry.record.wrappedDek.blob, "base64");
      const dek = await this.kms.providerFor(keyID).escrowUnwrap(keyID, wrapped);
      const plaintext = await decryptRecord(this.kms.provider, entry.record, { dek });
      const policy = this.store.getPolicy();
      let targetKeyID = policy.writeKeyID;
      let targetGen = policy.gen;
      if (this.store.keyState(targetKeyID) === KeyState.REVOKED) {
        targetKeyID = this._findRecoverableKey(policy, keyID);
        targetGen =
          policy.targetGen && policy.targetGen > policy.gen
            ? policy.targetGen
            : policy.gen + 1;
        this.store.putPolicy(
          {
            gen: targetGen,
            writeKeyID: targetKeyID,
            readKeyIDs: [...new Set([...policy.readKeyIDs, targetKeyID])],
            targetGen,
            phase: "stable",
            migration: null,
          },
          policy.revision,
        );
      }
      const reEncrypted = await encryptRecord({
        kms: this.kms.provider,
        name,
        version: entry.version + 1,
        gen: targetGen,
        keyID: targetKeyID,
        contentVersion: entry.record.contentVersion,
        plaintext,
      });
      this.store.putSecret(name, reEncrypted, {
        expectedVersion: entry.version,
        finalVersion: entry.version + 1,
      });
      this.store.clearQuarantine(name);
      return this.store.getSecret(name);
    };
    if (this.writeMutex) return this.writeMutex.run(name, transaction);
    return transaction();
  }

  _findRecoverableKey(policy, excludeKeyID) {
    const candidates = [...policy.readKeyIDs, ...this.store._keyStates.keys()];
    for (const candidate of candidates) {
      if (candidate === excludeKeyID) continue;
      const state = this.store.keyState(candidate);
      const provider = this.kms.providerFor(candidate);
      if (
        state === KeyState.ACTIVE &&
        provider.healthy &&
        provider.keys.has(candidate) &&
        provider.keys.get(candidate).state === KeyState.ACTIVE
      ) {
        return candidate;
      }
    }
    throw new RevokedKeyError("no active KEK available for escrow recovery");
  }
}
