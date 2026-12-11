import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import {
  CorruptRecordError,
  KeyIDMismatchError,
  PlaintextDowngradeError,
} from "./errors.js";

export function newDEK() {
  return randomBytes(32);
}

export function contentHash(plaintext) {
  return createHash("sha256").update(plaintext).digest("base64");
}

function aadFor({ name, version, gen, keyID, contentVersion, hash }) {
  return Buffer.from(
    JSON.stringify({ name, version, gen, keyID, contentVersion, hash }),
    "utf8",
  );
}

export async function encryptRecord({
  kms,
  name,
  version,
  gen,
  keyID,
  contentVersion,
  plaintext,
  dek = newDEK(),
  wrappedDek,
}) {
  if (plaintext == null || plaintext === true) {
    throw new PlaintextDowngradeError("cannot encrypt an empty/plaintext-marker payload");
  }
  const hash = contentHash(plaintext);
  const wrap = wrappedDek ?? (await kms.wrap(keyID, dek));
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", dek, iv);
  cipher.setAAD(aadFor({ name, version, gen, keyID, contentVersion, hash }));
  const ct = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    format: "v1",
    name,
    version,
    gen,
    keyID,
    contentVersion,
    hash,
    iv: iv.toString("base64"),
    tag: tag.toString("base64"),
    ciphertext: ct.toString("base64"),
    wrappedDek: { keyID, blob: wrap.toString("base64") },
  };
}

export async function decryptRecord(kms, record, { expected, dek } = {}) {
  if (!record || record.format !== "v1" || !record.ciphertext) {
    throw new PlaintextDowngradeError("record is not a fully encrypted envelope");
  }
  if (record.wrappedDek?.keyID !== record.keyID) {
    throw new KeyIDMismatchError(
      `keyID ${record.keyID} != wrapped DEK keyID ${record.wrappedDek?.keyID}`,
    );
  }
  if (expected) {
    for (const field of ["name", "version", "gen", "keyID", "contentVersion"]) {
      if (expected[field] !== undefined && expected[field] !== record[field]) {
        throw new KeyIDMismatchError(
          `record ${field} ${record[field]} does not match expected ${expected[field]}`,
        );
      }
    }
  }
  let plainDek = dek;
  if (!plainDek) {
    try {
      plainDek = await kms.unwrap(record.keyID, Buffer.from(record.wrappedDek.blob, "base64"));
    } catch (err) {
      if (err.code === "KMSUnavailable" || err.code === "KMSBusy") throw err;
      throw err;
    }
  }
  const iv = Buffer.from(record.iv, "base64");
  const tag = Buffer.from(record.tag, "base64");
  const decipher = createDecipheriv("aes-256-gcm", plainDek, iv);
  decipher.setAuthTag(tag);
  decipher.setAAD(
    aadFor({
      name: record.name,
      version: record.version,
      gen: record.gen,
      keyID: record.keyID,
      contentVersion: record.contentVersion,
      hash: record.hash,
    }),
  );
  try {
    const plaintext = Buffer.concat([
      decipher.update(Buffer.from(record.ciphertext, "base64")),
      decipher.final(),
    ]).toString("utf8");
    if (contentHash(plaintext) !== record.hash) {
      throw new CorruptRecordError("content hash mismatch after decryption");
    }
    return plaintext;
  } catch (err) {
    if (err instanceof CorruptRecordError) throw err;
    throw new CorruptRecordError(err.message);
  }
}
