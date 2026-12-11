export class RotationError extends Error {
  constructor(message, { retryable = false, code } = {}) {
    super(message);
    this.name = this.constructor.name;
    this.retryable = retryable;
    this.code = code ?? this.constructor.name;
  }
}

export class KMSUnavailableError extends RotationError {
  constructor(message = "KMS endpoint unavailable") {
    super(message, { retryable: true, code: "KMSUnavailable" });
  }
}

export class KMSBusyError extends RotationError {
  constructor(message = "KMS request queue is full") {
    super(message, { retryable: true, code: "KMSBusy" });
  }
}

export class RevokedKeyError extends RotationError {
  constructor(keyID) {
    super(`KEK ${keyID} is revoked and cannot perform crypto operations`, {
      retryable: false,
      code: "RevokedKey",
    });
    this.keyID = keyID;
  }
}

export class UnknownKeyError extends RotationError {
  constructor(keyID) {
    super(`KEK ${keyID} is not known to the active KMS provider`, {
      retryable: false,
      code: "UnknownKey",
    });
    this.keyID = keyID;
  }
}

export class KeyIDMismatchError extends RotationError {
  constructor(message = "Record key ID / generation does not match its ciphertext") {
    super(message, { retryable: false, code: "KeyIDMismatch" });
  }
}

export class CorruptRecordError extends RotationError {
  constructor(message = "Encrypted record failed authenticated decryption") {
    super(message, { retryable: false, code: "CorruptRecord" });
  }
}

export class FencedWriteError extends RotationError {
  constructor(message = "Write fenced: KEK is no longer the policy write key") {
    super(message, { retryable: true, code: "FencedWrite" });
  }
}

export class PolicyConflictError extends RotationError {
  constructor(message = "Stale policy revision") {
    super(message, { retryable: true, code: "PolicyConflict" });
  }
}

export class PlaintextDowngradeError extends RotationError {
  constructor(message = "Refusing to return or persist plaintext downgrade") {
    super(message, { retryable: false, code: "PlaintextDowngrade" });
  }
}

export class QuarantineError extends RotationError {
  constructor(name, reason) {
    super(`Secret ${name} quarantined: ${reason}`, {
      retryable: false,
      code: "Quarantined",
    });
    this.secretName = name;
    this.reason = reason;
  }
}

export class MigrationQueueFullError extends RotationError {
  constructor(message = "Migration backlog queue is full") {
    super(message, { retryable: true, code: "MigrationQueueFull" });
  }
}

export class RotationIncompleteError extends RotationError {
  constructor(remaining) {
    super(`rotation paused with ${remaining} object(s) still on the old generation`, {
      retryable: true,
      code: "RotationIncomplete",
    });
    this.remaining = remaining;
  }
}
