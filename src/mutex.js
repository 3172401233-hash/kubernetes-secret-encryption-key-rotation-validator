export class KeyedMutex {
  constructor() {
    this._chains = new Map();
  }

  async run(key, task) {
    const previous = this._chains.get(key) ?? Promise.resolve();
    let release;
    const gate = new Promise((resolve) => {
      release = resolve;
    });
    this._chains.set(key, previous.then(() => gate));
    await previous;
    try {
      return await task();
    } finally {
      release();
      if (this._chains.get(key) === previous.then(() => gate)) {
        this._chains.delete(key);
      }
    }
  }

  get size() {
    return this._chains.size;
  }
}
