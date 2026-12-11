export class BoundedLruCache {
  constructor(limit, name = "cache") {
    if (!Number.isInteger(limit) || limit <= 0) {
      throw new Error(`${name} limit must be a positive integer`);
    }
    this.limit = limit;
    this.name = name;
    this._map = new Map();
    this.stats = { hits: 0, misses: 0, evictions: 0, highWater: 0 };
  }

  get size() {
    return this._map.size;
  }

  get(key) {
    if (!this._map.has(key)) {
      this.stats.misses++;
      return undefined;
    }
    const entry = this._map.get(key);
    this._map.delete(key);
    this._map.set(key, entry);
    this.stats.hits++;
    return entry;
  }

  set(key, value, meta = {}) {
    if (this._map.has(key)) {
      this._map.delete(key);
    }
    this._map.set(key, { value, meta });
    while (this._map.size > this.limit) {
      const oldestKey = this._map.keys().next().value;
      this._map.delete(oldestKey);
      this.stats.evictions++;
    }
    this.stats.highWater = Math.max(this.stats.highWater, this._map.size);
  }

  delete(key) {
    this._map.delete(key);
  }

  purgeWhere(predicate) {
    for (const [key, entry] of this._map) {
      if (predicate(entry.meta, key, entry.value)) {
        this._map.delete(key);
      }
    }
  }

  clear() {
    this._map.clear();
  }
}
