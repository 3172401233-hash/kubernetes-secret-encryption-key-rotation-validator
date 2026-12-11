import { MigrationQueueFullError } from "./errors.js";

export class BoundedBacklog {
  constructor(limit, name = "backlog") {
    if (!Number.isInteger(limit) || limit <= 0) {
      throw new Error(`${name} limit must be a positive integer`);
    }
    this.limit = limit;
    this.name = name;
    this._items = [];
    this._waiters = [];
    this.stats = { enqueued: 0, rejected: 0, highWater: 0 };
  }

  get size() {
    return this._items.length;
  }

  async enqueue(item) {
    if (this._items.length >= this.limit) {
      this.stats.rejected++;
      throw new MigrationQueueFullError(`${this.name} reached its hard limit of ${this.limit}`);
    }
    this._items.push(item);
    this.stats.enqueued++;
    this.stats.highWater = Math.max(this.stats.highWater, this._items.length);
    const waiter = this._waiters.shift();
    if (waiter) waiter();
  }

  async dequeue(timeoutMs = 100) {
    while (this._items.length === 0) {
      await new Promise((resolve) => {
        const timer = setTimeout(resolve, timeoutMs);
        this._waiters.push(() => {
          clearTimeout(timer);
          resolve();
        });
      });
    }
    return this._items.shift();
  }
}
