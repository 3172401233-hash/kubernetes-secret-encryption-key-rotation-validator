export class Metrics {
  constructor() {
    this.requests = [];
    this.events = [];
    this.startedAt = Date.now();
  }

 record(kind, name, ok, errorCode, latencyMs, extra = {}) {
    this.requests.push({ kind, name, ok, errorCode, latencyMs, at: Date.now(), ...extra });
  }

  event(name, detail = {}) {
    this.events.push({ name, detail, at: Date.now() });
  }

  filter(predicate) {
    return this.requests.filter(predicate);
  }

  successRate(predicate = () => true) {
    const items = this.requests.filter(predicate);
    if (items.length === 0) return 1;
    const ok = items.filter((item) => item.ok).length;
    return ok / items.length;
  }

  summarize() {
    const byKind = {};
    for (const item of this.requests) {
      byKind[item.kind] ??= { total: 0, ok: 0, errors: {} };
      byKind[item.kind].total++;
      if (item.ok) byKind[item.kind].ok++;
      else {
        byKind[item.kind].errors[item.errorCode] =
          (byKind[item.kind].errors[item.errorCode] ?? 0) + 1;
      }
    }
    return {
      total: this.requests.length,
      overallSuccessRate: this.successRate(),
      byKind,
      events: this.events.map((event) => event.name),
    };
  }
}

export async function measured(metrics, kind, name, fn, extra) {
  const start = Date.now();
  try {
    const result = await fn();
    metrics.record(kind, name, true, null, Date.now() - start, extra);
    return result;
  } catch (err) {
    metrics.record(kind, name, false, err.code ?? err.name, Date.now() - start, extra);
    throw err;
  }

}

export async function withRetry(fn, { attempts = 4, baseDelayMs = 10 } = {}) {
  let lastErr;
  for (let attempt = 1; attempt <= attempts; attempt++) {
    try {
      return await fn();
    } catch (err) {
      lastErr = err;
      if (!err.retryable || attempt === attempts) throw err;
      await new Promise((resolve) => setTimeout(resolve, baseDelayMs * attempt));
    }
  }
  throw lastErr;
}
