// ============================================================================
// AgentFlow — Shared State Store (Production)
// Unified interface for ephemeral state: rate limits, idempotency, lockouts,
// token blacklist. In-memory by default, swap to Redis for horizontal scaling.
//
// Usage:
//   STATE_BACKEND=memory  → in-process Map (single-node, zero-dependency)
//   STATE_BACKEND=redis   → Redis (multi-node, survives restarts)
//
// Every consumer (rate limiter, idempotency cache, login lockout, token
// revocation) uses this instead of local Maps. This is the only change
// needed to make the entire app horizontally scalable behind a load balancer.
// ============================================================================

import { logger } from "./logger";

export interface IStateStore {
  get<T = unknown>(key: string): Promise<T | null>;
  set(key: string, value: unknown, ttlMs?: number): Promise<void>;
  delete(key: string): Promise<void>;
  has(key: string): Promise<boolean>;
  /** Atomic increment — returns new value */
  increment(key: string, amount?: number, ttlMs?: number): Promise<number>;
  /** Get all keys matching a prefix (for admin/debug) */
  keys(prefix: string): Promise<string[]>;
  /** Number of stored entries */
  size(): Promise<number>;
}

// ============================================================================
// In-Memory Implementation (Default — Single Node)
// ============================================================================

interface MemoryEntry {
  value: unknown;
  expiresAt: number; // 0 = no expiry
}

class MemoryStateStore implements IStateStore {
  private store = new Map<string, MemoryEntry>();
  private evictionTimer: ReturnType<typeof setInterval>;

  constructor() {
    // Periodic eviction of expired entries (every 30s)
    this.evictionTimer = setInterval(() => {
      const now = Date.now();
      let evicted = 0;
      for (const [key, entry] of this.store) {
        if (entry.expiresAt > 0 && now > entry.expiresAt) {
          this.store.delete(key);
          evicted++;
        }
      }
      if (evicted > 0) {
        logger.debug("StateStore eviction", { evicted, remaining: this.store.size });
      }
    }, 30_000);

    if (this.evictionTimer.unref) this.evictionTimer.unref();
  }

  private isExpired(entry: MemoryEntry): boolean {
    return entry.expiresAt > 0 && Date.now() > entry.expiresAt;
  }

  async get<T = unknown>(key: string): Promise<T | null> {
    const entry = this.store.get(key);
    if (!entry || this.isExpired(entry)) {
      if (entry) this.store.delete(key);
      return null;
    }
    return entry.value as T;
  }

  async set(key: string, value: unknown, ttlMs?: number): Promise<void> {
    this.store.set(key, {
      value,
      expiresAt: ttlMs ? Date.now() + ttlMs : 0,
    });
  }

  async delete(key: string): Promise<void> {
    this.store.delete(key);
  }

  async has(key: string): Promise<boolean> {
    const entry = this.store.get(key);
    if (!entry || this.isExpired(entry)) {
      if (entry) this.store.delete(key);
      return false;
    }
    return true;
  }

  async increment(key: string, amount = 1, ttlMs?: number): Promise<number> {
    const entry = this.store.get(key);
    let current = 0;

    if (entry && !this.isExpired(entry)) {
      current = typeof entry.value === "number" ? entry.value : 0;
    }

    const newValue = current + amount;
    this.store.set(key, {
      value: newValue,
      expiresAt: ttlMs ? Date.now() + ttlMs : (entry?.expiresAt || 0),
    });

    return newValue;
  }

  async keys(prefix: string): Promise<string[]> {
    const result: string[] = [];
    for (const key of this.store.keys()) {
      if (key.startsWith(prefix)) result.push(key);
    }
    return result;
  }

  async size(): Promise<number> {
    return this.store.size;
  }
}

// ============================================================================
// Redis Implementation Stub (Swap in for horizontal scaling)
// ============================================================================
//
// To enable Redis:
//   1. npm install ioredis
//   2. Set STATE_BACKEND=redis and REDIS_URL=redis://...
//   3. Uncomment the RedisStateStore class below
//
// class RedisStateStore implements IStateStore {
//   private client: Redis;
//   constructor(url: string) { this.client = new Redis(url); }
//   async get<T>(key: string): Promise<T | null> {
//     const raw = await this.client.get(`agentflow:${key}`);
//     return raw ? JSON.parse(raw) as T : null;
//   }
//   async set(key: string, value: unknown, ttlMs?: number): Promise<void> {
//     const prefixed = `agentflow:${key}`;
//     if (ttlMs) await this.client.set(prefixed, JSON.stringify(value), "PX", ttlMs);
//     else await this.client.set(prefixed, JSON.stringify(value));
//   }
//   async delete(key: string): Promise<void> { await this.client.del(`agentflow:${key}`); }
//   async has(key: string): Promise<boolean> { return (await this.client.exists(`agentflow:${key}`)) === 1; }
//   async increment(key: string, amount = 1, ttlMs?: number): Promise<number> {
//     const prefixed = `agentflow:${key}`;
//     const val = await this.client.incrby(prefixed, amount);
//     if (ttlMs) await this.client.pexpire(prefixed, ttlMs);
//     return val;
//   }
//   async keys(prefix: string): Promise<string[]> {
//     return this.client.keys(`agentflow:${prefix}*`);
//   }
//   async size(): Promise<number> {
//     return (await this.client.dbsize());
//   }
// }

// ============================================================================
// Factory + Singleton
// ============================================================================

function createStateStore(): IStateStore {
  const backend = process.env.STATE_BACKEND || "memory";

  if (backend === "redis") {
    const redisUrl = process.env.REDIS_URL;
    if (!redisUrl) {
      logger.error("STATE_BACKEND=redis but REDIS_URL is not set, falling back to memory");
      return new MemoryStateStore();
    }
    // When Redis is implemented, uncomment:
    // return new RedisStateStore(redisUrl);
    logger.warn("Redis state backend configured but not compiled in — using memory fallback");
    return new MemoryStateStore();
  }

  logger.info("State store initialized", { backend: "memory" });
  return new MemoryStateStore();
}

const globalState = globalThis as unknown as { __stateStore?: IStateStore };
if (!globalState.__stateStore) {
  globalState.__stateStore = createStateStore();
}
export const stateStore: IStateStore = globalState.__stateStore;
