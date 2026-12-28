# KV Cache

A general-purpose key-value cache with TTL (time-to-live) support, used as the storage backbone for rate limiting and other features that need temporary, expiring data (OTP attempts, email verification tokens, lockout counters, etc.).

## Why a KV Cache Abstraction

Auth features repeatedly need the same primitive: "store a value by key, expire it after N seconds." Without a shared abstraction, every feature reinvents this — a Map with `setTimeout` for rate limiting, another Map for OTP attempts, a database table for lockouts. A single KV cache interface keeps things DRY and lets the user swap storage backends (in-memory → Redis → database) in one place.

## Interface

The KV cache exposes six operations. Implementations must be async since database/Redis backends are inherently async.

```
KVCache {
  get(key: string) → Promise<string | null>
  set(key: string, value: string, ttlSeconds: number) → Promise<void>
  delete(key: string) → Promise<void>
  getAndDelete(key: string) → Promise<string | null>
  increment(key: string, ttlSeconds: number) → Promise<number>
  replace(key: string, value: string, ttlSeconds: number) → Promise<boolean>
}
```

- **`get(key)`** — Returns the stored value, or `null` if the key doesn't exist or has expired.
- **`set(key, value, ttlSeconds)`** — Stores the value with a TTL, overwriting any existing entry and its TTL. There is no "forever". A `ttlSeconds` that is `<= 0` means the value is already dead: **delete the key** and store nothing. A non-finite value is a caller bug: throw, and store nothing. This matters because callers compute TTLs: `floor((expiresAt - now) / 1000)` on a session with 300 ms left is `0`, and a store that reads `0` as "no expiry" makes that entry permanent (better-auth fixed this in two places: #12323, #12931). Round a positive remainder **up** to a whole second, and keep the real deadline inside the value so the reader checks it whatever the backend does.
- **`delete(key)`** — Removes the key immediately. No-op if the key doesn't exist.
- **`getAndDelete(key)`** — Returns the stored value and removes it, in **one** operation; `null` if absent or expired. This is how a single-use value kept in the cache whose presented form *is* the key (a WebAuthn challenge, a short-lived OAuth `state`, a hashed magic-link token) is consumed: two concurrent callers get at most one non-`null` answer. `get` followed by `delete` is the find-then-consume race in `references/pitfalls/single-use-token-race.md`. A low-entropy code keyed by its *target* is consumed with it only after the code matched — see that pitfall for the ordering.
- **`increment(key, ttlSeconds)`** — Atomically adds one to the integer counter at `key` and returns the new value. The TTL is applied **only when the key is created** (the call that returns `1`); later increments leave the existing expiry alone, so a window closes when it was opened, not `ttlSeconds` after the last hit. An expired key counts as absent and restarts at `1`. `ttlSeconds` must be finite and `> 0` here — a dead counter counts nothing (Redis `EXPIRE key 0` deletes the key, a database `now() + 0` is already expired), so throw. **It returns a real integer: convert in the adapter** (`Number(row.value)`, `int(...)`) and throw if the result is not a positive integer. The SQL below returns text, and drivers hand back `bigint` as a string too (node-postgres does); left as `"6"`, the rate limiter's integer check reads it as a corrupt store and **fails open on every request**, while in-memory tests keep passing. This is how attempt caps, lockout counters and rate-limit buckets are bumped — the caller decides on the returned value, so check-and-increment is a single step and a burst of concurrent requests cannot all pass the same stale count.
- **`replace(key, value, ttlSeconds)`** — Overwrites the value and the TTL **only if the key exists** and has not expired, in one operation, and returns whether it did. `ttlSeconds` follows the rules of `set`; `<= 0` deletes the key and returns `false`. This is how a stored session is changed: `get` followed by `set` brings back a session that was signed out between the two.

`getAndDelete` and `increment` exist because a plain `get`/`set` cache cannot express "consume once" or "count concurrently"; better-auth 1.7 made the equivalents mandatory for the same reason — `getAndDelete` and `increment` on secondary storage, a single `consume` on custom rate-limit stores, `incrementOne`/`consumeOne` on database adapters — and dropped support for `get`/`set`-shaped rate-limit stores.

Values are always strings (a counter may be stored as one, but `increment` returns a number). Callers serialize/deserialize as needed (e.g., `JSON.stringify` for structured data). This keeps the interface minimal and avoids type complexity across languages.

## Storage Backends

### 1. In-Memory (Default)

Use a language-native map/dictionary with TTL tracking. This is the zero-dependency default — no external services, no database tables.

**Implementation pattern:**
- Store entries as `{ value: string, expiresAt: number }` (epoch milliseconds)
- On `get`, check `expiresAt` against current time — return `null` if expired
- On `set`, a `ttlSeconds <= 0` deletes the entry
- `getAndDelete`: read the entry, delete it, return the value (or `null` if absent/expired) — one critical section
- `increment`: if the entry is absent or expired, create `{ value: "1", expiresAt: now + ttl }` and return `1`; otherwise parse, add one, store, and return the new count **without touching `expiresAt`** — one critical section
- `replace`: if the entry is absent or expired, return `false`; otherwise store the new value and `expiresAt` and return `true` — one critical section
- Lazy cleanup: don't bother with background timers or sweeps. Expired entries get cleaned up on the next operation on the same key. For long-running servers, optionally sweep every N minutes to prevent unbounded memory growth.

**Tradeoffs:**
- Resets on server restart (acceptable for rate limiting — attackers just get a fresh window)
- Not shared across multiple server instances (fine for single-process deployments)
- Memory grows with number of unique keys (bounded by TTL — entries expire and get cleaned up)

### 2. Database

Use a dedicated table in the project's existing database. Good for multi-instance deployments where in-memory isn't shared.

**Schema:**

**KVEntry**
| Field     | Type     | Constraints          |
|-----------|----------|----------------------|
| key       | string   | primary key          |
| value     | string   | not null             |
| expiresAt | datetime | not null (indexed)   |

On MySQL, MariaDB and SQL Server give `key` a binary collation (`utf8mb4_0900_bin`, `utf8mb4_nopad_bin`, `Latin1_General_100_BIN2`): their usual defaults ignore case, so two different keys would share one row. PostgreSQL and SQLite compare exactly by default.

**Implementation pattern:**
- `get`: SELECT where key matches AND expiresAt > now. Return `null` if no row.
- `set`: UPSERT (insert or update on conflict) with the new value and expiresAt; `ttlSeconds <= 0` is a DELETE instead.
- `delete`: DELETE where key matches.
- `getAndDelete`: one statement — `DELETE FROM kv_entry WHERE key = $1 AND expires_at > now() RETURNING value`. No row back means absent, expired, or already consumed by a concurrent caller; all three are `null`. MySQL has no `RETURNING`: `SELECT value … FOR UPDATE`, then `DELETE`, in one transaction on one connection.
- `increment`: one statement — an upsert whose conflict branch adds one only while the row is live, and restarts otherwise:
  ```sql
  INSERT INTO kv_entry (key, value, expires_at) VALUES ($1, '1', now() + $2 * interval '1 second')
  ON CONFLICT (key) DO UPDATE SET
    value      = CASE WHEN kv_entry.expires_at > now() THEN (kv_entry.value::bigint + 1)::text ELSE '1' END,
    expires_at = CASE WHEN kv_entry.expires_at > now() THEN kv_entry.expires_at ELSE now() + $2 * interval '1 second' END
  RETURNING value;
  ```
  Under READ COMMITTED the database serializes concurrent upserts on the primary key and re-evaluates the conflicting row on its latest version, so every caller sees a distinct count (at REPEATABLE READ / SERIALIZABLE the loser gets a serialization failure and retries). Convert the returned text to an integer before handing it back.

  On MySQL, set the value on **every** branch and read it from the driver's result for this same statement (`insertId` / `lastInsertId`). Parameters are (key, ttl, ttl); `key` is a reserved word there, hence the quotes:
  ```sql
  INSERT INTO kv_entry (`key`, value, expires_at) VALUES (?, LAST_INSERT_ID(1), NOW() + INTERVAL ? SECOND)
  ON DUPLICATE KEY UPDATE
    value      = IF(expires_at > NOW(), LAST_INSERT_ID(value + 1), LAST_INSERT_ID(1)),
    expires_at = IF(expires_at > NOW(), expires_at, NOW() + INTERVAL ? SECOND);
  ```
  Keep `value` before `expires_at`: MySQL applies the assignments left to right. With only the conflict branch wrapped, the first hit on a new key returns whatever the connection last held — another key's count, or `0`. Never fetch it with a separate `SELECT LAST_INSERT_ID()` through a pool, which may run on another connection. The same goes for auto-increment row ids, where the wrong value is another user's row (better-auth GHSA-48c2-w96j-mv3m).
- `replace`: `UPDATE kv_entry SET value = $2, expires_at = now() + $3 * interval '1 second' WHERE key = $1 AND expires_at > now()`, and return whether one row matched. MySQL by default counts only rows whose values changed, so have the driver report matched rows.
- **Cleanup**: Periodically delete rows where `expiresAt < now`. This can be a cron job, a platform-guaranteed background task (`waitUntil` / a queue), or done lazily on write operations (e.g., delete expired rows in the same transaction as the upsert, but only every Nth write to avoid overhead). Don't leave the sweep as a bare unawaited promise on the request path — on serverless the instance is frozen once the response returns and the sweep never runs, letting the table grow without bound. Await it when no guaranteed background mechanism is configured. Correctness never depends on the sweep (`get` already filters on `expiresAt > now`); only storage growth does.

**Tradeoffs:**
- Shared across all server instances
- Adds a database query per cache operation (acceptable for auth — low request volume relative to app traffic)
- Requires a migration to create the table

### 3. Custom Storage

Allow the user to provide their own implementation — typically Redis, Memcached, or a managed KV service (Cloudflare KV, Vercel KV, Upstash Redis, etc.).

**Pattern:** Accept a configuration object that implements all six operations. The user wires it up to their preferred backend. `getAndDelete`, `increment` and `replace` must be genuinely atomic on that backend — a wrapper that fakes them with two round trips reintroduces the race the interface exists to remove.

```
// node-redis shown; adapt to your client. Option names matter: node-redis ignores a
// lowercase `ex` (the Upstash spelling) without an error, and the key then never expires.
const INCR = `local v = redis.call("INCR", KEYS[1])
if v == 1 then redis.call("EXPIRE", KEYS[1], ARGV[1]) end
return v`;  // TTL only on creation; a Lua script keeps INCR + EXPIRE atomic across clients

createKVCache({
  get: async (key) => await redis.get(key),
  set: async (key, value, ttl) => {
    if (!Number.isFinite(ttl)) throw new TypeError("ttl must be finite");
    if (ttl <= 0) await redis.del(key);
    else await redis.set(key, value, { EX: Math.ceil(ttl) });
  },
  delete: async (key) => await redis.del(key),
  getAndDelete: async (key) => await redis.getDel(key),          // GETDEL, Redis ≥ 6.2
  increment: async (key, ttl) => {
    // check first: a failed EXPIRE does not undo the INCR, and that counter would never expire
    if (!Number.isFinite(ttl) || ttl <= 0) throw new TypeError("ttl must be finite and > 0");
    return Number(await redis.eval(INCR, { keys: [key], arguments: [String(Math.ceil(ttl))] }));
  },
  replace: async (key, value, ttl) => {
    if (!Number.isFinite(ttl)) throw new TypeError("ttl must be finite");
    if (ttl <= 0) { await redis.del(key); return false; }
    return (await redis.set(key, value, { EX: Math.ceil(ttl), XX: true })) !== null;  // null: no such key
  },
})
```

On Redis ≥ 7.0 the script can be replaced by `INCR` followed by `EXPIRE key ttl NX` inside a `MULTI`/`EXEC`; below 6.2, `getAndDelete` is a one-line Lua `GET` + `DEL` script rather than two calls. A store that cannot do an atomic read-and-delete, an atomic increment **and** a write that requires an existing key (eventually-consistent edge KV such as Cloudflare KV) cannot back this interface at all — use the database backend for the whole cache, or add an explicit hybrid configuration; never fake any of the three with two round trips.

## Key Namespacing

Prefix every key by its purpose. This is a **security boundary**, not tidiness: a store shared by features whose presented value *is* the key lets a secret minted by one flow be redeemed by another — better-auth GHSA-965c-763c-88jm turned an OAuth `state` into a Magic Link sign-in as any user (see `references/pitfalls/cross-purpose-token-confusion.md`). The consumer builds the full key from its own constant prefix; never accept a prefix, or a whole key, from the request.

A key never contains a raw bearer secret, only `sha256(secret)`: keys are stored in plaintext and show up in slow logs, `MONITOR` output and error messages.

| Feature         | Key pattern                          | Example                          |
|-----------------|--------------------------------------|----------------------------------|
| Rate limiting   | `rl:{endpoint}:{identifier}:{windowStart}` | `rl:sign-in:id:user@ex.com:1755550800` (bumped with `increment`) |
| OTP attempts    | `otp-attempt:{target}`               | `otp-attempt:user@example.com` (bumped with `increment`) |
| Email verify    | `email-verify:{sha256(token)}`       | `email-verify:9f86d0…` (the lookup and the consume are one `getAndDelete`) |
| Lockout         | `lockout:{identifier}`               | `lockout:192.168.1.1` (bumped with `increment`) |
| Passkey challenge | `passkey-challenge:{ceremony}:{challenge}` (`registration` / `authentication`) | consumed with `getAndDelete`, keyed on the challenge echoed in `clientDataJSON` |
| OAuth state     | `oauth-state:{sha256(state)}`        | consumed with `getAndDelete`; the stored record names the provider (`security-best-practice/rules/oauth-oidc.md`) |
| Session (only if KV holds sessions) | `session:{sha256(token)}`, `sessions-revoked-before:{userId}` | see the revoke-all rule below |

Features are responsible for constructing their own keys. The KV cache itself is agnostic to the key format.

## Implementation Rules

- **Always async.** Even the in-memory backend should use async signatures for interface consistency — it lets users swap backends without changing callsites.
- **TTL is mandatory on `set`.** Callers must specify one, and no value of it means "forever" (see the interface above).
- **Values are strings.** Serialize complex data with `JSON.stringify` / equivalent. Don't add generics or type parameters to the interface — keep it dead simple.
- **A value that comes back unparseable is not a value.** Entries can be truncated by an eviction, overwritten by other tooling, or hold the literal string `"null"` — which is truthy, so a `if (value)` guard passes it through, and `JSON.parse("null")` then yields `null`. Guard every deserialize: a parse failure, a `null`, or a wrong-shaped result must be handled as the feature's failure case (see **Graceful degradation** below), never allowed to throw out of the caller or flow onward as real data.
- **Log the prefix, not the key.** On a store failure log the operation, the key's constant prefix (`increment rl:sign-out`) and the error's name and code — never the full key, the value, or the client's error object as-is. Some KV clients attach the failed command with its arguments, and ORMs put the SQL and bound params in the message, so one timeout can print live session tokens and email addresses (better-auth #12969, #12317). Strip them in the single module that wraps the store.
- **If KV is the session authority, or is read without the database, revoke-all needs a per-user marker, not only a list of tokens to delete.** A `sessions:{userId}` index is read-modify-write, so concurrent sign-ins drop tokens from it, and a dropped session survives "sign out everywhere" and a password reset (better-auth GHSA-fvxx-76fc-893x). Two forms:
  - *Cutoff.* In the revoking transaction, under the user row lock and **before the commit**, write `sessions-revoked-before:{userId}` = now, never moving it back (the write that only goes up, below), with a TTL at least as long as the longest session you issue (remember-me and impersonation included). After the commit, delete the listed entries. A rollback then only signs people out. Written after the commit, the cutoff comes too late for a request that takes the user lock in between and still accepts an old session, and a crash leaves every old session alive beside the new password. Every read rejects `createdAt < cutoff`. Keep `createdAt` in the cached value in milliseconds, and take both times from one clock (the store's), read once the user row lock is held. If that clock is PostgreSQL, use `clock_timestamp()`: `now()` is when the transaction began, so a session stored while the revocation waited for the lock would count as newer than the cutoff. A cutoff alone misses a sign-in still verifying the *old* password during a reset, because its session is created after the cutoff.
  - *`sessionEpoch`*, an integer on User, which closes that gap and needs no clock. Sign-in reads it together with the credential and stamps that value on the session. Every bulk revocation (`revokeAccess`, and each request that signs out the user's other browsers) increments it in its own transaction, under the user row lock, and every read rejects a session whose stamp differs from the current value.
  - *Mirroring the epoch.* To spare ordinary reads the User row, mirror the value under its own key with a TTL of a minute at most. The revocation rewrites it after its commit, and only upwards (below), or a slower, older revocation puts its lower value back. On a miss read User and fill with the store's set-if-absent, `SET … NX` or `ON CONFLICT DO NOTHING`, never the plain `set`: a slow reader would put the old epoch back and revive every revoked session.
  - *Under the user row lock, never trust the mirror.* A request that has locked the user row (sign-in, enrolment, approving or redeeming a code, every other second look under **Whatever opens the account is stored under that same lock** in `SKILL.md`) compares the session's stamp (in a sign-in, the value it read with the credential) with `sessionEpoch` on that locked row; the locking `SELECT` may return the column itself. Just after a reset has committed the mirror still holds the old value, so a thief's request that was waiting for the lock would pass and store its row behind the reset.
  - *The write that only goes up*, for the cutoff and the mirror, is one atomic operation beside the six above, never `get` then `set`. An expired entry counts as absent:
    ```sql
    INSERT INTO kv_entry (key, value, expires_at) VALUES ($1, $2, now() + $3 * interval '1 second')
    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, expires_at = EXCLUDED.expires_at
    WHERE kv_entry.expires_at <= now() OR kv_entry.value::bigint < EXCLUDED.value::bigint;
    ```
    ```lua
    -- Redis: KEYS[1] the key, ARGV[1] the new value, ARGV[2] the TTL in seconds
    local v = redis.call("GET", KEYS[1])
    if not v or tonumber(v) < tonumber(ARGV[1]) then
      redis.call("SET", KEYS[1], ARGV[1], "EX", ARGV[2])
    end
    ```
  - *Keeping the current session* ("sign out other devices", password change): it predates the marker. With a cutoff, mint a replacement after writing it, under the same lock (copying `authenticatedAt`), and return the new token. With an epoch, re-stamp the kept session after the commit, with the value your own `UPDATE … RETURNING` gave: one read again later may come from a password reset that has just thrown this session out.
  - *Changing a stored session* (that re-stamp, `/reauthenticate` writing `authenticatedAt`, anything else) uses `replace` with the lifetime that remains, and `false` is a 401. A plain `set` would bring back a session that was signed out in the meantime.
  - *Pointing at a session.* KV sessions are found by token hash and have no id to look up, so a handoff code, an approved device code or any other row that must look at its session again stores that hash instead.

  If the session table is read on every request, one `DELETE … WHERE user_id = $1` is enough and none of this is needed.
- **A sign-in link or code kept here carries the user's `sessionEpoch` from the moment it was issued** (0 if there is no user yet), and the sign-in refuses it, under the user row lock, when the user's current value differs. `getAndDelete` commits at once and a reset cannot find a key made from a token hash, so nothing else ends such a link. Reading the epoch when the link is redeemed is too late: after a reset it already matches. This needs the `sessionEpoch` column above even if sessions live in the database; if you do not want it, keep links and codes in a table. A handoff code kept here also names the session that issued it, which redeeming reads again. Device codes always go in a table: they have no user when they are issued, and claiming and deciding are conditional writes that this interface does not have (`references/pitfalls/nullable-owner-gate.md`).
- **One segment shape per key prefix.** Key segments are user-controlled (emails, IPs, user IDs), so a prefix that holds an IP for one caller and an email for another collides — an attacker who registers the username `192.168.1.1` then shares a victim IP's `lockout:` counter, and can drain or reset it. Fix one shape per prefix, or hash the variable segment. A charset allow-list is the wrong tool here: the key patterns above legitimately contain `@`, `.`, and `:`.
- **Never enumerate the keyspace.** The interface has no list-by-prefix on purpose. A maintenance sweep or test-only `clear()` in a backend adapter must page with a cursor (Redis `SCAN`, never `KEYS`) and escape `* ? [ ] \` before interpolating into a `MATCH` glob — an unescaped pattern deletes keys this store does not own.
- **Thread/concurrency safety.** The in-memory backend must handle concurrent access correctly (not a concern in single-threaded JS, but important in Go/Rust/Python with threads). Use a mutex/lock or concurrent data structure.
- **No distributed locking — the three atomic operations are the whole concurrency story.** The KV cache is not a distributed lock; don't build one on top of it. Anything that must be exactly-once (`getAndDelete`), counted under concurrency (`increment`) or changed only while it still exists (`replace`) uses the primitive that is atomic on the backend, and everything else, except the two revocation markers above, tolerates last-writer-wins. Never emulate a primitive with `get` then `set`/`delete`: that is precisely the read-modify-write race that lets a burst of concurrent requests share one stale count, two callers redeem one single-use value, or a revoked session come back.
- **Create the KV cache as a standalone module/file.** Don't inline it into the rate limiter or any specific feature. It should be importable by any feature that needs it.
- **Default to in-memory.** If the user doesn't configure a backend, use in-memory. Don't require setup for the simplest case.

## Configuration

The KV cache is configured once and passed (or made available) to features that need it:

```
// Pseudocode
const kvCache = createKVCache({
  storage: "memory" | "database" | { get, set, delete, getAndDelete, increment, replace }
})

// Then used by features:
const rateLimiter = createRateLimiter({ kvCache, ... })
```

For the database backend, reuse the project's existing database connection — don't create a separate connection pool.

## Best Practices

- **Keep TTLs short for security data.** Rate limit windows: 1–60 minutes. OTP codes: 5–10 minutes. Don't cache auth data for hours.
- **Don't cache sensitive secrets.** Passwords and encryption keys never go through the KV cache — it's for counters, temporary tokens, and flags. Session snapshots are a constrained opt-in, not a flat ban: caching one buys a revocation lag equal to its TTL, so the session table stays the default authority and any cached read must satisfy `skills/security-best-practice/rules/session-security.md` (**Cached session snapshots**) — low-consequence reads only, embedded expiry verified, the entry dropped in the same operation that revokes.
- **Monitor memory in production.** For in-memory backends under high traffic, keep an eye on memory usage. If keys accumulate faster than they expire, add a periodic sweep or switch to Redis/database.
- **Graceful degradation.** If the KV backend is unavailable (Redis down, database unreachable), decide per-feature: rate limiting should fail-open (allow the request) to avoid blocking legitimate users. OTP verification should fail-closed (reject) to maintain security.

## Reference Implementations

These open-source projects implement KV cache/storage abstractions with TTL support. Study their interface designs when implementing — our six-operation interface is intentionally minimal, but these show how production systems handle the same problem at scale.

### Multi-Backend KV Abstractions (most relevant to our design)

| Project | Lang | Stars | Interface Pattern | TTL Handling | Storage Backends |
|---------|------|-------|-------------------|-------------|-----------------|
| [unstorage](https://github.com/unjs/unstorage) | TS | ~2.6k | `getItem`/`setItem`/`removeItem` with driver mounting | Via `StorageMeta.ttl` — driver-dependent (Redis handles natively, others via metadata) | 34+ drivers: Memory, Redis, Upstash, Cloudflare KV/R2, Vercel Blob, S3, MongoDB, PlanetScale, Deno KV, etc. |
| [Keyv](https://github.com/jaredwray/keyv) | TS | ~3.1k | `get`/`set(key, val, ttl?)`/`delete`/`has` with `KeyvStorageAdapter` interface | Per-call TTL in ms; values wrapped in `{ value, expires }` envelopes; checked on `get()` | 9 official: Redis, PostgreSQL, MySQL, MongoDB, SQLite, DynamoDB, Etcd, Memcache, Valkey |
| [cache-manager](https://github.com/jaredwray/cacheable) | TS | ~2.0k | `get`/`set`/`del`/`wrap` (cache-aside) | Per-call ms + dynamic TTL via `(value) => number` function | Via Keyv adapters (inherits all backends) |

**Key file pointers:**
- unstorage: `src/types.ts` (Driver interface with `hasItem`/`getItem`/`setItem`/`removeItem`), `src/drivers/` (34+ driver implementations)
- Keyv: `core/keyv/src/types/adapters.ts` (`KeyvStorageAdapter` interface), `core/keyv/src/keyv.ts` (main class)
- cache-manager: `packages/cache-manager/src/index.ts` (`Cache` interface with `wrap` pattern)

### High-Performance In-Memory Caches

These are single-backend (in-memory only) but show how to implement efficient TTL expiration, which is relevant for the in-memory backend of our KV cache.

| Project | Lang | Stars | TTL Mechanism | Notes |
|---------|------|-------|--------------|-------|
| [Ristretto](https://github.com/dgraph-io/ristretto) | Go | ~6.8k | `SetWithTTL(key, val, cost, duration)` — per-item expiration timestamps, cleanup ticker | TinyLFU admission + Sampled LFU eviction; sharded concurrent hashmap |
| [FreeCache](https://github.com/coocood/freecache) | Go | ~5.4k | `Set(key, val, expireSeconds)` — checked on `Get()` | Zero-GC design using pre-allocated ring buffers per shard (256 shards) |
| [cachetools](https://github.com/tkem/cachetools) | Python | ~2.7k | `TTLCache(maxsize, ttl)` — entries timestamped at insertion, lazy expiration via linked list | Implements Python's `MutableMapping`; `expire(time)` walks list to remove stale entries |
| [diskcache](https://github.com/grantjenks/python-diskcache) | Python | ~2.9k | `set(key, val, expire=secs)` — SQLite-backed persistent cache | Faster than Redis for single-machine; supports LRU/LFU eviction |
| [moka](https://github.com/moka-rs/moka) | Rust | ~2.5k | Builder: `time_to_live(dur)`, `time_to_idle(dur)`, per-entry `Expiry` trait | Inspired by Java's Caffeine; lazy expiration since v0.12 (no background threads) |
| [cached](https://github.com/jaemk/cached) | Rust | ~2.0k | `TimedCache::with_lifespan(dur)` stores `(Instant, V)` tuples; `IOCached` trait for Redis/disk | `Cached<K,V>` trait (in-memory), `IOCached<K,V>` trait (external backends with `cache_get`/`cache_set`/`cache_remove`) |

**Key file pointers:**
- Ristretto: `cache.go` (public API), `ttl.go` (expiration internals)
- cachetools: `src/cachetools/__init__.py` (`TTLCache` with linked-list expiry)
- moka: `src/sync/cache.rs` (sync cache), `src/future/cache.rs` (async cache)
- cached: `src/lib.rs` (`Cached`/`IOCached`/`CachedAsync` traits), `src/stores/timed.rs` (TTL store)

### Storage Interface Patterns Across Ecosystems

The minimum viable interface for a KV cache with TTL (what we implement):

```
get(key) → value | null            // Read; return null if expired
set(key, value, ttl) → void        // Write with expiration
delete(key) → void                 // Remove immediately
getAndDelete(key) → value | null   // Consume once — one atomic read-and-remove
increment(key, ttl) → number       // Atomic counter; TTL set only on creation
replace(key, value, ttl) → boolean // Write only if the key exists
```

Comparison with production systems (the general-purpose caches stop at the first three; the atomic pair is what auth-specific stores add, and `replace` is Redis `SET … XX`):

| Our Interface | unstorage | Keyv | Ristretto (Go) | cached (Rust) | better-auth `SecondaryStorage` |
|---------------|-----------|------|-----------------|---------------|-------------------------------|
| `get(key)` | `getItem(key)` | `get(key)` | `Get(key)` | `cache_get(k)` | `get(key)` |
| `set(key, val, ttl)` | `setItem(key, val)` + meta | `set(key, val, ttl)` | `SetWithTTL(k, v, cost, dur)` | `cache_set(k, v)` + lifespan | `set(key, val, ttl)` |
| `delete(key)` | `removeItem(key)` | `delete(key)` | `Del(key)` | `cache_remove(k)` | `delete(key)` |
| `getAndDelete(key)` | — | — | — | — | `getAndDelete(key)` (required since 1.7) |
| `increment(key, ttl)` | — | — | — | — | `increment(key, ttl)` (required since 1.7) |
| `replace(key, val, ttl)` | — | — | — | — | — |
