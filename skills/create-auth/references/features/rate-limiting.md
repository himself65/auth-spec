# Rate Limiting

Throttle authentication endpoints to prevent brute-force attacks, credential stuffing, and flood-style abuse. Uses the KV cache abstraction (`references/features/kv-cache.md`) as its storage backend.

## How It Works

Rate limiting tracks request counts per key (IP address, email, token, or combination) within a time window. When a client exceeds the limit, the server returns `429 Too Many Requests` with a `Retry-After` header telling the client when to try again.

The rate limiter is implemented as **middleware** that runs before the endpoint handler. It uses the KV cache to store counters, so the storage backend (in-memory, database, Redis) is configurable without changing the rate limiting logic itself.

## Schema Additions

None — rate limiting state is stored in the KV cache, not in dedicated tables. If the user chose "database" as their KV cache backend, the shared `KVEntry` table (defined in `kv-cache.md`) handles storage.

## Algorithm: Fixed Window Counter

Use a fixed-window counter. It's the simplest approach and sufficient for auth endpoints (which handle low-to-moderate traffic compared to data APIs).

**How it works:**
1. Build the rate limit key from the request (see Key Composition below), and align the window to the wall clock: `windowStart = floor(now / windowSeconds) * windowSeconds`, key `rl:{endpoint}:{identifier}:{windowStart}`
2. `count = await kvCache.increment(key, windowSeconds)` — **one** atomic call that creates the counter at `1` with the window's TTL, or adds one to it, and returns the new value (see `references/features/kv-cache.md`)
3. If `count <= max`: allow the request
4. Otherwise reject with 429 and `Retry-After: windowStart + windowSeconds − now`

**Check-and-increment is one step, not two.** A `get` → compare → `set(count + 1)` limiter is a read-modify-write race: a burst of concurrent requests all read the same stale count and all pass, so the limit holds against a polite client and fails against exactly the flood it exists for. `increment` decides on the value it returns, and every concurrent caller sees a distinct one. (better-auth 1.7 dropped support for `get`/`set`-shaped rate-limit stores for this reason; its `consume(key, rule)` is the same check-and-increment in one operation.)

**The TTL is set when the key is created and never refreshed.** Refreshing it on every hit would turn the window into "N seconds after the last request", which under sustained traffic never closes — a legitimate user locked out by an attacker hammering their address stays locked out for as long as the attacker keeps hammering. Aligning the window to the wall clock and putting `windowStart` in the key means `Retry-After` is arithmetic — no TTL read-back — and a stale key simply expires unused. The cost is the usual fixed-window edge: up to `2 × max` requests can land in a short span straddling a boundary, which is acceptable for auth endpoints.

## Default Limits

| Endpoint (under `/api/auth`) | Window | Max | Key |
|------------------------------|--------|-----|-----|
| `sign-in`                    | 15 min | 5   | submitted identifier (canonical email or username) |
| `sign-in`                    | 15 min | 20  | IP |
| `sign-up`                    | 1 hour | 3   | email |
| `sign-up`                    | 1 hour | 10  | IP |
| `sign-out`                   | 1 min  | 10  | SHA-256 of the session token |
| `reauthenticate`             | 15 min | 10  | user id |
| `verify-email/send`, `password-reset/request` (one bucket each) | 1 hour | 3 | email |
| `magic-link/send`            | 15 min | 3   | email |
| `email-otp/send`             | 10 min | 3   | email |
| `phone/send` + `phone/attach` (one shared bucket) | 10 min | 3 | phone |
| every route above that sends mail or SMS, except `sign-up` | 10 min | 10 | IP |
| `email-otp/verify`, `phone/verify`, `phone/attach/verify` | 15 min | 5 | email or phone |
| `magic-link/verify`, `passkey/authenticate/*` | 15 min | 100 | IP (the secret cannot be guessed; this only bounds load) |
| `passkey/register/*`, `two-factor/enable`, `two-factor/verify`, `two-factor/disable` | 15 min | 10 | user id |
| `two-factor/challenge`       | —      | —   | its own two counters are the limit (`references/features/two-factor.md`) |
| `GET session`                | —      | —   | **Not rate limited** (read-only, token-protected) |

A route with several rows runs the middleware once per row and is refused as soon as any of them is exceeded. Never give a route a key its request does not carry: `rl:verify:undefined` is one bucket for the whole site, and five magic-link sign-ins would then lock everyone out.

These are defaults. The skill should generate them as configurable constants (environment variables or a config object) so the user can tune without editing middleware code.

## Key Composition

The rate limit key determines what is being throttled. Use the pattern `rl:{endpoint}:{identifier}`, and let the middleware append the aligned `:{windowStart}` segment described above (the examples below omit it):

- **Sign-in**: two buckets, `rl:sign-in:id:{identifier}` and `rl:sign-in:ip:{ip}`. A single `{ip}:{email}` key bounds neither attack: one IP spraying a leaked password over many accounts, or many proxies on one account, gets a fresh bucket each time. The cost is that a stranger can pause sign-in for one identifier until the window ends, so keep it short and never turn it into a permanent lock. Raise the IP number if your users share a large network (corporate NAT, university wifi).
- **Sign-up**: two buckets, `rl:sign-up:email:{email}` and `rl:sign-up:ip:{ip}`. Every sign-up sends mail, to a new address or to its existing owner, so without the first one a caller who rotates IPs can bomb one mailbox. Both apply before any lookup, so a 429 says nothing about whether the address is registered.
- **Sign-out**: `rl:sign-out:{sha256(token)}` — keyed on the session token's hash. Never put a raw bearer secret in a key: keys are stored in plaintext and show up in slow logs, `MONITOR` output and error messages.
- **Send routes**: `rl:{endpoint}:{target}` — keyed on the target (canonical email or phone). Prevents spamming a single recipient.
- **OTP verify**: `rl:{endpoint}:{target}` — keyed on target. Prevents brute-forcing short codes.

### IP Address Extraction

`X-Forwarded-For` is request content, not a fact. An *appending* proxy leaves the leftmost token exactly as the client sent it, so `xff.split(",")[0]` is forgeable even behind a load balancer you own — a caller rotates it and gets a fresh bucket on every request. Resolve the client IP in one `clientIp()` helper, shared by the limiter and the session row's `ipAddress`, in this order:

1. The **one** header your proxy overwrites on every request (`X-Real-IP`, `CF-Connecting-IP`), named in config as `CLIENT_IP_HEADER`. Never a list of candidates: a client can set any header in it that your proxy does not
2. Otherwise, only when trusted proxies are configured, `X-Forwarded-For` walked **right-to-left** past your own proxy IPs/CIDRs (or a configured hop count), taking the first untrusted hop
3. Otherwise the socket remote address — over-broad but unforgeable
4. No address at all (a serverless runtime with nothing configured) is a deployment error: warn loudly at startup and store `null` on the session. Do not fall back to a raw forwarded header, and do not skip the limiter. Every IP bucket is then one shared bucket, so give it its own site-wide ceiling, not the per-IP number — at 10 per hour one attacker would close sign-up for everyone. The buckets keyed on an account keep working

Steps 1 and 2 only hold if the origin is unreachable except through those proxies.

**Normalize IPv6:** Convert IPv4-mapped IPv6 addresses (like `::ffff:192.168.1.1`) to their IPv4 form. This prevents bypass attacks where the same client appears as two different IPs.

## Middleware Implementation

The rate limiter should be structured as middleware that can be applied to individual routes or groups of routes.

**Pseudocode:**

```
function rateLimitMiddleware(kvCache, config) {
  return async function(request, next) {
    // 1. Build the key, aligned to a wall-clock window
    const nowSec = Math.floor(Date.now() / 1000)
    const windowStart = nowSec - (nowSec % config.windowSeconds)
    const key = `${buildRateLimitKey(request, config.endpoint)}:${windowStart}`

    // 2. Check-and-increment in ONE atomic step; TTL applies only when the key is created
    let count
    try {
      count = await kvCache.increment(key, config.windowSeconds)
    } catch (err) {
      // never the key or the raw error object: clients attach the command and its arguments
      log.error("rate limiter store unavailable", { op: "increment", endpoint: config.endpoint, error: err.name, code: err.code })
      return next(request)                                // fail open — see Implementation Rules
    }

    // 3. Decide on the value increment returned — no second read, no set
    if (!Number.isInteger(count) || count < 1) {
      log.error("rate limiter store returned a non-count", { endpoint: config.endpoint })  // corrupt/foreign write — fail open
      return next(request)
    }
    if (count > config.max) {
      const retryAfter = Math.max(windowStart + config.windowSeconds - nowSec, 1)
      return respond(429, {
        error: "rate_limited",
        message: "Too many requests. Please try again later.",
        retryAfter
      }, { "Retry-After": String(retryAfter) })
    }
    return next(request)
  }
}
```

A backend that returns something other than a positive integer from `increment` (a corrupt or foreign write at that key) is a store failure, not a count: log it and take the same fail-open branch, never throw out of the middleware and never treat it as `0`.

That branch turns one adapter bug into a permanent bypass: a backend that returns the count as **text** (`"6"`, which is how node-postgres returns a text or `bigint` column) fails the integer check on every request. `increment` must convert before returning (`references/features/kv-cache.md`). Test the configured backend, not the in-memory default: `max + 1` calls must return `1..max+1`, and request `max + 1` must get a 429.

## Response on Rate Limit

- **Status:** `429 Too Many Requests`
- **Headers:** `Retry-After: {seconds until window resets}`
- **Body:**
  ```json
  {
    "error": "rate_limited",
    "message": "Too many requests. Please try again later.",
    "retryAfter": 42
  }
  ```

The `retryAfter` value in the body mirrors the `Retry-After` header for convenience — clients can use either.

## Custom Rules

Allow per-endpoint overrides of the default limits. The generated code should support a configuration like:

```
rateLimitRules: {
  "sign-in": [                              // one entry per bucket
    { key: "identifier", window: 900, max: 5 },
    { key: "ip", window: 900, max: 20 },
  ],
  "sign-out": [{ key: "session", window: 60, max: 10 }],
  // Add custom rules for any endpoint:
  "api-keys/create": [{ key: "user", window: 3600, max: 10 }],
}
```

Setting an endpoint to `false` or `null` disables rate limiting for that endpoint. This is useful for internal/trusted endpoints.

## Implementation Rules

- **Use the KV cache** — read `references/features/kv-cache.md` for the storage interface. Don't create a separate storage mechanism for rate limiting. If the user already selected KV cache features, reuse the same instance.
- **Create the rate limiter as reusable middleware**, not inline in each route handler. Each route applies the middleware with its specific config (window, max, key builder).
- **Always include `Retry-After` header** on 429 responses. This is required by HTTP spec (RFC 6585) and expected by well-behaved clients.
- **Make limits configurable.** Use environment variables or a config object — don't hardcode window sizes and max counts into the middleware.
- **Don't rate limit `GET /session`** — it's read-only and already token-protected. Rate limiting it would add latency to every authenticated page load.
- **Fail open.** If the KV cache is unavailable (Redis down, database timeout), allow the request through. Blocking legitimate users is worse than temporarily losing rate limiting. Log the failure loudly for monitoring. Code-verification counters (OTP, 2FA) fail **closed** instead, and are bumped **before** the code is compared, or a parallel burst compares every guess while the count still reads 0.
- **Don't use distributed locking — use `increment`.** The atomic counter is what makes the limit hold under a burst; a lock on top of `get`/`set` is slower and no more correct. Auth rate limits are still approximate at window boundaries, and that is fine.
- **Await the counter write before responding.** The limiter's `increment` is not fire-and-forget. On serverless and edge runtimes the instance can be frozen the moment the response is returned, so an unawaited increment may never reach the store and the next request sees a stale count. Only genuinely best-effort work may be deferred, and only through a mechanism the platform guarantees — `waitUntil`, a queue, or cron — with an awaited fallback when none is configured.
- **IP behind proxies.** Document that `CLIENT_IP_HEADER` names the header the limiter reads and require the user to configure their reverse proxy (nginx, Cloudflare, etc.) to set it. A limiter left reading raw `X-Forwarded-For` is silently bypassable — worse than no limiter, because it looks like it works. With no trusted header configured, fall back to the connection IP and warn that limits will be coarser behind a proxy.

## Best Practices (Industry Consensus)

- **Fixed window is sufficient for auth endpoints.** The simplicity outweighs the edge-case burst at window boundaries. Sliding window is better for high-throughput data APIs, but auth endpoints don't see that traffic pattern.
- **Count sign-in per account and per IP, separately.** The account bucket stops a distributed attack on one user, the IP bucket stops one host spraying many. One combined IP + email key does neither.
- **Treat password reset as a login endpoint** in terms of rate limiting. OWASP guidance: password reset is functionally equivalent to authentication and should have the same protections.
- **Limit OTP validation attempts.** Cap verification tries (e.g., 5 per 15 min per target) to prevent brute-forcing short codes. A 6-digit OTP has only ~20 bits of entropy — without rate limiting, it can be brute-forced in seconds.
- **Progressive delays for repeated failures.** Consider exponential backoff (doubling the wait after each failure) for the same key. This slows automated attacks without permanently locking legitimate users. Implementation: track the failure count with its own `increment`ed key alongside the rate limit counter.
- **Return consistent error shapes.** The 429 response body should match the project's error format for other endpoints (same `error` field name, same structure). Don't introduce a different error format just for rate limiting.
- **Log rate limit hits.** Log when a client is rate-limited (IP, endpoint, count) for security monitoring. Don't log the bucket key or the request body — they carry emails and passwords.
- **Normalize IPv6.** Convert `::ffff:x.x.x.x` to plain IPv4. Without this, the same client can trivially bypass IP-based limits by switching address formats.

## Reference Implementations

These open-source projects demonstrate rate limiting patterns across languages and ecosystems. Study their storage interfaces and algorithm choices when implementing.

### Node.js / TypeScript

| Project | Stars | Algorithm | Storage Backends | Key Files |
|---------|-------|-----------|-----------------|-----------|
| [express-rate-limit](https://github.com/express-rate-limit/express-rate-limit) | ~3.2k | Fixed window (dual-map rotation) | In-memory (built-in); Redis, Memcached, MongoDB, PostgreSQL via community stores | `source/memory-store.ts` (store impl), `source/types.ts` (`Store` interface: `increment(key)`) |
| [rate-limiter-flexible](https://github.com/animir/node-rate-limiter-flexible) | ~3.5k | Enhanced fixed window (atomic increments) | Memory, Redis, PostgreSQL, MySQL, MongoDB, Memcached, DynamoDB, SQLite, Prisma, Drizzle | `lib/RateLimiterStoreAbstract.js` (abstract store: `_upsert`, `_get`, `_delete`), `lib/RateLimiterRedis.js`, `lib/RateLimiterPostgres.js` |
| [@upstash/ratelimit](https://github.com/upstash/ratelimit-js) | ~2.0k | Fixed window, sliding window, token bucket (all via Lua scripts) | Upstash Redis (HTTP-based, serverless) | `src/lua-scripts/single.ts` (Lua scripts for all 3 algorithms), `src/single.ts` |
| [better-auth](https://github.com/better-auth/better-auth) | ~8k | Fixed window | In-memory, database, secondary storage, custom `consume(key, rule)` (atomic check-and-increment; `get`/`set` stores rejected since 1.7) | `docs/content/docs/concepts/rate-limit.mdx` (design), custom storage via `rateLimit.customStorage` |

### Go

| Project | Stars | Algorithm | Storage Backends | Key Files |
|---------|-------|-----------|-----------------|-----------|
| [golang.org/x/time/rate](https://github.com/golang/time) | stdlib | Token bucket | In-memory only | `rate/rate.go` (`Limiter` struct: `Allow()`, `Reserve()`, `Wait()`) |
| [ulule/limiter](https://github.com/ulule/limiter) | ~2.1k | Fixed window | Redis, in-memory | `store.go` (`Store` interface: `Get`, `Peek`, `Reset`, `Increment`), `drivers/store/redis/`, `drivers/middleware/stdlib/` |
| [throttled](https://github.com/throttled/throttled) | ~1.6k | GCRA (Generic Cell Rate Algorithm) | In-memory, Redis (redigo, go-redis v8/v9) | `rate.go`, `store.go` (storage interface), `store/memstore/`, `store/goredisstore.v9/` |
| [sethvargo/go-limiter](https://github.com/sethvargo/go-limiter) | ~715 | Token bucket | In-memory | `store.go` (`Store` interface: `Take`, `Get`, `Set`, `Burst`, `Close`) |
| [Supabase Auth](https://github.com/supabase/auth) | ~2.4k | Token bucket (via tollbooth) | In-memory only | `internal/api/middleware.go` (rate limit middleware), `internal/conf/configuration.go` (per-endpoint limits: email 30/hr, SMS 30/hr, verify 30/hr) |

### Python

| Project | Stars | Algorithm | Storage Backends | Key Files |
|---------|-------|-----------|-----------------|-----------|
| [limits](https://github.com/alisaifee/limits) | ~614 | Fixed window, moving window, sliding window counter | Memory, Redis (standalone/Cluster/Sentinel), Memcached, MongoDB | `limits/strategies.py` (all 3 algorithms), `limits/storage/base.py` (storage interface), `limits/storage/redis.py` |
| [slowapi](https://github.com/laurentS/slowapi) | ~1.9k | Delegates to `limits` library | Inherits from `limits` | `slowapi/extension.py`, `slowapi/middleware.py` (Starlette middleware) |

### Rust

| Project | Stars | Algorithm | Storage Backends | Key Files |
|---------|-------|-----------|-----------------|-----------|
| [governor](https://github.com/antifuchs/governor) | ~898 | GCRA | In-memory (DashMap) | `governor/src/gcra.rs` (GCRA impl), `governor/src/state/keyed.rs` (per-key state) |
| [tower rate_limit](https://github.com/tower-rs/tower) | ~4.2k | Fixed window | In-memory only | `tower/src/limit/rate/service.rs` (`RateLimit` service with `until`/`rem` tracking) |

### Auth Platforms

| Platform | Approach | Notes |
|----------|----------|-------|
| [Supabase Auth](https://github.com/supabase/auth) | In-memory token bucket (tollbooth) | No Redis; each instance handles its own traffic. Per-endpoint limits: email 30/hr, SMS 30/hr, OTP 30/hr, token refresh 150/hr |
| [Unkey](https://github.com/unkeyed/unkey) (~5.2k stars) | Sliding window with distributed replication | `internal/services/ratelimit/window.go` (duration-aligned windows), `janitor.go` (cleanup), `replay.go` (cross-node consistency) |
| [better-auth](https://github.com/better-auth/better-auth) | Fixed window, pluggable storage | 60s window / 100 req default; supports in-memory, database, and a custom store exposing one atomic `consume` |

Sources: [OWASP API Security — Broken Authentication](https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/), [OWASP API Security — Unrestricted Resource Consumption](https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/), [Cloudflare Rate Limiting Best Practices](https://developers.cloudflare.com/waf/rate-limiting-rules/best-practices/), [better-auth Rate Limiting](https://www.better-auth.com/docs/concepts/rate-limit)
