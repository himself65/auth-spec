---
title: Rate Limiting & Brute-Force Protection
impact: MEDIUM
tags: rate-limit, brute-force, account-lockout, captcha, 429, sms-pumping, credential-stuffing, ip-spoofing
---

## Rate Limiting & Brute-Force Protection

**Impact: MEDIUM**

Without rate limiting, attackers can brute-force passwords, credential-stuff leaked lists, spam sign-up, abuse verification endpoints, and burn money through SMS/email providers. Naive per-IP limits are trivially bypassed by rotating through residential proxies — combine dimensions.

### Checklist

| Check | Requirement |
|-------|------------|
| Sign-in rate limit | Combine **per-account** (e.g. 5 failures / 15 min per email) **and** per-IP (e.g. 20 / 15 min) **and** global. Per-IP alone is bypassed by proxies; per-account alone lets one attacker lock out all users. |
| Sign-up rate limit | Per-IP (e.g. 10/hour) + per-device-fingerprint if available. Block disposable-email domains at sign-up. |
| OTP/code verification | Limit attempts per target (5 / 15 min per phone/email) **and** per IP. Invalidate the code after N failed attempts — don't just block retries — and reserve the attempt *before* comparing (see `token-lifecycle.md`). |
| 429 response | Include `Retry-After` (seconds) header. Return the same shape as success to avoid leaking rate-limit thresholds. |
| Password reset | Rate-limit both the **request** (e.g. 3/hour per email, 10/hour per IP) and the **token verification** endpoint. |
| SMS-OTP pumping defense | Cap SMS spend per phone number + per country + per IP. Reject numbers in high-risk countries you don't serve. Prefer WhatsApp/email/authenticator over SMS. Monitor daily SMS spend — a spike means abuse. |
| Email bombardment | Rate-limit any endpoint that sends email to a user-controlled address (sign-up, reset, magic link). An attacker can enumerate emails and spam victims otherwise. |
| Account lockout | After ~10 failures, require CAPTCHA or a cool-off (15 min). **Do not** permanently lock — that's a DoS vector. That includes by accident: the statement that reaches the cap sets `lockedUntil` itself, and the first attempt after it expires restarts the count at 1. A bare `WHERE failures < 10` never matches again once the count gets there. Notify the user by email. |
| Credential stuffing | Detect patterns: many distinct accounts from one IP/ASN, same password hash across attempts, velocity spikes. Trigger CAPTCHA / 2FA step-up. Cross-check against HIBP Pwned Passwords at sign-in when feasible. |
| CAPTCHA placement | Add CAPTCHA on the 2nd+ failure, not the 1st (UX). Use invisible/v3 for legit users; visible for suspected bots. Never rely on CAPTCHA as the only defense. |
| Distributed store | Use Redis / DB-backed counters, not in-memory — each server instance otherwise has its own counter. Set a ceiling on memory growth. |
| Atomic check-and-increment | The limiter bumps the counter and reads the result in **one** operation (`INCR` + `EXPIRE` on creation via a Lua script, an upsert with `RETURNING`, an in-process critical section when there is only one instance) and decides on the returned value. A `get` → compare → `set(count + 1)` limiter lets a burst of concurrent requests all read the same stale count and all pass — it fails against exactly the flood it exists for (better-auth 1.7 dropped support for `get`/`set`-shaped rate-limit stores for this reason). Set the TTL only when the key is created; refreshing it on every hit means a window under sustained attack never closes. |
| Counter value is really a number | SQL drivers hand back text columns and often `bigint` as strings (node-postgres does). A limiter that treats a non-integer as a broken store then **fails open on every request**, while in-memory tests keep passing; convert in the adapter, log a non-numeric count as an error, and test the configured backend: request `max + 1` gets the 429. MySQL has no `RETURNING`: wrap the value in `LAST_INSERT_ID(…)` on **both** the insert and the conflict branch and read it from that statement's own result, never from a second query through a pool. With only the conflict branch wrapped, the first hit on a new key reads 0 or another key's count (recipe in `create-auth/references/features/kv-cache.md`; the same slip with row ids returned another request's record, better-auth GHSA-48c2-w96j-mv3m). |
| Key choice | Rate-limit keys should include the **authenticated user ID** once known, not just IP. Hash IPs if you store them for limiter buckets (privacy). Never put a raw session token or code in a key — `rl:sign-out:{sha256(token)}` — because keys show up in slow logs, `MONITOR` output and error messages. |
| Endpoint-specific limits | Different limits per endpoint: sign-in tighter than sign-up, MFA verification tight, read endpoints looser. |

### Implementation Notes

- For IP extraction behind proxies, name the trusted source in config — never read `req.headers['x-forwarded-for']` unqualified, and never take `xff.split(',')[0]`. An *appending* proxy leaves the leftmost token exactly as the client sent it, so it is forgeable even behind a load balancer you own, and a caller can rotate it for a fresh bucket on every request. Trust either a single-valued header your proxy **overwrites** (`X-Real-IP`, `CF-Connecting-IP`), or walk the chain right-to-left past your own proxy IPs/CIDRs and take the first untrusted hop; with neither configured, key on the socket peer address — over-broad but unforgeable. Either way this only holds if the origin is unreachable except through those proxies. No address at all is a deployment error to warn about at startup, not a reason to skip the limiter or read a raw forwarded header: IP-only limits then share one bucket with its own site-wide ceiling (at the per-IP number, one caller blocks sign-up for everyone).
- When using sliding-window or token-bucket algorithms, document the window and burst. Don't silently change them — it affects support triage.
- The same atomic-increment rule applies to every counter that gates anything — OTP attempts, 2FA `failedVerificationCount`, lockout counters — whether it lives on a database row (`SET attempts = attempts + 1 … RETURNING attempts`) or in the KV store. A counter column is `NOT NULL` with a **database-level** `DEFAULT 0` (an ORM-only default does not cover raw inserts or old rows): `NULL + 1` is `NULL`, so depending on the guard that row never locks or always refuses.
- **Fail open** on the limiter itself: if the counter store is down, allow the request and log loudly — blocking every sign-in is a worse outage than temporarily losing throttling. Fail **closed** on code-verification counters (OTP attempts, 2FA `failedVerificationCount`), where a lost count is a brute-force window.
- The counter write must be **awaited** before the response is sent. A floating promise (`store.set(...)` with no `await`) works under a long-lived Node process and silently drops on serverless/edge, where the instance is frozen at response time and the limit never increments. Audit for unawaited limiter, lockout-counter, and security-event writes on every auth path.

Refer to `skills/create-auth/references/features/rate-limiting.md` for full implementation details and code examples across languages.

### References

- [OWASP Blocking Brute Force Attacks](https://owasp.org/www-community/controls/Blocking_Brute_Force_Attacks)
- [OWASP Credential Stuffing Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html)
- [IETF RFC 6585 — 429 Too Many Requests](https://datatracker.ietf.org/doc/html/rfc6585#section-4)
- [Twilio — Defending against SMS pumping fraud](https://www.twilio.com/docs/verify/preventing-toll-fraud)
