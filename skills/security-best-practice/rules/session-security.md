---
title: Session Security
impact: HIGH
tags: token, cookie, session-fixation, expiry, httponly, host-prefix, partitioned, rotation, revocation
---

## Session Security

**Impact: HIGH**

Session tokens are bearer credentials — if an attacker obtains one, they have full access to the account. Weak generation, missing cookie flags, or improper lifecycle management are common attack vectors.

### Checklist

| Check | Requirement |
|-------|------------|
| Token generation | Cryptographically secure RNG (`crypto.randomBytes(32)`, `secrets.token_hex(32)`, `crypto/rand`). Never `Math.random()`, `rand()` or a time-based UUID (v1, v7). A v4 UUID from a CSPRNG holds 122 random bits: acceptable, not a finding; prefer 32 random bytes. |
| Token length | ≥ 120 bits of entropy. Prefer 256 bits (64 hex / 32 bytes). |
| Stored form | Store a **hash** of the session token server-side (SHA-256 is fine — tokens are already high-entropy). An attacker with a DB dump should not be able to reuse tokens. |
| Session expiry (absolute) | Hard max lifetime: 7–30 days for general apps, ≤ 12–24 h for sensitive apps. Enforce server-side — a JWT whose `exp` has passed must be rejected even if the cookie is presented. |
| Idle timeout | Expire after inactivity (e.g. 30 min for banking, 24 h for general). Sliding window is OK but capped by the absolute expiry. |
| Cookie flags | `HttpOnly` (always). `Secure` (always in prod, including localhost over HTTPS). `SameSite=Lax` minimum, `Strict` for privileged session cookies. Explicit `Path=/` and, if cross-subdomain is not needed, **no** `Domain` attribute. |
| Cookie prefixes (`__Host-` / `__Secure-`) | Use `__Host-session` for the session cookie. Enforces `Secure`, `Path=/`, and no `Domain` — blocks subdomain cookie-injection attacks. If the cookie must span subdomains (`Domain=.example.com` for app + api), `__Host-` is impossible because it forbids `Domain` — fall back to `__Secure-session` (still enforces `Secure`) and accept the subdomain-injection tradeoff consciously. Either way, read **only** the exact cookie name you set — never fall back to an unprefixed variant, or a stale/attacker-injected `session` cookie can shadow the real prefixed one. |
| `Partitioned` attribute (CHIPS) | Set `Partitioned` on cookies used in third-party / embedded contexts. Chrome now isolates cross-site cookies by default; without `Partitioned` the cookie is dropped in iframes. |
| Session invalidation on sign-out | Delete the session row / add the token to a revocation list, and let **the write decide the response**: only once the store confirmed the delete, clear the cookie (`Max-Age=0`), send `Clear-Site-Data` (values in `http-security-headers.md`) and report success. Zero rows is success (already gone). A store error is a 5xx that leaves the cookie in place, since clearing it destroys the only copy a retry could revoke. The same holds for revoke, ban and delete: a discarded result (`let _ =`, an empty `catch`) reports a stolen session dead while it still works (better-auth #12858). Credentials minted off the back of a session (OAuth access tokens issued to an integration at `/authorize`) record the issuing session's id and check it is still alive when verified, or "sign out everywhere" silently excludes them until their own TTL; the last leg of any flow started from a session (account-link callback, desktop/CLI handoff code) re-reads that session too. Credentials deliberately issued for unattended use (API keys, CI tokens) are *meant* to outlive the session; gate their creation on freshness instead (see the sudo-mode row). |
| Session fixation | Sign-in must **issue a new session ID** and invalidate any pre-auth session. Same for privilege changes (step-up, role change, impersonation end). |
| Session invalidation on password change | Changing the password, email or phone number, turning MFA on, off or resetting it, and removing a passkey or a linked account must revoke all other active sessions except the current one, in the same transaction as the change: a session opened before MFA existed never passed it, and one opened with a stolen passkey outlives its removal. What a signed-in browser could have prepared for later goes with them (see *Invalidate on state change* in `token-lifecycle.md`). Adding one more passkey does not need this. Offer a "sign out of all other devices" affordance. |
| Session invalidation on account termination | Deleting, banning, disabling, or deactivating a user must revoke **all** of that user's sessions in the same operation — including the current one, unlike the row above — and must clear every store the session validator reads, not just the one the delete statement happened to target. A session is a bearer credential that outlives the account row: flipping a `banned` / `deletedAt` flag that `GET /session` never joins against leaves the old cookie authenticating until it expires, and a cached copy survives a delete aimed only at the database. **Revoking is half of it**: the function that inserts sessions must refuse an inactive user, reading the status from the durable store under a row lock in the inserting transaction. A per-endpoint check is skipped by the next passwordless route or background job (better-auth #12100). A validator that joins the status on every request is the backstop: a missed revocation then dies on its next use. Say "account suspended" only after the credential was proven; before that it is the generic 401. |
| Coming back after a ban | A ban must hold for the person, not for one row. (1) If it only takes the role or plan away, the row reads like a sign-up that was never activated, and whatever activates those lifts the ban: an invitation, a trial, a payment webhook, a sync job, an import. Keep the reason in its own column, and send every write that opens an account through one function that asks for it. (2) If old rows hold addresses as they were typed, sign-in does not find `Ann@x.com` for `ann@x.com` and makes a second account that nobody banned. Check with `SELECT count(*) FROM users WHERE email <> lower(email)`. Until those rows are backfilled, ask for a ban on any account at the address, in any letter case. |
| One revocation helper | Route every multi-session revocation through one `revokeAllSessions(userId, { except })`; a per-call-site delete is how one path gets missed. Password/email/phone change, MFA on/off, removing a passkey or linked account, and "sign out other devices" pass the current session id; reset, account termination and admin force-logout pass no `except`, and the statement must then omit that condition: `id <> NULL` is never true, so a bound NULL deletes nothing and reports no error. Conversely some ORMs, Prisma by default, drop an `undefined` condition, so `deleteMany({ where: { token: undefined } })` signs out every user: throw when `userId` or the token is missing. The other rows that a new password must end (*Revoke everything that opens the account* in `token-lifecycle.md`) belong in one function too, called by reset, password change and ban: with a list in each handler, one of them forgets a row. |
| Revocation vs. in-flight sign-in | Deleting a user's sessions only kills the ones that already exist. A sign-in that checked the old password just before a reset committed inserts its session just after, and survives. **Sessions read from the database on every request:** verify the password first, then in one transaction lock the **user** row and re-read the credential (`FOR SHARE`; SQLite: `BEGIN IMMEDIATE`), require the hash you verified and an active user, and insert. The same goes for the other methods: a provider sign-in reads its linked account again, a passkey sign-in makes its counter update the check (`mfa-passkeys.md`), or one that was just removed still opens a session. Reset, password change and ban lock that same user row first and delete sessions *last*. Locking only the credential row covers password sign-in but misses a 2FA challenge or magic link in flight, which never reads it. The challenge, link or code must itself be consumed inside that transaction, after the lock: consumed earlier, it leaves the reset nothing to delete. The same holds for every other row that opens the account (trusted device, handoff or OAuth code, approved device code, change-email link, passkey, API key, linked account): insert it under that lock, after re-reading the session or credential it rests on. Read the session `FOR SHARE`, since revoking that one session takes no user lock and could otherwise answer "done" just before the new row appears. Re-read in a statement of its own: rows joined into the locking `SELECT` are looked up before the wait and come back stale. On PostgreSQL all of these run at READ COMMITTED, set in code: at REPEATABLE READ the reset's delete uses a snapshot from before it waited for the lock, and misses the new session without any error. **KV, cached or stateless sessions:** deleting a list of tokens is not enough, because a `sessions:{userId}` index is read-modify-write and concurrent sign-ins drop entries from it (better-auth GHSA-fvxx-76fc-893x). Stamp each session with a per-user `sessionEpoch` read together with the credential, raise it on every bulk revocation, and reject older stamps on read. With a stateless access token of ≤ 15 min the refresh is that read: check the epoch and the user's status there and accept the token's TTL as the revocation lag; endpoints that change credentials or privileges still read the store. A `revoked-before` timestamp works too if it never moves back, outlives the longest session you issue, and is compared with when the credential was read, not when the session was inserted. Re-stamp or replace a session you mean to keep. |
| Session freshness (sudo mode) | Record when the user last proved who they are (`authenticatedAt` on the session, `auth_time` in a JWT) and require it to be *recent* (e.g. ≤ 15 min, else re-prompt for password/MFA) before sensitive operations: password/email/phone change, passkey or MFA enroll/remove, linking or unlinking a provider, account deletion, creating an API key or widening one, approving a device code. Otherwise any stolen long-lived cookie can rotate the account's credentials into the attacker's hands. Enforce it server-side on every leg of those flows, not just in the UI. Revoking sessions needs only a live session: a prompt there slows the owner more than the thief. **Rotation is not authentication**: replacing a session (role change, MFA toggled, token refresh) copies `authenticatedAt` and the absolute expiry from the old row, and redeeming a handoff or device code copies `authenticatedAt` from the session that issued or approved it (a handoff, which asks for no fresh sign-in, the absolute expiry too). Only a request that verified an *already enrolled* credential sets it to now; a code from the factor being enrolled does not count. Freshness read from `createdAt` lets any endpoint that rotates the token turn a stolen old session into a fresh one (better-auth #12955). An OIDC provider also honours a client's `max_age` from it: an older login goes back through authentication. |
| Timestamps are instants | Store every session/token time as an absolute instant: `timestamptz` or equivalent, or, on engines without a zoned type, UTC throughout or epoch integers. Text misparses (the "login loop" better-auth 1.7 documented for text-typed session dates), and a zone-less column paired with zone-aware code throws or shifts every expiry by the UTC offset. Compute expiry as `now + duration`, never by editing local calendar fields (`setMinutes`): in the daylight-saving fall-back hour the value can be stored already expired (better-auth #12320). |
| API key is not a session | **If the app accepts API keys (or any second credential type) beside sessions:** the auth helper returns *how* the caller authenticated (`{ userId, via: 'session' \| 'api-key', sessionId?, scopes? }`), never a bare user or a fake session object. Routes are session-only by default and opt in to keys with the scope they need. These refuse a key (403) whatever its scopes: API-key management, passkey/2FA enrolment or removal, password/email/phone change, account linking, session list/revoke, consent approval, account deletion — otherwise a leaked read-only key mints itself an unscoped one, and revoking the leak achieves nothing. A key-authenticated request never creates, refreshes or returns a session or cookie: it would outlive the deleted key (better-auth #13182). |
| Refresh token rotation | If using refresh tokens, rotate on every use and detect **reuse** — if an old refresh token is replayed, revoke the entire family (indicates theft). The one sanctioned softening for native clients that genuinely race their own refreshes is a *replay-the-same-response* window of well under a minute: the consumed token, presented again by the same client for the same scopes/audience and the same sender-constraining key, gets the identical cached response back — never a second fresh pair; a mismatch inside the window is `invalid_grant` without family revocation, and a presentation after the window is still theft. |
| Sender-constrained tokens (DPoP) | Every token above is a *bearer*: whoever holds it can use it. Where public clients (desktop, CLI, mobile) hold long-lived tokens, consider DPoP (RFC 9449), which binds the token to a client-held key so a copied token is useless without it. Accepting DPoP is all-or-nothing on the resource server: exactly one `DPoP` header, `typ: dpop+jwt`, an advertised asymmetric `alg`, signature by the header `jwk` (public material only), `htm`/`htu` against the method and your **configured** public URL plus path, query and fragment ignored (not a proxied `request.url`), fresh `iat` and an unseen `jti` in a **shared** replay store (or a server-issued `DPoP-Nonce` you then require), `ath` equal to the hash of the presented token, the token's `cnf.jkt` equal to the RFC 7638 thumbprint of the proof key — and a DPoP-bound token offered under the plain `Bearer` scheme is rejected, never accepted as a downgrade. A half implementation is worse than none. |
| JWT verification | `alg` must be validated on the server — never trust the header. Disable `alg: none`. Prefer EdDSA or RS256/ES256 over HS256 when verifiers are separate from the issuer. Validate `iss`, `aud`, `exp`, `nbf`, `iat`. A single static key with a hard-coded allow-list is enough. **With several keys the algorithm belongs to the key**: store `alg` next to each `kid`, resolve the key by `kid` from your own key set, and allow only that key's `alg` — never one global setting, which only picks the algorithm of the *next* key. Otherwise switching RS256 to EdDSA breaks every token the retained RSA key signed, or tempts you to widen the allow-list (better-auth #11925 for the header, #13094 and #13492 for keys that followed the global setting). Legacy rows without `alg`: derive it from the curve; RSA means RS256 unless you know the key signed PS256. |
| JWT keys at startup | Check at boot that each key matches its own `alg` (an EC key marked `RS256`, a signing key with no private material) — fail the boot, not the first token. |
| Custom claims | When application code can add claims to a token you mint, the protocol claims (at least `iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti`, `nonce`, `sid`, `cnf`, `auth_time`, `acr`, `amr`, `azp`, `at_hash`, `c_hash`) are the server's: strip them from the hook's output with a warning rather than letting a "custom claim" rewrite the audience or lifetime you just computed. |
| JWT ≠ revocation | JWTs are immutable until `exp`. If you need instant revocation (logout, compromise), keep a server-side allow/deny list or use short-lived access tokens (≤ 15 min) + refresh tokens. |
| Cached session snapshots | Caching a session to skip the store read — signed cookie payload, Redis/KV mirror, in-process map — buys a revocation lag equal to the cache TTL: a session signed out, a user banned, or a role demoted keeps passing until it expires, even with a durable store beside the cache. Make the store read the **default** and the cached read an explicit opt-in for low-consequence reads, so a newly added endpoint is safe by omission. Anything that changes state, elevates privilege, touches credentials, or is an administrative action (admin/impersonation gates, permission checks, account deletion, API-key management) must re-read the durable store. |
| Snapshot validity | Verify the snapshot's embedded expiry, not just its signature. **Bind it to the session it caches**: put the session id (or a hash of the session token) inside the signed payload and ignore the snapshot when the session cookie beside it is missing or different, or a stale blob keeps reading as signed in after that session was rotated or revoked (better-auth 1.7 tied its cookie cache to the `session_token` cookie for this reason). Never hand the store a computed TTL of `0`: some read it as "no expiry" and keep the entry forever, so `ttl <= 0` means delete (better-auth #12323, #12931). If any other service verifies these snapshots, sign them with an asymmetric key published at your JWKS — a shared HMAC secret makes every verifier a session forger. |
| Snapshot purge | Drop the cached entry in the same operation that revokes a session, changes a password, bans a user, or changes a role. If that operation runs inside a database transaction, purge *after* it commits, and never **write** a snapshot from inside a transaction that may still roll back (it publishes a state the database never held). A failed purge fails the request. |
| JWT signing keys (JWKS ops) | If you issue JWTs: put a `kid` in every token header and publish verification keys at a JWKS endpoint; rotate signing keys periodically, keeping retired public keys published until the last token they signed has expired; store private keys encrypted at rest (KMS / sealed secret), never in the repo or plain env dumps. Provision the keypair out of band — a migration, a startup step, or an explicit rotation command — so the request path only ever reads it: minting on first use puts key generation inside a user-facing request and lets concurrent cold starts each create their own key. When *verifying* tokens from multiple issuers, cache JWKS per issuer with a TTL — a shared cache cross-contaminates keys between issuers. |
| Token storage (client) | Prefer `HttpOnly` cookies. If SPA + Authorization header is required, keep access tokens in memory only (not `localStorage`/`sessionStorage` — XSS readable). Use a silent refresh via HttpOnly cookie. |
| Concurrent session limit | Consider capping active sessions per user. Surface a "signed-in devices" UI so users can revoke individually — capture `ipAddress` and `userAgent` (nullable columns) at session creation to power it. |
| Device/IP binding (optional) | For high-sensitivity apps, bind the session to a coarse device fingerprint or ASN. Don't bind to exact IP — mobile users' IPs change mid-session. |

### Incorrect

```typescript
// BAD: predictable token
const token = Date.now().toString(36) + Math.random().toString(36);
```

```typescript
// BAD: cookie missing security flags, no prefix, stored raw
res.setHeader('Set-Cookie', `session=${token}`);
await db.session.create({ data: { token, userId } }); // raw token in DB
```

```typescript
// BAD: JWT with no revocation path and no alg check
const payload = jwt.decode(req.headers.authorization.slice(7)); // no verify!
```

### Correct

```typescript
// GOOD: crypto-random token, hashed before storage
import crypto from 'crypto';
const token = crypto.randomBytes(32).toString('hex');
const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
await db.session.create({ data: { tokenHash, userId, expiresAt } });

res.setHeader('Set-Cookie',
  `__Host-session=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${7 * 24 * 60 * 60}`
);
```

```typescript
// GOOD: JWT verified with explicit algorithm allow-list
const decoded = jwt.verify(token, publicKey, {
  algorithms: ['ES256'], // this key's own alg, never the header's — prevents alg confusion
  issuer: 'https://auth.example.com',
  audience: 'api.example.com',
});
```

```typescript
// GOOD: new session ID on sign-in, and a reset that commits meanwhile wins
async function signIn(req, email, password) {
  const user = await verifyPassword(email, password); // null if unknown, wrong or unverified; slow, so outside the transaction
  if (!user) throw new HttpError(401, 'Invalid email or password');
  const result = await db.$transaction(async (tx) => {
    const [row] = await tx.$queryRaw`SELECT password_hash FROM users WHERE id = ${user.id} FOR SHARE`;
    if (row?.password_hash !== user.passwordHash) return null; // changed since we checked it
    return completeSignIn(user.id, 'password', tx); // refuses banned users, runs the 2FA gate, mints a new ID
  });
  if (!result) throw new HttpError(401, 'Invalid email or password');
  await invalidateSessionOn(req); // kill the pre-auth session this browser arrived with
  return result;
}

// GOOD: revoke siblings on password change — user row first, one transaction.
// verifiedHash is the stored hash that the current password was just checked against.
async function changePassword(userId, verifiedHash, newPassword, currentSessionId) {
  if (!userId || !verifiedHash || !currentSessionId) throw new Error('missing argument');
  const passwordHash = await hashPassword(newPassword);
  await db.$transaction(async (tx) => {
    await tx.$queryRaw`SELECT 1 FROM users WHERE id = ${userId} FOR NO KEY UPDATE`;
    // A reset that committed meanwhile has ended this session and replaced the hash: it wins
    const [session] = await tx.$queryRaw`SELECT id FROM sessions
      WHERE id = ${currentSessionId} AND user_id = ${userId} AND expires_at > now() FOR SHARE`;
    if (!session) throw new HttpError(401, 'Sign in again');
    const changed = await tx.user.updateMany({
      where: { id: userId, passwordHash: verifiedHash }, data: { passwordHash },
    });
    if (changed.count !== 1) throw new HttpError(401, 'Sign in again');
    await tx.resetToken.deleteMany({ where: { userId } }); // an unused reset link would undo the change
    // …plus everything else a reset ends (token-lifecycle.md), and last the other sessions
    await tx.session.deleteMany({ where: { userId, id: { not: currentSessionId } } });
  });
}
```

### References

- [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- [MDN — Cookie prefixes (`__Host-`, `__Secure-`)](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Cookies#cookie_prefixes)
- [CHIPS — Cookies Having Independent Partitioned State](https://developers.google.com/privacy-sandbox/cookies/chips)
- [OAuth 2.0 Refresh Token Rotation — RFC 6749 §10.4 + RFC 9700 §4.14](https://datatracker.ietf.org/doc/html/rfc9700)
- [RFC 8725 — JSON Web Token Best Current Practices](https://datatracker.ietf.org/doc/html/rfc8725)
- [RFC 9449 — OAuth 2.0 Demonstrating Proof of Possession (DPoP)](https://datatracker.ietf.org/doc/html/rfc9449)
