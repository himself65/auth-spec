# Multi-Session

Allow multiple concurrent sessions per user with session listing and selective revocation.

## Schema Additions

None — the core **Session** table already includes nullable `userAgent` and `ipAddress` columns, captured when `completeSignIn` inserts the session. They are what lets users identify their sessions (e.g., "Chrome on macOS"). If this project scaffolded its core auth before those columns existed, add them now as nullable strings and start populating them there.

## Endpoints

All three are session-only: an API key is refused with 403 (`references/features/api-key.md`).

**GET /api/auth/sessions**
- Requires valid session (Bearer token)
- Return all active (non-expired) sessions for the current user; with Two-Factor installed only those with `twoFactorVerified = true`, since a pending challenge is not a signed-in device (the delete-all below still removes it)
- Each session includes: `{ id, createdAt, expiresAt, userAgent, ipAddress, current }`
- `current: true` for the session matching the request token
- Do NOT return session tokens — only metadata

**DELETE /api/auth/sessions/:sessionId**
- Requires valid session (Bearer token)
- Delete the specified session if it belongs to the current user
- Return 404 if the session doesn't exist or doesn't belong to the user
- This ends one browser. A handoff or device code that session issued or approved dies with it, because redeeming re-reads the session (`references/pitfalls/nullable-owner-gate.md`). A change-email link it requested does not, so next to the button offer "sign out everywhere else" to someone who does not recognize the device
- Cannot delete the current session (use sign-out instead) — return 400
- Return 200 on success

**DELETE /api/auth/sessions**
- Requires valid session (Bearer token)
- Delete all sessions for the current user EXCEPT the current one, and what the other browsers left behind for later (Implementation Rules below)
- Return `{ revoked: {count} }` with the number of sessions deleted

## Implementation Rules

- Store `userAgent` (request header) and `ipAddress` on session creation. The address comes from the one configured `CLIENT_IP_HEADER`, else the socket — never the first `X-Forwarded-For` entry, which the client writes
- Never expose session tokens in the list endpoint — only IDs and metadata
- The "current" flag is determined by comparing session IDs, not tokens
- When deleting a single session, verify ownership (userId matches)
- The "delete all" endpoint preserves the current session for safety
- Session listing should only return non-expired sessions
- Order sessions by createdAt descending (most recent first)
- Implement "delete all" as one set-based delete keyed on userId and excluding the current session id (`DELETE FROM session WHERE user_id = $1 AND id <> $2`), not a loop over the listing results — a listing that comes back short (a bad row, pagination, a stale cache) would leave sessions alive while the response still reports `{ revoked: n }`. `$2` must never be NULL: `id <> NULL` is never true, so the statement deletes nothing and raises no error. To revoke every session run it without that condition; see `revokeAllSessions` in `skills/security-best-practice/rules/session-security.md`
- Run it in one transaction that locks the user row first and re-reads the calling session. Before the sessions, delete the rest of the shorter list, for requests that sign out the user's *other* browsers, under **What a new password ends** (`SKILL.md`, Implementation Rules). Without that list a thief redeems a device code approved earlier, or opens a change-email link, after the owner was told every other device is out. Without the lock, a sign-in under way on a trusted device stores its session just after the delete
- The write decides the response: take `n` from the statement's row count, and answer a store error with a 5xx, never `{ revoked: 0 }` or a swallowed 200 — telling a user a stolen session is dead while it still works is worse than an error
- If sessions are also cached or mirrored outside the session table, revoke from every store and report success only once all of them succeeded — a failed read of one store must not skip the delete against the other. If a KV store is read *without* the session table, deleting the listed tokens is not enough: use the revoke-all rule in `references/features/kv-cache.md`

## Best Practices (Industry Consensus)

- **Store device fingerprint (userAgent + IP) for identification.** GitHub and Google both display browser name, OS, and approximate location derived from IP so users can recognize their own sessions and spot unauthorized access.
- **Never expose session tokens in the list endpoint — only metadata.** Return id, createdAt, expiresAt, userAgent, ipAddress, and a `current` boolean. Leaking tokens in API responses is a common vulnerability (OWASP Session Management Cheat Sheet).
- **Session list should be paginated** for users with many devices or long-lived sessions. Default page size of 20-50 is typical; return a total count.
- **"Current" detection uses session ID comparison, not the raw token.** Match the session ID associated with the request's bearer token, never compare tokens directly in application logic.
- **Revoke-all should keep the current session** as a safety net so the user does not lock themselves out. Both GitHub and Google follow this pattern. Return the count of revoked sessions.
- **Consider session anomaly detection.** Flag sessions where the IP or userAgent changes dramatically mid-session (possible token theft). Google prompts re-authentication in such cases.
- **Set absolute and idle timeouts.** OWASP recommends both: an absolute max lifetime (e.g., 30 days) and an idle timeout (e.g., 24 hours of inactivity) to limit exposure of stolen tokens.
