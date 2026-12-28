# API Keys

Generate and manage API keys for programmatic access.

## Schema Additions

**ApiKey**
| Field | Type | Constraints |
|-----------|----------|------------------------------------|
| id | string | primary key |
| userId | string | foreign key -> User, not null |
| name | string | not null |
| keyHash | string | unique, not null (SHA-256 of key) |
| prefix | string | not null (the public lookup prefix — `fd_` + 8 random chars, see Key Format) |
| scopes | string | nullable (JSON array of scopes) |
| enabled | boolean | default true |
| expiresAt | datetime | nullable |
| lastUsedAt| datetime | nullable |
| createdAt | datetime | default now |
| updatedAt | datetime | auto-update |

## Key Format

API keys follow the format: `{prefix}_{secret}`

- Prefix: a short identifier (e.g. `fd`, `sk`, `pk`) followed by underscore and 8 random chars for lookup
- Secret: 32 bytes crypto-random, base62 encoded
- Full key example: `fd_x7K9mP2v_L5nQ8wR3tY6uI1oP4sD7fG`
- The full key is shown ONCE at creation — only the hash is stored

## Shared Utilities

The hash function and key generation logic should be extracted into a shared utility module. Both the key management endpoints and the authentication middleware need to hash keys — duplicating this logic leads to drift. Extract into a single module (e.g. `api-key-utils`) that exports:

- `hashApiKey(key)` — SHA-256 hash
- `generateApiKey()` — returns `{ fullKey, prefix }`
- Constants: `API_KEY_PREFIX`, `MAX_KEYS_PER_USER`

## Endpoints

Every route below manages credentials, so it accepts only a principal with `via === 'session'`. A key arrives in the same `Authorization: Bearer` header a session token does; "some user is authenticated" is not the check.

**POST /api/auth/api-keys**

- Requires a session (API key: 403), **a proven primary identifier** — `emailVerified` for an email account, `phoneVerified` for a phone-only one — **and recent authentication**: the session's `authenticatedAt` is at most 15 minutes old, or the user completes a step-up first
- Body: `{ name, scopes?, expiresAt? }`
- Generate the key. Then store it as **Whatever opens the account is stored under that same lock** in `SKILL.md` says: in one transaction lock the user row (`FOR NO KEY UPDATE`, because of the cap below), re-read the calling session `FOR SHARE`, refuse if it is gone (401), count the user's active keys (at most 25, see Implementation Rules), and store the SHA-256 hash + prefix. A password reset leaves keys working and mails the owner a list of them; a key stored just after the reset is on no list, and the thief keeps it unnoticed
- Return `{ id, name, key, prefix, scopes, expiresAt, createdAt }`
- `key` is the full plaintext key — shown only at creation

**GET /api/auth/api-keys**

- Requires a session (API key: 403)
- Return all API keys for the user (without key or hash)
- Each entry: `{ id, name, prefix, scopes, enabled, expiresAt, lastUsedAt, createdAt }`

**DELETE /api/auth/api-keys/:keyId**

- Requires a session (API key: 403)
- Delete the specified key if it belongs to the current user
- Return 200

**PATCH /api/auth/api-keys/:keyId** _(optional)_

- Requires a session (API key: 403)
- Body: `{ enabled?, name?, scopes?, expiresAt? }`
- Update the specified key. The `enabled` field allows disabling a key without deleting it (useful for incident response).
- Widening `scopes`, extending `expiresAt` or re-enabling a key hands out access, so those changes need the same proven identifier and recent authentication as creation; disabling, narrowing and renaming do not
- A request that sends `enabled: true`, `scopes` or `expiresAt` counts as widening unless the stored key shows that it gives nothing new (`null` in either of the last two means no limit, so it is the widest value). Decide that in the transaction that writes: lock the user row and re-read the calling session as for creation, then read the key row `FOR UPDATE`, compare, refuse a widening that lacks those two gates, and write only the columns the request names. Decided any earlier, a request that changed nothing when it was checked turns a key back on that the owner has disabled meanwhile
- Return updated key metadata

**POST /api/auth/api-keys/:keyId/rotate** _(optional, recommended)_

- Requires a session (API key: 403), with the same proven-identifier and recent-authentication gates as creation, and the same lock and second look at the session — rotation mints a new credential
- Mint a fresh secret for the same row: keep the lookup `prefix` (it is public, and it is what the middleware finds the row by), overwrite `keyHash`, keep `id`, `name`, `scopes`, `expiresAt`, and bump `updatedAt`. Return `{ id, name, key, prefix, ... }` with the new plaintext `key` — shown once, exactly like creation
- The old secret stops authenticating the moment the row is updated (no grace window by default; if a deploy needs overlap, keep a short-lived `previousKeyHash`/`previousKeyExpiresAt` pair on the row — same prefix, so the middleware compares against both until the expiry — and clear it after; never a permanent second key)
- Rotation exists so the response to a leaked key is not "delete it and re-create it by hand": the row's identity, scopes, and audit history survive, and the incident is one call. Record who rotated it and when (see below)

**API Key Authentication (middleware)**

- Check for `Authorization: Bearer {prefix}_...` header or `X-API-Key` header
- Extract prefix from the key
- Look up matching ApiKey records by prefix
- Hash the provided key with SHA-256 and compare to stored keyHash
- If valid, not expired, enabled, and the owning user is still active: return the principal `{ userId, via: 'api-key', scopes }`, update lastUsedAt
- If invalid, expired, disabled, or owned by an inactive user: return 401. Valid, but the route did not opt in to keys or the key lacks the route's scope: 403

## Implementation Rules

- Never store the plaintext API key — only store the SHA-256 hash
- The prefix is stored separately for efficient lookups (avoids hashing every request against all keys)
- Use SHA-256 (not bcrypt) for API key hashing — keys are high-entropy so brute force is not practical, and lookup speed matters
- Update `lastUsedAt` on each successful authentication. This is telemetry, not an access-control gate, so it is the one write that may be fire-and-forget to avoid latency — but on serverless/edge defer it through the platform's `waitUntil` (or equivalent), not a bare floating promise, or it is dropped when the instance freezes at response time. Never defer the checks that decide the 401.
- Scopes are optional — if present, they restrict what the key can access. A key with null scopes reaches every route that opted in to keys, and is still not a session
- A user should have a max of 25 active API keys. Count them in the transaction that creates a key, re-enables one or extends an expired one, in a statement after the user row is locked `FOR NO KEY UPDATE`; under `FOR SHARE` two requests count side by side and both pass
- Creating a key requires a proven primary identifier and recent authentication, not just a live session — an API key is a bearer credential that outlives the session that minted it and is untouched by password reset, so neither an account that has proven no identifier at all nor a thief holding an old stolen session may mint one
- **An API key is not a session.** The auth helper accepts either credential but returns which one was used: `{ userId, via: 'session' | 'api-key', sessionId?, scopes? } | null`, never a bare user. A route is session-only by default and accepts keys only by opting in with the scope it needs. These routes never accept a key, whatever its scopes: API-key create/list/update/rotate/delete, passkey and 2FA enrolment or removal, password/email/phone change, OAuth link/unlink, session list/revoke, device or OAuth consent approval, account deletion. Otherwise a leaked read-only key mints an unscoped one, and revoking the leak achieves nothing
- **Do not build a fake Session object for key requests**, because every `if (session)` check would accept it. A request authenticated by a key never creates, refreshes or returns a session or its cookie: that session would survive deleting the key (better-auth #13182)
- Extract hash/generation into a shared utility — do not duplicate across router and middleware
- Keep an audit trail for the credential lifecycle — who created, rotated, disabled, or deleted a key, and when (an `ApiKeyEvent` table or the app's audit log). New secrets leave the server only from the create and rotate responses; every other read path returns metadata and the prefix

## Best Practices (Industry Consensus)

- **Key format: `prefix_secret`** following Stripe's well-established pattern (`sk_live_...`, `sk_test_...`). The prefix encodes environment and key type, making keys visually identifiable and enabling secret-scanning tools (e.g., GitHub secret scanning) to detect leaked keys by pattern.
- **Use SHA-256 for hashing, not bcrypt.** API keys are high-entropy (256-bit random), so brute-force is not practical. SHA-256 provides O(1) lookup speed, while bcrypt's intentional slowness would create unacceptable latency on every API request. This is the approach used by Stripe, Laravel Sanctum, better-auth, and Supabase.
- **Prefix stored in plaintext for O(1) lookup.** On authentication, extract the prefix, query matching rows, then SHA-256 the full key and compare. This avoids hashing against every key in the database.
- **Alternative lookup: `{id}|{token}` format.** Laravel Sanctum embeds the key's database ID in the token (`{id}|{secret}`), enabling single-row lookup by PK before hash comparison. This is more efficient than prefix-based multi-row scan at scale. Consider this if key volume grows large.
- **Show the full key only once at creation.** After creation, only the prefix and metadata are retrievable. Stripe, GitHub, and all major providers follow this pattern. Prompt the user to copy it immediately.
- **Max 25 keys per user.** Prevents key sprawl and limits blast radius. Stripe and GitHub both impose per-user/per-org limits on active tokens.
- **Scopes for least-privilege access.** Each key should declare what it can access (e.g., `read:users`, `write:billing`). Reject requests outside the key's scopes with 403. Laravel Sanctum calls these "abilities" and enforces them via `tokenCan()`.
- **Track `lastUsedAt` for auditing.** Update on each successful authentication. Surface this in the key listing UI so users can identify and revoke unused keys. Stripe shows last-used timestamps in the dashboard.
- **Include an `enabled` field for soft revocation.** Both djangorestframework-api-key (`revoked` boolean) and better-auth (`enabled` boolean) support disabling keys without deleting them. This preserves audit trail and allows re-enabling if a key was disabled in error during incident response.
- **Include `updatedAt` for audit.** Track when key metadata was last modified. Most auth libraries include this field.
- **Avoid prefix collisions with common words.** Choose a prefix that won't be mistaken for profanity or common abbreviations. For example, prefer `fd_` over `fk_`. Stripe uses `sk_`/`pk_`/`rk_`; GitHub uses `ghp_`/`github_pat_`.
