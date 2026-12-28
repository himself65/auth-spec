# Two-Factor Authentication (2FA)

TOTP-based second factor with backup codes.

## Schema Additions

**TwoFactor**
| Field        | Type     | Constraints                   |
|--------------|----------|-------------------------------|
| id           | string   | primary key                   |
| userId       | string   | foreign key -> User, unique, not null |
| secret       | string   | not null (encrypted TOTP secret) |
| backupCodes  | string   | not null (JSON array of hashed codes, stored as text or `jsonb`: PostgreSQL's `json` type has no `=`) |
| enabled      | boolean  | not null, default false       |
| lastUsedStep | bigint   | nullable (highest TOTP time step already accepted; null again when the secret is replaced) |
| failedVerificationCount | int | not null, default 0 (attempts since the last success, any factor) |
| lockedUntil  | datetime | nullable (verification cooldown; null = not locked) |
| createdAt    | datetime | default now                   |
| updatedAt    | datetime | auto-update                   |

**TrustedDevice** (only if you offer "trust this device"; otherwise leave `trustDevice` out of the body schema rather than accepting and ignoring it)
| Field     | Type     | Constraints                   |
|-----------|----------|-------------------------------|
| id        | string   | primary key                   |
| userId    | string   | foreign key -> User, not null |
| tokenHash | string   | unique, not null (SHA-256 of a 32-byte random token) |
| expiresAt | datetime | not null (at most 30 days)    |
| userAgent | string   | nullable                      |
| createdAt | datetime | default now                   |

Add to **Session** table:
| Field              | Type    | Constraints    |
|--------------------|---------|----------------|
| twoFactorVerified  | boolean | not null, **no default** (a `true` default would turn a forgotten field into a 2FA bypass). Means "no second factor is outstanding": `true` on every full session, users without 2FA included; `false` only on a challenge row |
| twoFactorAttempts  | int     | not null, default 0 |

`twoFactorAttempts` counts attempts against one challenge row and is never read on a full session. Both counters are `NOT NULL` with a database-level default, not only an ORM one: `NULL + 1` is `NULL`, so a NULL counter either never locks or always refuses. When adding one to a table that has rows, backfill 0 first. Add `twoFactorVerified` as nullable, set existing rows to `true`, then set `NOT NULL`.

## Endpoints

**POST /api/auth/two-factor/enable**
- Requires a session (an API key gets 403), **a proven primary identifier** (`emailVerified` for an email account, `phoneVerified` for a phone-only one) **and recent authentication**: the session's `authenticatedAt` is at most 15 minutes old, or the user has just completed a step-up. The identifier says the account is real, not that the caller owns it; without the second check a stolen session enrols the thief's authenticator
- If the user's TwoFactor row is already `enabled`: return 409 — never overwrite it. `userId` is unique, so the natural upsert would replace the active secret and every backup code: a stolen session swaps in the attacker's authenticator, and an honest double-click locks the owner out of the one in their app (better-auth fixed this in 1.7.3, #11037). Re-enrolment goes through `/disable` first. A not-yet-enabled row may be replaced — nothing depends on it yet — but in one conditional write (`ON CONFLICT (user_id) DO UPDATE SET secret = …, backup_codes = …, last_used_step = NULL WHERE two_factor.enabled = false`; no row changed means 409) so it cannot land after a concurrent `/verify` enabled it
- Generate TOTP secret (base32 encoded, 20 bytes)
- Generate 10 backup codes (13 crypto-random base32 characters each, about 65 bits, shown grouped: `xxxx-xxxx-xxxxx`; strip separators and case before comparing)
- Store secret and hashed backup codes (not yet enabled)
- Return `{ secret, uri, backupCodes, qrCode? }`
  - `uri` is the otpauth:// URI for QR code scanning
  - `backupCodes` are shown ONCE — not retrievable later

**POST /api/auth/two-factor/verify**
- Same three gates as `/enable` — this is the leg that sets `enabled = true`
- Body: `{ code }` (6-digit TOTP code)
- Verify TOTP code against stored secret (allow ±1 time step window)
- If valid: enable and spend the code's step `s` in one write that names the secret you checked — `UPDATE two_factor SET enabled = true, last_used_step = $s WHERE user_id = $1 AND secret = $2 AND enabled = false AND (last_used_step IS NULL OR last_used_step < $s)` — in one transaction that first locks the user row and re-reads the calling session (gone means a password reset ended it: refuse), and that also signs out the user's other browsers, which were opened without the factor (the shorter list under **What a new password ends** in `SKILL.md`, Implementation Rules; the current session stays). Then return 200 and email the user. No row changed: the enrolment was replaced or already completed, return 409
- Do not bump `authenticatedAt` here: a code from the factor being enrolled says nothing about who is enrolling it
- If invalid: return 401

**POST /api/auth/two-factor/disable**
- Requires a session (an API key gets 403)
- Body: `{ code }` — a current TOTP code or an unused backup code, so an owner who lost the device can still re-enrol. This is the step-up
- Throttle per user with the limiter's atomic increment *before* comparing, spend the code as in `/challenge`, then in one transaction lock the user row, re-read the calling session (gone: refuse), delete the TwoFactor record, and sign out the user's other browsers (the shorter list under **What a new password ends** in `SKILL.md`, Implementation Rules). Codes and links count too: with the factor gone, a device code approved earlier would redeem to a full session. Then email the user
- Return 200

**POST /api/auth/two-factor/challenge**
- Called during sign-in when 2FA is enabled
- Body: `{ code, trustDevice? }` plus the challenge token from initial sign-in
- **Reserve the attempt before looking at the code**, in two single statements that each commit before the comparison (inside the later transaction, a rollback would refund the guess). First the challenge: `UPDATE session SET two_factor_attempts = two_factor_attempts + 1 WHERE id = $1 AND two_factor_verified = false AND expires_at > now() AND two_factor_attempts < 5 RETURNING user_id`. No row: spent or expired, so delete it and return 401, forcing a fresh sign-in. Then the account:
  ```sql
  UPDATE two_factor SET
    failed_verification_count = CASE WHEN locked_until <= now() THEN 1 ELSE failed_verification_count + 1 END,
    locked_until = CASE WHEN locked_until IS NULL AND failed_verification_count + 1 >= 10
                        THEN now() + interval '15 minutes' END
  WHERE user_id = $1 AND enabled AND (locked_until IS NULL OR locked_until <= now())
  RETURNING secret, backup_codes;
  ```
  No row: do not compare, read the row. `locked_until` in the future means the account is cooling off, so return 429 with `Retry-After` computed from it. Row gone or not enabled means 2FA was removed meanwhile: delete the challenge and return 401, so the user signs in afresh. The attempt that reaches the cap sets the lock in the same statement, so a crash cannot leave the account capped with no expiry, and an elapsed lock restarts the count at 1; guarding on `count < 10` alone would lock the account for good after its first cool-off. (MySQL has no `RETURNING`: check the affected-row count, then read the row. It also applies assignments left to right, so there the second `CASE` sees the count already incremented and tests `failed_verification_count >= 10` alone.)
- Incrementing after a failed compare counts every guess and stops none: a parallel burst is compared before the first increment lands
- Verify TOTP code OR backup code. If invalid: return 401; the attempt is already spent. If the verifier itself errors: return 500 and give both attempts back with atomic decrements (clearing `locked_until`, which this attempt may have set)
- If valid, finish in **one transaction**, rolling back unless every write changes exactly one row:
  1. **Lock the user row** (`SELECT … FOR SHARE`) and refuse an inactive account. Password reset, password change and ban lock this row before they delete sessions. If you lock it any later, a concurrent reset misses the session inserted here, and a ban can deadlock with this transaction
  2. Spend the code: claim the TOTP step or remove the backup code (see Implementation Rules)
  3. **Consume the challenge** — `DELETE FROM session WHERE id = $1 AND two_factor_verified = false AND expires_at > now()` — so concurrent verifies mint at most one session (`references/pitfalls/single-use-token-race.md`)
  4. Set `failedVerificationCount` to 0 and `lockedUntil` to NULL
  5. Mint through the internal tail of `completeSignIn` (step 1 was its account check): insert a **new** full Session with `twoFactorVerified = true` and `authenticatedAt = now`
  6. If `trustDevice` was set, insert the TrustedDevice row here, not after the commit. A password reset that commits in between deletes the user's trusted devices before this one exists, and it would skip the second factor for 30 days after the reset
- Return the new token + user, and only now run the side effects of a sign-in. If `trustDevice` was set, set its cookie as well

## Sign-In Flow Changes

**The gate lives in the session-minting function, not in the password handler.** Every path that proves a primary identity (password, username, magic link, email or SMS code, passkey, OAuth callback) ends in one `completeSignIn(userId, method)`, after any credential strip — otherwise a TwoFactor row planted on an unclaimed address would lock out its real owner. A handler that inserts its own Session row turns 2FA into password-only 2FA: whoever holds the mailbox or the SIM skips the second factor. (better-auth gates only its password-type sign-ins by default and documents the rest as not gated; this spec gates them all.) A user with no `enabled` TwoFactor row gets a full session (`twoFactorVerified = true`). When it is `enabled`:

1. The method already satisfies 2FA, or a live trusted-device row matches: mint a full session (`twoFactorVerified = true`)
2. Otherwise insert a **short-lived challenge session** (`twoFactorVerified = false`, expiry ≤ 5 minutes — not the normal session TTL) and return `{ twoFactorRequired: true, token }`; that token is good for `/two-factor/challenge` only
3. On success the challenge session is **replaced** by a full session with a new token — never upgrade the challenge token in place (rotate on the privilege boundary)

Every endpoint except `/two-factor/challenge` must reject sessions where `twoFactorVerified = false`, and an expired challenge session must fail closed — it can never complete sign-in.

**What satisfies 2FA by itself:** a passkey assertion, and only because UV was required *and* checked (`references/features/passkey.md`). A federated IdP that did its own MFA counts only through an explicit per-provider setting, off by default. A channel is never the second factor for itself: if you add emailed or SMS second-factor codes, record the first method on the challenge row and refuse the same channel.

**Nothing that means "this user is signed in" happens while the challenge is pending**: no guest-account merge, no handoff or authorization code, no trusted-device cookie, no "new sign-in" email. better-auth minted a desktop sign-in code from the pre-challenge session, and it was redeemable without the second factor (GHSA-9p5w-h4pr-fcrc). A correct first factor followed by a failed second one is still worth its own security alert.

### Trusted devices

- The raw token lives only in its own `HttpOnly; Secure; SameSite=Lax` cookie. Never use a boolean or a self-contained signed cookie: nothing could revoke it
- Check it in `completeSignIn`, after the primary factor, with one write that also rotates it: `UPDATE trusted_device SET token_hash = $new WHERE token_hash = $old AND user_id = $userId AND expires_at > now() RETURNING expires_at`. The user id comes from the proven sign-in, never from the cookie, or one user's trusted browser skips 2FA for another. Keep the original `expiresAt`, so trust ends 30 days after the last real second factor instead of renewing itself forever
- Trust skips the sign-in challenge only, never a step-up
- `revokeAccess` and `signOutOthers` (**What a new password ends** in `SKILL.md`, Implementation Rules) delete **all** the user's rows, so every request that calls one of them does

## Implementation Rules

- Use a TOTP library (e.g., `otpauth`/`otplib` for JS, `pyotp` for Python, `pquerna/otp` for Go)
- TOTP parameters: SHA-1, 6 digits, 30-second period (RFC 6238 defaults)
- Allow ±1 time step window to account for clock drift
- Encrypt the TOTP secret at rest (use the app's encryption key)
- Backup codes: generate 10, hash with bcrypt before storing, each is single-use
- **A TOTP code verifies once** (RFC 6238 §5.2). Find the step in the window the code matches — the highest, if several do — and claim it: `UPDATE two_factor SET last_used_step = $s WHERE user_id = $1 AND (last_used_step IS NULL OR last_used_step < $s)`. No row changed is a replay, answered exactly like a wrong code. Do this on every endpoint that accepts a TOTP code, never as read-compare-update. The enrolment code is spent too, so tell users to wait for the next one
- When a backup code is consumed, remove just that entry and leave the rest byte-for-byte untouched — never re-hash or re-encode the remaining codes. Rewriting the list is a read-modify-write, so guard it with the value you read: `UPDATE two_factor SET backup_codes = $new WHERE user_id = $1 AND backup_codes = $old`. Without the guard two sign-ins at once spend one code twice, or the later write restores a code the earlier one used. No row changed means the list moved: re-read and compare once more. Code gone → it was already used, treat it as wrong; still there → retry the write; a second conflict → 409 and give the attempts back. A `BackupCode` table (one row per code, `DELETE … WHERE id = $1`, row count checked) avoids all of this
- Never expose the TOTP secret after initial setup
- The enable flow is: generate → user scans QR → user enters code to verify → enabled
- Gate the sign-in 2FA requirement on `enabled = true` — never on the mere existence of a TwoFactor row. An abandoned enrollment (secret stored, never verified) must not lock the user out
- Gate enrollment on a proven primary identifier as well as on recent authentication. Where sign-up signs the user in at once, whoever registers an identifier its owner has not yet claimed has a session that is both authentic and fresh; 2FA enabled from it would make every later sign-in path demand a factor only the planter holds
- Pending challenges are Session rows, so the "delete every session" of a password reset or a ban ends them too

## Best Practices (Industry Consensus)

Derived from RFC 6238, RFC 4226, NIST SP 800-63B, and observed implementations
at GitHub and Bitwarden.

### TOTP Defaults (RFC 6238)

- **Algorithm**: HMAC-SHA-1 — the universal default; SHA-256/SHA-512 are allowed
  by the spec but not supported by all authenticator apps.
- **Digits**: 6.
- **Period**: 30 seconds.
- **Time window**: Accept ±1 step (i.e., current, previous, and next period) to
  tolerate clock drift and entry delay. GitHub, Bitwarden, and most services use
  this same tolerance.

### Shared Secret

- **Minimum length**: 128 bits (16 bytes) per RFC 4226; **recommended** 160 bits
  (20 bytes). Use 20 bytes.
- **Encoding**: Base32 (standard for `otpauth://` URIs and QR codes).
- **Storage**: Encrypt at rest with an application-level key. NIST SP 800-63B
  requires symmetric keys to be "strongly protected against compromise."
- Never expose the secret after the initial setup flow.

### Backup / Recovery Codes

- Generate **8–16 single-use codes** at enable time.
  - GitHub provides 16 codes in `xxxxx-xxxxx` alphanumeric format.
  - Many services use 8 characters (about 41 bits); this spec asks for at least 64 bits,
    so that a leaked table of hashes cannot be searched offline.
- Hash each code (bcrypt or similar) before storing; show plaintext only once.
- Consuming a code removes it permanently.
- Provide a "regenerate codes" action that invalidates all previous codes.

### Recovery When 2FA Device Is Lost

- Primary path: backup codes (all major services).
- Optional additional paths: verified email with identity confirmation,
  pre-registered SSH keys or passkeys (GitHub), or account recovery request with
  manual review. Choose based on your threat model.

### Rate Limiting

- NIST SP 800-63B requires rate limiting on OTP verification, especially when
  the code is fewer than 64 bits (6-digit TOTP = ~20 bits).
- The **per-challenge** cap (`twoFactorAttempts`, 5) bounds a burst against one
  live challenge and nothing more: the challenge is attacker-recreatable, so
  discarding it and signing in again buys a fresh budget. A per-challenge cap is
  not a rate limit.
- The bound that actually holds is **account-scoped** — `failedVerificationCount`
  / `lockedUntil` on the TwoFactor row, using the standard account-lockout
  default (10 attempts → 15-minute cool-off, 429 + `Retry-After`). It must be
  **shared across every second factor** — TOTP, backup codes, and any
  emailed/SMS second-factor code you add — or an attacker alternates factors to
  multiply the budget.
- Enforce the account lock on the unauthenticated sign-in path only.
  Re-verification from an already-valid session (step-up, disable, factor removal)
  keeps a looser limit: whoever is guessing there already holds a session, so the
  lock buys nothing and is pure self-DoS.
