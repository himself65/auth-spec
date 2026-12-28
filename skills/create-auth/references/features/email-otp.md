# Email OTP

Passwordless authentication via one-time codes sent to email.

## Schema Additions

**EmailVerificationCode**
| Field     | Type     | Constraints                        |
|-----------|----------|------------------------------------|
| id        | string   | primary key                        |
| userId    | string   | foreign key -> User, nullable (for sign-up flows) |
| email     | string   | **unique**, not null (stored in canonical form; unique on `(purpose, email)` if the table also serves other flows) |
| codeHash  | string   | not null (salted SHA-256 of the 6-digit code, stored as `salt:hash`) |
| attempts  | int      | not null, default 0 (attempts spent, right or wrong) |
| expiresAt | datetime | not null (default: 10 minutes)     |
| createdAt | datetime | default now                        |

## Endpoints

**POST /api/auth/email-otp/send**
- Body: `{ email }` (canonicalize through the shared helper — NFKC, trim, lowercase — before any lookup; see `references/pitfalls/email-case-normalization.md`)
- Generate a 6-digit numeric code (crypto-random)
- Store the salted SHA-256 hash of the code (never the raw code) with 10-minute expiry, through the upsert under Implementation Rules
- Send code via email (use the project's email service) in the background: a slow or failed send is logged and never changes the response
- Return 200 (always — do not reveal whether email exists)
- Rate limit: max 3 requests per email per 10 minutes

**POST /api/auth/email-otp/verify**
- Body: `{ email, code }` (canonicalize the email as in send)
- **Reserve the attempt in a write that commits on its own, then compare** (a rollback on the 401 path would refund the guess): `UPDATE email_verification_code SET attempts = attempts + 1 WHERE email = $1 AND attempts < 5 AND expires_at > now() RETURNING id, code_hash`. No row means exhausted, expired or never sent: return the generic 401 without looking at the code. Counting only after a mismatch lets a parallel burst compare thousands of guesses while the counter still reads 0
- Compare against the returned hash, constant-time. On a match the rest is one transaction that locks the user row, found by this address, before it touches the code, in the order given under **Signing in with a mailed link or a code** (`SKILL.md`, Implementation Rules); a code consumed in a write of its own lets the new session outlive a password reset
- **Consume the row atomically** — `DELETE … WHERE id = $1 AND code_hash = $2`, affected rows checked (`references/pitfalls/single-use-token-race.md`) — so concurrent verifies mint at most one session
- If consumed and no User exists for this email: create User + Account (providerId: "email-otp", accountId: the user's id, not the address, which can change hands) with `emailVerified = true`
- If consumed and a User already exists with `emailVerified = false` **and has proven no other identifier** (`phoneVerified` false): that row may have been planted by someone who never proved control of the address — claim and strip it (see `references/pitfalls/pre-account-hijack-strip.md`), then create Account (providerId: "email-otp"). If it already carries a verified phone it is an established account, not a plant: return the generic 401 and let the owner attach the address from an authenticated session
- If consumed and a User already exists with `emailVerified = true`: this is the proven owner — do not strip, leave every Account, Passkey and TwoFactor row intact; upsert this feature's Account on `(providerId, accountId)`
- Every branch that resolved a user finishes with `completeSignIn(userId, 'email-otp')`, in the same transaction, and returns what it returns: token + user, or a 2FA challenge when the user has 2FA enabled (`references/features/two-factor.md`). It also refuses a banned or disabled account. Never insert a Session here
- If invalid or expired: return 401 with generic error

## Implementation Rules

- Codes MUST be 6 digits, zero-padded (e.g., "003847")
- Generate with crypto-random, not Math.random
- Each code is single-use — consume with one conditional write (affected-rows check), never find-then-delete
- **One live code per target, enforced by the database.** Issue in one transaction that first locks the user row if there is one (otherwise the upsert, whose foreign key needs the user row, and a password reset, which deletes the code, can deadlock), with one upsert: `INSERT … ON CONFLICT (email) DO UPDATE SET id = EXCLUDED.id, code_hash = EXCLUDED.code_hash, attempts = 0, expires_at = EXCLUDED.expires_at, created_at = now()` (`ON DUPLICATE KEY UPDATE` on MySQL). Delete-then-insert leaves two rows when two sends overlap: one email carries a dead code, and once the newer row is consumed the older one works again with a fresh attempt budget. Resetting `attempts` on resend is safe only because sends are rate limited per address
- The final delete names the row it checked (`id` **and** `code_hash`), so a slow check of the old code cannot remove one sent meanwhile. Never consume a row and write it back to record a wrong guess: that is how a used code comes back to life
- If the verifier itself errors, answer 500 and give the attempt back with an atomic decrement `WHERE id = $1`. By address it would credit a code sent meanwhile with an extra guess
- **An "is this code right?" step is a guess.** If the UI checks a code before the final call (say, before asking for a new password), that endpoint makes the same reservation; better-auth's let parallel guesses exceed the limit (GHSA-2f9c-7xj7-gh55). Here a correct check leaves the row usable but still costs one attempt
- Constant-time comparison for code verification
- `revokeAccess` (**What a new password ends** in `SKILL.md`) deletes this address's unspent code, and so does a change of address for the old one. Without that, a code somebody read from the mailbox earlier still signs them in
- Do not reveal in error messages whether the email exists
- On successful verification, resolve the User through the shared sign-up gate in `SKILL.md`'s Implementation Rules rather than inserting one here; if it permits a new account, create User + Account (providerId: "email-otp") with `emailVerified = true`
- Never send to, resolve, or create against a synthesized placeholder address (`*.placeholder.invalid`, see `references/features/phone-number.md`) — treat a request for one as a no-op that still returns the generic success response
- If the User already exists and is still unverified, use the claim-and-strip of `references/pitfalls/pre-account-hijack-strip.md` — nothing that predates this proof (password, passkey, session) may survive it. That strip deletes every Account row, so create this feature's own Account (providerId: "email-otp") after it and before `completeSignIn`. On an already-verified row no strip runs and the Account may already exist — upsert on `(providerId, accountId)` rather than blind-inserting, or the second passwordless sign-in violates the unique constraint

## Best Practices (Industry Consensus)

### Code Format and Entropy
- Use **6-digit numeric codes** — provides ~20 bits of entropy, meeting the OWASP ASVS
  minimum (OWASP ASVS V2.8). Longer alphanumeric codes (e.g., 8 chars) improve entropy
  but hurt usability on mobile; 6 digits is the dominant industry choice.
- Generate codes with a cryptographically secure RNG (`crypto.randomInt`, not `Math.random`).

### Expiry
- **10 minutes** is the OWASP-recommended maximum for out-of-band codes (OWASP Cheat Sheet).
- Supabase defaults to 60 minutes but allows configuration; Auth.js magic-link tokens
  default to 24 hours. For OTP (manual entry), 5-10 minutes is the safe range —
  shorter windows reduce brute-force exposure.

### Attempt Limits
- **3-5 attempts per code**, then invalidate it and require a new send
  (OWASP recommends 3). This caps brute-force probability to ~0.3% for a 6-digit code.
- Optionally apply a temporary lockout (30-60 s) after exhausting attempts.

### Rate Limiting (Send Endpoint)
- **Max 3 sends per email per 10-minute window** to prevent OTP flooding / email bombing.
- Also rate-limit by IP (e.g., 10 sends per IP per 10 min) to block distributed abuse.
- Enforce a minimum resend interval (e.g., 60 seconds) per email — Supabase enforces this.
- Consider CAPTCHA on repeated triggers from the same IP or email.

### Storage and Comparison
- **Hash OTP codes at rest** — Supabase stores hashed tokens; OWASP ASVS V2.7.3 requires
  the verifier to retain "only a hashed version of the authentication code." While a
  6-digit keyspace is small, hashing still raises the bar for opportunistic DB access.
- Use a fast hash (SHA-256 with a per-row salt) rather than bcrypt — OTPs are short-lived
  and low-entropy, so slow hashing adds latency without meaningful brute-force resistance.
- **Constant-time comparison** (`crypto.timingSafeEqual`) to prevent timing side-channels
  (OWASP Authentication Cheat Sheet).

### Cleanup
- Purge expired codes via a periodic cron job or lazy cleanup (check-and-delete on the
  next request for that email). Avoid unbounded table growth.

### Response Privacy
- **Never reveal whether an email exists** — always return 200 on send, generic errors on
  verify (OWASP Authentication Cheat Sheet). This matches NIST SP 800-63B guidance on
  minimizing oracle attacks against user enumeration.

### NIST Caveat
- NIST SP 800-63B explicitly states email "SHALL NOT be used for out-of-band
  authentication" at AAL2+ because it cannot prove device possession. Email OTP is
  acceptable for low-assurance sign-in / passwordless convenience but should not be
  the sole factor for sensitive operations.

### Sources
- [OWASP ASVS V2 — Authentication](https://github.com/OWASP/ASVS/blob/master/4.0/en/0x11-V2-Authentication.md)
- [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [NIST SP 800-63B — Digital Identity Guidelines](https://pages.nist.gov/800-63-3/sp800-63b.html)
- [Supabase Email OTP Docs](https://supabase.com/docs/guides/auth/passwordless-login/auth-email-otp)
- [Auth.js Email Providers](https://authjs.dev/getting-started/authentication/email)
- [Unkey — Ratelimiting OTP Endpoints](https://www.unkey.com/blog/ratelimiting-otp)
