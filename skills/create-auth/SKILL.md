---
name: create-auth
description: Scaffold signin and signup authentication endpoints for a project. Use when the user wants to add authentication, create login/register flows, or set up auth from scratch.
---

# Create Auth

You are scaffolding authentication (signin + signup) for the user's project.

## Step 1: Detect Existing Project Context

Before asking any questions, scan the user's project to detect their stack:

1. Look for framework config files (e.g., `next.config.*`, `package.json`, `go.mod`, `Cargo.toml`, `pyproject.toml`, `build.gradle*`, `pom.xml`)
2. Look for existing database/ORM setup (e.g., `prisma/schema.prisma`, `drizzle.config.*`, `alembic/`, `diesel.toml`, `ormconfig.*`)
3. Look for existing auth code or dependencies

Use what you find to pre-select the best options in the questions below. If the project clearly uses a specific stack, set that as the recommended option.

## Step 2: Gather Context with Interactive Questions

Use the `AskUserQuestion` tool to ask the user to make selections. Ask up to 3 questions in a **single** `AskUserQuestion` call so the user can answer everything at once.

### Question 1: Language/Framework

Ask "Which language and framework are you using?" with header "Framework".

Pick the top 4 most relevant options based on what you detected in the project. If you detected the framework, put it first and mark it "(Recommended)". If you could not detect it, use these defaults:

- **Next.js** — "TypeScript, App Router, API routes"
- **Express** — "TypeScript/JavaScript, minimal and flexible"
- **FastAPI** — "Python, async-first with type hints"
- **Go + Chi** — "Go, lightweight and idiomatic"

The user can always pick "Other" to specify a different stack.

### Question 2: Database/ORM

Ask "Which database and ORM/query layer?" with header "Database".

Again, pick the top 4 most relevant options based on the project. If detected, mark it "(Recommended)". Defaults:

- **PostgreSQL + Prisma** — "Type-safe ORM with migrations (JS/TS)"
- **PostgreSQL + Drizzle** — "Lightweight TypeScript ORM, SQL-like syntax"
- **PostgreSQL + SQLAlchemy** — "Full-featured Python ORM"
- **SQLite + raw queries** — "Simple, no server needed, good for prototyping"

### Question 3: Session Strategy

Ask "How should sessions be managed?" with header "Sessions".

- **Database sessions (Recommended)** — "Server-side sessions stored in your database. More secure — sessions can be revoked instantly"
- **JWT tokens** — "Stateless tokens signed by the server. Simpler to scale, but harder to revoke"

## Step 3: Ask Which Features to Add

After the user answers the stack questions, use `AskUserQuestion` again to ask which additional auth features they want. Use **multiSelect: true** so they can pick multiple features at once.

### Question 1: Authentication Methods

Ask "Which authentication methods do you want to add?" with header "Auth methods". Set multiSelect to true.

- **Email OTP** — "Passwordless sign-in via one-time codes sent to email"
- **Magic Link** — "Passwordless sign-in via emailed links"
- **Phone Number** — "SMS-based OTP authentication"
- **Passkey** — "WebAuthn/FIDO2 passwordless authentication"

### Question 2: Security Features

Ask "Which security features do you want?" with header "Security". Set multiSelect to true.

- **Two-Factor Auth (Recommended)** — "TOTP-based second factor with backup codes"
- **Captcha** — "Bot protection on sign-up and sign-in (reCAPTCHA, hCaptcha, Turnstile)"
- **Password Breach Check** — "Check passwords against the Have I Been Pwned database"
- **Rate Limiting** — "Throttle auth endpoints to prevent brute-force attacks (includes KV cache)"

### Question 3: Additional Capabilities

Ask "Any additional capabilities?" with header "Extras". Set multiSelect to true.

- **Multi-Session** — "Allow multiple concurrent sessions per user"
- **Username Auth** — "Sign in with username instead of (or in addition to) email"
- **Organization / Teams** — "Multi-tenant support with roles, invitations, and RBAC"
- **API Keys** — "Generate API keys for programmatic access"
- **MCP Server** — "OAuth 2.1 + discovery endpoints so Model Context Protocol clients (Claude Desktop, mcp-inspector, Cursor) can authenticate. If selected, ask a follow-up: Resource Server only (delegate to an existing IdP) vs Self-hosted Authorization Server (issue your own tokens). See `references/features/mcp-server.md` for the two modes."

## Step 4: Wait for All Answers

**Do not write any code until the user has answered all questions.** Once you have their selections, proceed to Step 5.

## Step 5: Generate Auth

Generate the core auth (schema + endpoints below) **plus** any selected features. For each selected feature, read the matching reference file from `references/features/` to get the schema additions, endpoint specs, and implementation details.

**Dependencies:**

- If the user selects **Rate Limiting**, also read `references/features/kv-cache.md` and generate the KV cache module first — rate limiting depends on it. The KV cache is a general-purpose utility that other features can also use, so generate it as a standalone module.
- If the user selects **MCP Server** in Mode B (Self-hosted Authorization Server), strongly recommend turning on **Rate Limiting** as well — the public `/oauth/register`, `/oauth/authorize`, and `/oauth/token` endpoints need it. Confirm with the user before generating; if they decline, leave a TODO comment at each endpoint pointing at the rate-limiting feature.

| Feature            | Reference file                           |
| ------------------ | ---------------------------------------- |
| Email OTP          | `references/features/email-otp.md`       |
| Magic Link         | `references/features/magic-link.md`      |
| Phone Number       | `references/features/phone-number.md`    |
| Passkey            | `references/features/passkey.md`         |
| Two-Factor Auth    | `references/features/two-factor.md`      |
| Captcha            | `references/features/captcha.md`         |
| Password Breach    | `references/features/password-breach.md` |
| Rate Limiting      | `references/features/rate-limiting.md`   |
| KV Cache           | `references/features/kv-cache.md`        |
| Multi-Session      | `references/features/multi-session.md`   |
| Username Auth      | `references/features/username.md`        |
| Organization/Teams | `references/features/organization.md`    |
| API Keys           | `references/features/api-key.md`         |
| MCP Server         | `references/features/mcp-server.md`      |

### Core Schema and Endpoints

Generate the following core auth using the schema and endpoint specs below.

**Adapt everything to the user's language/framework idioms:**

- Naming: `email_verified` (snake_case) in Python/Go/Rust, `emailVerified` (camelCase) in JS/TS, `EmailVerified` (PascalCase) in C#
- Types: use the language's native types (e.g. `std::string` in C++, `String` in Rust/Java, `string` in Go/TS)
- IDs: use idiomatic generation — `uuid.New()` (Go), `Uuid::new_v4()` (Rust), `crypto.randomUUID()` (JS), `uuid4()` (Python), `boost::uuids::random_generator()` (C++), etc.
- Password hashing: use the idiomatic library — `bcrypt` (Go/JS/Python), `argon2` (Rust), `libsodium` (C/C++), etc.
- Error handling: use the language's conventions (Result types in Rust, error returns in Go, exceptions in Python/Java, etc.)
- File structure: follow the project's existing layout and conventions

### Schema

Create these tables/models. Every `datetime` is an absolute instant: `timestamptz` / `DateTime(timezone=True)` / `timestamp(..., { withTimezone: true })`, or UTC / epoch integers consistently on an engine without a zoned type. A zone-less column paired with zone-aware code throws on insert or compare, or shifts every expiry by the server's offset. Compute an expiry as `now + duration` on the instant, never by editing local calendar fields (`setMinutes`): in the daylight-saving fall-back hour that stores a value that has already expired (better-auth #12320).

**User**
| Field | Type | Constraints |
|----------------|----------|----------------------|
| id | string | primary key |
| email | string | unique, not null (store the canonical form — see sign-up) |
| name | string | nullable |
| image | string | nullable |
| emailVerified | boolean | default false |
| createdAt | datetime | default now |
| updatedAt | datetime | auto-update |

**Session**
| Field | Type | Constraints |
|-----------|----------|--------------------------|
| id | string | primary key |
| userId | string | foreign key -> User, not null |
| tokenHash | string | unique, not null (SHA-256 of the raw token, so a leaked database holds no usable session; the raw value exists only in the response or cookie) |
| expiresAt | datetime | not null |
| ipAddress | string | nullable |
| userAgent | string | nullable |
| authenticatedAt | datetime | not null, default now (when the user last proved who they are) |
| createdAt | datetime | default now |

`authenticatedAt` is the only column a freshness check reads. Rotating a session copies it unchanged, because rotation is not authentication: a check on `createdAt` would let any endpoint that rotates the token hand a stolen old session a fresh one. Set it to now only when this request verified a credential that was **already** enrolled; a code from the factor being enrolled does not count, or a thief enrols their own TOTP and becomes fresh.

`ipAddress` and `userAgent` power the "signed-in devices" list (see the Multi-Session feature) and security-notification emails.

**Account**
| Field | Type | Constraints |
|--------------|----------|--------------------------|
| id | string | primary key |
| userId | string | foreign key -> User, not null |
| providerId | string | not null (e.g. "credential") |
| accountId | string | not null (provider-side user id; = userId for every local method: "credential", "magic-link", "email-otp", "phone") |
| passwordHash | string | nullable |
| createdAt | datetime | default now |
| updatedAt | datetime | auto-update |

Add a unique constraint on `(providerId, accountId)`. Account lookups must always filter by that full tuple — never by `accountId` alone — so that OAuth providers added later cannot collide across ID spaces (see `references/pitfalls/oauth-account-linking.md`).

**Identifiers must compare exactly.** PostgreSQL and SQLite do by default; do not switch these columns to `citext` / `NOCASE`. MySQL, MariaDB and SQL Server defaults ignore case, and the first two also accents, so `=` can return *someone else's* row (`AbC` and `abc` become one provider account). There, give `email`, `username`, `providerId`, `accountId` and `role` a binary collation: `utf8mb4_0900_bin` on MySQL 8, `utf8mb4_nopad_bin` on MariaDB, `Latin1_General_100_BIN2` on SQL Server. Some engines still ignore trailing spaces, so also compare the fetched value with the requested one in code and treat a mismatch as not found.

**VerificationToken**
| Field | Type | Constraints |
|------------|----------|--------------------------|
| id | string | primary key |
| userId | string | foreign key -> User, not null |
| purpose | string | not null (`"verify-email"` or `"password-reset"`; `"change-email"` if built) |
| email | string | not null (the address the token was issued for, lowercased; nullable only if change-email is built) |
| tokenHash | string | unique, not null (SHA-256 of the raw token) |
| expiresAt | datetime | not null |
| consumedAt | datetime | nullable (set atomically on use) |
| createdAt | datetime | default now |

One table serves both flows; `purpose` keeps them apart and MUST be matched at redemption, or a reset link is redeemable as an email confirmation. Store only the hash — the raw token exists solely inside the emailed link. `email` records what the token proves, so a later address change cannot inherit the proof.

### Endpoints

**POST /api/auth/sign-up**

- Body: `{ email, password, name? }`
- Canonicalize the email **before** validating it (NFKC where the stdlib has it, then trim, then lowercase), then validate the canonical string and store exactly that string — see `references/pitfalls/email-case-normalization.md`
- Validate the canonical string against a **strict shape**, not a permissive one: a lowercase RFC 5322 dot-atom local part, dot-separated `[a-z0-9-]` domain labels, exactly one `@`, ≤ 254 chars — no quotes, comments, angle brackets, commas, spaces, or non-ASCII (internationalized addresses only if the project deliberately supports them). Anything a mail library could re-parse into a *different* recipient — `a(b)@x`, `"a"@x`, `x<attacker@evil>`, `a,b@x` — is rejected rather than stored. Then validate password length: min 8 characters, and a maximum — 72 **bytes** of UTF-8 with bcrypt (some libraries silently truncate there, others throw, which is a 500), e.g. 1024 with argon2 or scrypt
- Hash the password with a strong algorithm (bcrypt, argon2, or scrypt — use whichever is idiomatic for the language), on every valid request and before the insert, so a taken address costs the same time as a free one
- Create User + Account (providerId: "credential", accountId: the new user's id) + the `"verify-email"` VerificationToken **in one transaction**. A user row that commits without its credential takes the address: every retry is masked as a duplicate, and the person cannot sign in until a password reset or the reaper clears the row. Check the result of every statement — on PostgreSQL an ignored failure aborts the transaction, `COMMIT` then rolls back, and many drivers do not report that
- **Create no Session and set no cookie.** Both branches, created and duplicate, return the byte-identical `200 { "status": "check_email" }`: no user object, no id, no token. A dummy token would itself be the oracle — present it to `GET /session`, and 401 means the address was already registered. The user signs in after confirming
- Recognize the duplicate by catching the unique violation **outside** the transaction, by driver error code and only for the email index; any other error is logged and returned as a JSON 500 (see `references/pitfalls/signup-rethrow.md`)
- After the commit, in the background (see "A uniform body is not enough" below): a created user gets the confirmation link; a duplicate gets a "someone tried to sign up with this address, you already have an account" notice linking to sign-in and password reset, or a returning owner waits for mail that never comes. If the existing row is **unverified**, someone else may have chosen its password: never mail a confirmation link for it, but do what `verify-email/send` does instead of sending the notice; that also ends the first link. Rate limit per address and per IP
- This contract needs working mail. When no transport is configured, log one clear warning at boot in development — never the token or the link itself
- **Documented alternative, chosen openly with the user:** auto-sign-in. Mint the session through `completeSignIn`, accept that sign-up reveals registration, answer a duplicate with an honest `409`, and rate limit it. Never the hybrid (auto-sign-in plus a fake success)

**POST /api/auth/sign-in**

- Body: `{ email, password }`. Check that both are present strings **before** any lookup, so a malformed body fails identically for known and unknown accounts
- Canonicalize the email through the same helper sign-up uses (NFKC, trim, lowercase) before lookup
- Run **exactly one** password verification on every path: against the stored hash, or, when the user or the credential is missing, against a dummy hash generated at boot with the same algorithm and cost. Returning early on "no such user" answers in 2 ms instead of 250 and enumerates the user table
- **Require `emailVerified`.** Unknown address, wrong password, unverified address and suspended account all get the same generic 401, with no side effect: a distinct "verify your email" answer reopens the oracle sign-up closed. The sign-in page shows everyone a "did not get the link?" action instead (it calls `verify-email/send`)
- Finish through `completeSignIn(userId, "password")` (Implementation Rules), which returns either a session or a 2FA challenge
- Record `ipAddress` and `userAgent` on the session. The client IP comes from the one header your proxy overwrites on every request, named in config (`CLIENT_IP_HEADER`), else the socket address — never the leftmost `X-Forwarded-For` entry, which an appending proxy leaves exactly as the client sent it
- Return session token and user (without password)

**GET /api/auth/session**

- Read session token from Authorization header (Bearer) or cookie
- Look up the session by the SHA-256 of the token, verify not expired, and verify the user is still active (not banned, disabled or deleted), so a missed revocation dies on its next request. With Two-Factor installed, a row with `twoFactorVerified = false` is a pending challenge, not a session: 401 here and `null` in the auth helper
- Return user info if valid, 401 if not, and 500 on a store error — the client drops its token on a 401
- Set `Cache-Control: no-store` on every auth response, errors included, in one place (router middleware or a shared wrapper), not at each `return`. Without it the browser disk-caches this GET and keeps replaying "signed in" with the cached profile after the session has expired server-side.

**POST /api/auth/sign-out**

- Read session token and delete that session row directly by its hash. Do not go through the auth helper first: it answers `null` during an outage, which would look like "already signed out"
- Zero rows is still 200 (already gone). A store error is a 5xx JSON response that **leaves the cookie in place**: clearing an `HttpOnly` cookie would throw away the only token a retry could revoke while the session stays live
- Clear the cookie and return 200 only once the delete succeeded

**POST /api/auth/reauthenticate** (the step-up; build it as soon as a selected feature asks for recent authentication)

- Session only. Body: exactly one of `{ password }`, `{ totpCode }`, or `{ credential }` (an assertion from a passkey this user owns). Throttle per user before comparing, and verify exactly as sign-in does, including the claimed TOTP step and the consumed passkey challenge. If the user has 2FA enabled, refuse `{ password }` alone: a phished password would otherwise be enough to remove the second factor
- On success `UPDATE session SET authenticated_at = now() WHERE id = $sessionId AND expires_at > now()`; zero rows is a 401. A wrong proof is a 403, because the client drops its token on a 401
- An account with none of these signs in again. A new sign-in by magic link or code is the "fresh OTP to the proven identifier" the feature files accept
- Every route that needs recent authentication answers a stale session with `403 { "error": "reauthentication_required" }`, so the client can prompt and retry

**POST /api/auth/verify-email/send**

- Body: `{ email }` (canonicalize through the sign-up helper before lookup). Sign-up issues the only `"verify-email"` token itself; this route is for people whose first link is lost or expired
- It mails a **password-reset** link worded "choose a password to finish signing up", never another confirmation link. Whoever asks may not be the one whose password is on the row: a stranger signs up with the owner's address, the owner signs up too, is told to check their mail, cannot sign in and asks for a new link. A confirmation link would then activate the stranger's password. The reset replaces it and strips the row
- In one transaction, lock the user row, and if it is still unverified delete the user's outstanding `"verify-email"` and `"password-reset"` tokens and issue a `"password-reset"` one, with the expiry of `password-reset/request`. Give this route a per-address limit of its own: it mails nothing to a confirmed address, so with a shared one a stranger could use up the owner's password resets unnoticed. For a verified address do nothing, and neither for a row that has another proven identifier. Without the lock, two overlapping requests leave two live links, and a request can deadlock with a password reset
- Tokens are ≥32 bytes crypto-random, and only their SHA-256 is stored. A `"verify-email"` token has `expiresAt` ≤ 24 h
- Email the link, built on a **configured** public base URL — never on the request's `Host` / `X-Forwarded-Host`, which the caller controls (reset-link poisoning; see `references/pitfalls/oauth-redirect-request-url.md`). Return 200 **always**, whether or not the address has an account — this endpoint must not reveal which addresses are registered, by body, latency or failure. Issue the token and send the mail in the background (see "A uniform body is not enough" below)
- Rate limit per address and per IP (3 per hour is reasonable) — it sends mail on demand

**POST /api/auth/verify-email/confirm**

- Body: `{ token }`
- Hash the presented token, look up by `tokenHash`, and require `purpose = "verify-email"`, unexpired and unconsumed
- **Consume atomically** — one conditional write gated on `consumedAt IS NULL`, affected-rows checked (see `references/pitfalls/single-use-token-race.md`)
- Flip `emailVerified` with a conditional write naming the token's `email`: `UPDATE users SET email_verified = true WHERE id = $1 AND email = $2`. Bind the address, and keep the flag itself **out** of this guard — this write records a proof and authorizes nothing destructive (see `references/pitfalls/async-proof-value-binding.md`). Zero rows means the address changed after the link was issued: discard the proof. Both writes share one transaction that locks the user row first, or this handler and a password reset deadlock: an error rolls the consume back and the link still works, while zero rows commits it
- **Exempt from the credential strip.** This link was mailed by the very sign-up that set the password, so it confirms that password rather than adopting a stranger's — unlike a magic link or a resent link, which anyone may request for any address (see `references/pitfalls/pre-account-hijack-strip.md`). The residual risk is an owner who confirms a sign-up they never made, so the mail says what the link does: "someone created an account with this address and a password; if that was not you, do not open the link"
- Return 200 and mint no session (generic error on an invalid, expired, consumed, or wrong-`purpose` token). The error page offers the same "did not get the link?" action as the sign-in page: a second sign-up or a newer mail has ended this link, and honest users meet that often

**POST /api/auth/password-reset/request**

- Body: `{ email }` (canonicalize through the sign-up helper before lookup)
- For a confirmed and an unconfirmed address alike: lock the user row, delete outstanding `"password-reset"` tokens and issue one with `expiresAt` ≤ 30 min. As in `verify-email/send`, return 200 **always** and rate limit per address and per IP

**POST /api/auth/password-reset/confirm**

- Body: `{ token, password }`
- Do it in this order:
  1. **Validate the new password before touching the token.** A rejected password must not burn the link (see `references/pitfalls/single-use-token-race.md`)
  2. Hash the presented token and look it up by `tokenHash` **without** consuming it; reject an unknown, expired, consumed or non-`"password-reset"` token before paying for a password hash. That early answer is safe because the token is 256-bit random; a reset by 6-digit code must reserve an attempt instead
  3. Run the breach check if that feature is enabled, then hash the new password
  4. In **one transaction**: lock the user row (see "Revocation" under Implementation Rules), consume the token atomically (still the gate that picks one winner), write the credential, then revoke. An *error* rolls everything back, leaving the old password, the old sessions and a usable link — never a new password with the attacker's session still alive. A *refused proof* (the row no longer holds the token's `email`) commits the consume and changes nothing else
  5. After the commit: purge cached sessions (sessions that live only in KV are cut off before it, see `references/features/kv-cache.md`), then send the "your password was reset" mail in the background
- The credential write: if the row's `emailVerified` is still false, this reset is the first proof of mailbox control it has ever had, so claim and strip it (see `references/pitfalls/pre-account-hijack-strip.md`) — everything on a never-verified row is unproven, including a planted passkey — and write the new password into a freshly created credential Account, since the strip deleted the old one. If that row has another proven identifier, such as a verified phone, it is not theirs to claim: change nothing, as for a refused proof. Otherwise update the existing credential Account's `passwordHash` in place (create the Account if the user never had a password)
- The revocation: everything in **What a new password ends** (Implementation Rules), every session included. On an already-verified account do not silently delete what is not on that list: name the passkeys, API keys, linked accounts, the phone number (masked) and the organizations where the user is owner or admin in the mail, so the owner can remove what they do not recognize. Say too which invitations were withdrawn, so that the real ones can be sent again
- Do not mint a new session; require a fresh sign-in
- Return 200

**Changing the password** (build it only if the project needs it)

- `POST /api/auth/change-password`, body `{ currentPassword, newPassword }`: needs a session with a recent `authenticatedAt`. Verify the current password and hash the new one before the transaction. Then, in one transaction: lock the user row, re-read the calling session, and write the new hash only where the old one is still the hash you verified (zero rows: 401, change nothing)
- End everything in **What a new password ends**, except the calling session, and mail the owner as after a reset. Ending only the sessions leaves a change-email link in an intruder's inbox, and it still moves the account

**Changing the email address** (build it only if the project needs it, but then exactly like this; it is also how a phone-only user adds a first address)

- `POST /api/auth/change-email/request`, body `{ email }`: needs a session with a recent `authenticatedAt`. Canonicalize and validate the new address. Then in one transaction lock the user row (`FOR NO KEY UPDATE`), **re-read the calling session** and refuse if it is gone, delete the user's earlier `"change-email"` tokens, and issue a VerificationToken with `purpose = "change-email"`, `email` = the current address (NULL if the account has none) and `newEmail` = the new one (add that nullable column). `User` does not change yet. Without that second look a password reset can commit between the session check and the insert, and the intruder it was meant to throw out still gets a link, in their own inbox, that moves the account there. After the commit, mail the link to the **new** address and a notice to the old one, if there is one and it is not a placeholder, and when the new address is already taken send no link but answer the same 200. A typed code instead of a link is keyed on `(userId, newEmail)`
- `POST /api/auth/change-email/confirm`, body `{ token }`: in one transaction lock the user row, consume the token and run `UPDATE users SET email = $newEmail, email_verified = true WHERE id = $userId AND email IS NOT DISTINCT FROM $currentEmail` (`<=>` on MySQL, `IS` on SQLite: with a plain `=` a NULL address never matches), then delete the user's other outstanding tokens, the magic links and codes for the old address, and the shorter list under **What a new password ends**, the other sessions last (all of them if the link was opened signed out). Then mail the owner the list of linked accounts, passkeys and API keys, which stay. Zero rows, or a unique violation because someone else took the address, gives the same generic failure as an expired token. If the request carries a session of a different user, reject it
- Bind to `userId`, never look the account up by address: once the old address is released and registered by someone else, a stale link would act on *their* account (better-auth GHSA-hwq2-v29r-p69r). The link proves an inbox, not the account, so it never creates a session

### Implementation Rules

- **Write all auth code by hand.** Do NOT use auth libraries (better-auth, next-auth, Auth.js, lucia, passport, etc.). The only external dependencies allowed are: the web framework itself, the database/ORM layer, a password hashing library (bcrypt, argon2, scrypt), the logger the project already uses or its ecosystem's standard one (`tracing`, `slog`), and a protocol library that a selected feature file names (WebAuthn in `passkey.md`, TOTP in `two-factor.md`). Everything else — session management, token generation, route handlers — must be written directly. Keep it minimal.
- Use crypto-random IDs for all primary keys, in the language's idiomatic form (`crypto.randomUUID()`, `uuid.New()`, `Uuid::new_v4()`, `uuid4()`), and 32 crypto-random bytes for session and link tokens (`randomBytes(32)`, `secrets.token_urlsafe(32)`, `crypto/rand`)
- Hash passwords with a strong algorithm — use what's standard for the ecosystem (bcrypt, argon2, scrypt, libsodium, etc.)
- Never log or expose password hashes or raw tokens, and log a store error by name and code rather than as-is: ORM messages carry the SQL with its bound parameters
- Use constant-time comparison for password verification (the hashing library handles this)
- Set session expiry to 7 days by default
- Return generic "Invalid credentials" on sign-in failure — do not reveal whether the email exists
- **Canonicalize emails at the boundary, then validate the canonical string**: every email arriving in any request (core endpoints and feature endpoints alike, and an address arriving in an IdP profile or claim) goes through one helper — NFKC-normalize where the standard library offers it (`String.prototype.normalize`, `unicodedata.normalize`, `java.text.Normalizer`), trim, lowercase — **before** any validation, lookup, or insert, and only the canonical form is stored. Validation runs on that string, never on the raw input: an address holding a fullwidth `＠` (U+FF20) passes a single-`@` check on the raw bytes, then a mail library that normalizes recipients on its own sees two separators and delivers the sign-in link somewhere else (CWE-180, validate-before-canonicalize; Auth.js shipped it as GHSA-7rqj-j65f-68wh). The string you validated is the string you store and the string you hand to the mailer — which is also why the shape check is strict (lowercase dot-atom, see sign-up): a mailer that re-parses `a(b)@x` or `x<attacker@evil>` into a different recipient breaks that promise even after perfect canonicalization. Reject non-ASCII outright unless the project deliberately supports internationalized addresses — that is what closes the homoglyph hole in a language without stdlib NFKC (Go, Rust). Never compensate at query time with `LOWER()`/`ILIKE`
- **Never synthesize a routable email**: if a sign-up path has no email (Phone Number), prefer making the `email` column nullable. If it must stay non-null, mint the placeholder under the RFC 6761 reserved `.invalid` TLD, namespaced by source — `<stable-identifier>@<source>.placeholder.invalid` — never a domain anyone can receive mail at. A placeholder is never itself a proven identifier: leave `emailVerified` false permanently, never send mail to it, and let `phoneVerified` carry that account's proof. **A row is _phone-only_ — the qualifier the reaper and the enrolment gate below both hinge on — exactly when its `email` is NULL or such a `*.placeholder.invalid` placeholder; on a row holding a real address only `emailVerified` counts as proof.** The `create or find User` step in Magic Link and Email OTP must skip placeholder rows — otherwise a magic link requested for a guessed placeholder address signs the attacker in as that user. Trading a placeholder for a real address requires a full verification cycle.
- **Consume single-use tokens atomically**: any single-use credential a feature adds (OTP codes, magic-link/reset tokens, 2FA and passkey challenges, invitations, authorization codes) must be consumed with a single conditional write, not find-then-update — in a database that is `UPDATE … WHERE consumed_at IS NULL` / `DELETE … RETURNING` with the row count checked; in a KV store it is `getAndDelete`, never `get` followed by `delete`. Counters that gate anything (attempt caps, lockouts, rate limits) are bumped with an atomic `increment`, never read-modify-write, and an attempt is **reserved, and that write committed, before** the code is compared, or a parallel burst is compared while the counter still reads 0 — see `references/pitfalls/single-use-token-race.md` and the interface in `references/features/kv-cache.md`
- **Reap the rows that never prove an identifier**: `emailVerified` is read as an authorization input (`references/features/organization.md` gates invitation acceptance on it, and the enrolment gate below turns on it), so it is set at exactly one kind of moment — proven control of the mailbox: the core `verify-email/confirm` endpoint, a completed password reset, a successful magic-link / email-OTP verification, a change-email link opened from the new inbox, or a sign-in through a provider the operator configured that asserts this exact address as verified. Never set it from an unverified IdP claim, nor from a provider that a user or tenant can register, which can assert any address. Then, under the opaque sign-up contract (an auto-sign-in build has unverified users with real data: ask the user before adding a job that deletes them), via a scheduled job, delete the accounts that have proven **no** primary identifier at all — no `emailVerified`, and `phoneVerified` rescues a row only when that row is phone-only — on a short TTL (24–72 hours, and never shorter than the verification link's own expiry). A row holding a real, unverified address is reaped even if `phoneVerified` is true, or the job stops clearing exactly what it exists to clear: an unverified row holding an address is a reservation an attacker can make against any address, and it is what makes pre-account hijacking practical.
- **Every session is minted by one function, `completeSignIn(userId, method, tx, { authenticatedAt?, expiresAt? })`**, where `method` also carries the row that proved the sign-in: the verified hash, the passkey id, the provider's `(providerId, accountId)`. Password sign-in, magic link, email/phone OTP, passkey, OAuth or one-tap callback, and a passed 2FA challenge (through its internal tail) all end there; the raw `createSession` insert is private to it, and wherever a feature file says "create Session" it means this call. A handler that inserts its own Session row turns 2FA into password-only 2FA. In one transaction, in this order:
  1. **The account is active.** Re-read the user row with a lock (`FOR SHARE` / `FOR UPDATE`) and refuse a banned, disabled or deleted user, so a ban that commits between check and insert cannot miss the new session. A check in each endpoint is skipped by the next route, or by a job with no request context (better-auth #12100). What an invitation, a trial or a webhook opens needs its own look: see `references/pitfalls/suspension-comes-back.md`
  2. **The credential is unchanged.** Under the lock, look at that row again, whatever the method, and refuse if it is gone or belongs to someone else. For a password re-read the credential row `FOR SHARE` and require the same hash that was just verified; for a provider re-read the linked Account `FOR SHARE`; for a passkey the conditional counter update in `references/features/passkey.md` is the second look. A link, code or challenge consumed in this transaction needs nothing more. The verification itself runs before the transaction, because it is slow; without this look, a sign-in still inside bcrypt when a reset commits, or through a linked account the owner has just removed, inserts its session afterwards and survives
  3. **2FA.** If the user has it enabled and `method` does not already satisfy it, return a challenge and mint nothing. Only a passkey whose user verification was required **and** checked satisfies it (or a live trusted-device row for this user, see `references/features/two-factor.md`); skipping it for a federated IdP is an explicit per-provider setting, off by default; a channel is never the second factor for itself
  4. Insert the Session with `authenticatedAt = now`. Redeeming a handoff or device code proves nothing new, so it passes the `authenticatedAt` of the session that issued or approved the code: with `now`, an old stolen session would turn itself into a fresh one that may enrol a passkey. A handoff also passes on `expiresAt`, or a stolen session renews itself for ever; a device code need not, because approving it takes a recent sign-in

  A credential strip (`references/pitfalls/pre-account-hijack-strip.md`) runs **before** this call, or a planted TwoFactor row locks out the real owner. Everything that means "this user signed in" runs **after** a real session exists: guest-account merge, handoff codes, trusted-device cookie, "new sign-in" mail. A row among these that opens the account, such as a handoff code or a trusted device, is inserted right after the Session, **in the same transaction**; stored after the commit, it can land behind a password reset and outlive it. better-auth issued a desktop handoff code while the second factor was still owed (GHSA-9p5w-h4pr-fcrc)
- **Signing in with a mailed link or a code is one transaction**: magic link, email OTP, phone OTP. Read the row to learn the address or number (a guessable code first reserves its attempt, in a write that commits on its own, and is compared), then in this order:
  1. Lock the user row, if there is one, `FOR NO KEY UPDATE`, and find it **by the address or number the link or code was sent to** (`WHERE email = $1`), not by an id looked up earlier: after a change of address a code for the old one must find nobody. `FOR SHARE` is not enough here: two clicks on one link would both hold it, and each would block the other's claim
  2. Consume the link or code with the conditional write. No row changed: 401
  3. Claim and strip a never-verified row, or create the user
  4. Call `completeSignIn` with this transaction

  If the consume commits on its own, a password reset that commits right after it finds no link to delete, and the session minted afterwards outlives the reset. A link or code kept in KV cannot join the transaction: see the `sessionEpoch` rule in `references/features/kv-cache.md`
- **What a new password ends** is one list in one function, `revokeAccess(tx, userId, { keepSessionId? })`, and a password reset, a password change, a ban and the credential strip all call it. Three lists in three handlers drift apart, and the row that one of them forgot is the way back in. For each feature that is installed it ends, in this order:
  1. every unspent VerificationToken of the user whatever its purpose (a change-email link that an intruder requested would move the account to their inbox), unspent magic links and email or SMS codes (they have their own tables, keyed by the user's address or number, not by `userId`; so a caller that also changes the address or number calls this first)
  2. unredeemed handoff codes, claimed or approved device codes, trusted devices, pending 2FA challenges, and organization invitations this user sent that nobody has accepted (locked in the order of their ids: deleting an organization reaches the same rows)
  3. OAuth/MCP grants, by setting `revokedAt`: the authorization codes first and the refresh and access tokens after them (**Revoking a grant** in `references/features/mcp-server.md`). The tokens refer to the code row, so deleting that row fails and takes the whole reset with it. A grant made during a compromise hangs off no session
  4. sessions, last

  Requests that sign out the user's *other* browsers without a new password (sign out other devices, 2FA on or off, a new email address, a new or removed phone number, a removed passkey or linked account) delete what a signed-in browser can leave behind for later: pending challenges, trusted devices, change-email links, handoff codes, device codes, and last the other sessions. One function as well, `signOutOthers(tx, userId, { keepSessionId? })`. With no session to keep, as when a change-email link is opened in another browser, leave that condition out of the statement: `id <> NULL` deletes nothing and reports no error. Without the codes and links a thief whose session was just ended comes back with one they prepared
- **Revocation locks the user row first and deletes sessions last.** Password reset, password change and ban lock the **user** row, write the credential or the ban, then delete sessions, in one transaction. That is the one row `completeSignIn` locks for *every* method: a 2FA challenge or magic link in flight never reads the credential row, so a reset that writes only the credential misses the session it is about to insert. Lock with `SELECT … FOR UPDATE`; on PostgreSQL use `FOR NO KEY UPDATE`, which does not deadlock with the foreign-key check of a concurrent insert; on SQLite `BEGIN IMMEDIATE` stands in. On PostgreSQL run these transactions, and every transaction the next rule covers, at READ COMMITTED, and set that in code, because a database or role can default to something stricter: at REPEATABLE READ the reset looks at a snapshot from before it waited for the lock, so it reports success and leaves the session a sign-in inserted meanwhile. Every transaction that mints or deletes sessions takes its locks in the same order (user, then credential and TwoFactor, then tokens and sessions), or a ban and a sign-in deadlock and the ban may be the one rolled back. Sessions held in a KV store or in stateless tokens have no row to lock: stamp each with a per-user `sessionEpoch`, read together with the credential, that every bulk revocation increments and every validation compares. A per-user `createdAt` cutoff is simpler but misses a sign-in still in flight (`references/features/kv-cache.md`)
- **Whatever opens the account is stored under that same lock, after a second look at what it rests on.** Sessions, pending challenges, trusted devices, handoff and authorization codes, approved device codes, change-email links, passkeys, API keys, linked accounts. (Refresh tokens are stored under the lock on their grant instead, see `references/features/mcp-server.md`; roles and invitations under the lock on the organization, see `references/features/organization.md`.) In one transaction:
  1. Lock the user row and check that the account is active. `FOR SHARE` is enough only for a request that just adds a row. One that ends access, replaces an earlier link or code, or writes to the user row takes `FOR NO KEY UPDATE` (`FOR UPDATE` outside PostgreSQL): under `FOR SHARE` two of them run side by side, and leave two live links or deadlock
  2. In a statement of its own, read again or consume everything the request relied on: the same password hash, the link, the challenge, the calling session. Read the session `FOR SHARE`: revoking one session takes no user lock, and could otherwise answer "done" just before the new row appears. A check made before the lock does not count, and neither does one joined into the locking `SELECT`: PostgreSQL looks up the joined rows before it waits, and returns a session that was deleted meanwhile
  3. Insert, and commit. Nothing that opens the account is stored after the commit

  A link mailed to the address the account already has rests on nothing the caller showed, so there only the lock is needed. Every new kind of row also goes into `revokeAccess`, except a verified account's passkeys, API keys and linked accounts, which the mail lists instead. When all requests keep to this, nothing on the list outlives a reset, a password change or a ban, in any order of any number of them
- **The auth helper says who is calling and how**: it returns `{ userId, via: "session" | "api-key", sessionId?, scopes? } | null`, never a bare user. Routes accept sessions only by default and opt in to keys by naming the scope they need. Credential, account, session and key management routes never accept a key, whatever its scopes (403), or a leaked read-only key mints an unscoped one. A key-authenticated request never creates, refreshes or returns a session or its cookie, which would outlive the deleted key (better-auth #13182)
- **Enrolling an authenticator needs a proven identifier and a recent sign-in.** Adding or removing a passkey or second factor, linking or unlinking a provider, adding, changing or removing a phone number, creating an API key, approving a device code or an OAuth client whose tokens may outlive the session, and changing the email or password each require (a) a proven primary identifier — `emailVerified = true`, or `phoneVerified = true` on a phone-only row as defined above — so nobody plants persistence on an address its owner has not claimed yet, and (b) `authenticatedAt` within the last 15 minutes, or a step-up now through `/reauthenticate` (password, current TOTP code, existing passkey, or a fresh OTP to the proven identifier). A verified identifier says the account is real, not that the caller is its owner: without (b) an old stolen session enrols its own passkey and passes every later check. The transaction that stores the new credential locks the user row first and then re-reads the calling session (it still exists, is unexpired and belongs to this user), or a thief's enrolment that was already past these checks lands just after a password reset and outlives it
- **Resolve every identity through one sign-up gate**: password sign-up, magic-link verify, email/phone OTP verify, and any OAuth or embedded one-tap callback must reach the User row through a single shared function that decides whether this identity may register at all, whether its email domain is permitted, and whether it may attach to an existing User (an OAuth identity only by a verified email from a provider the operator configured, see `references/pitfalls/oauth-account-linking.md`); then they call `completeSignIn`. Each feature's "create or find User" step is a call into that function, never its own reimplementation — otherwise the newest passwordless endpoint becomes a back door around the rules sign-up enforces. Where a per-feature setting overlaps the global one the more restrictive value wins: a feature toggle may tighten policy, never loosen it
- **A uniform body is not enough: the branches must cost and fail the same.** Work that happens only for an existing (or only for a new) address leaks by latency, and by status code when it fails: a mail outage that yields 500 for registered addresses and 200 for the rest is an oracle. On every endpoint that hides existence (sign-up, `verify-email/send`, `password-reset/request`, magic-link and OTP send), do that work off the response path — a queue, `waitUntil`, or a background task the runtime guarantees to finish, not a bare floating promise on serverless — catch and log its errors, and return the same body on every branch. Send only after the row behind the link has committed; if it was not stored, send nothing
- **The write decides the response.** Never discard the result of a security write (`let _ =`, an unchecked `Exec`, an empty `catch`). Sign-out, revoke, ban and delete report success only after every store confirmed it (zero rows is fine, an error is a 5xx), and a session token is returned only after its row is stored (see `references/pitfalls/api-error-handling.md`)
- Follow the project's existing code style, file structure, and patterns
- If the language has a strong type system (Rust, Go, C++, etc.), define proper types/structs for request/response bodies — do not use untyped maps

## Step 6: Run the Migration

After generating all code, **run the database migration automatically** so the user doesn't hit "table does not exist" errors. Use the project's existing database driver/connection to execute the migration SQL.

For JS/TS projects using `@neondatabase/serverless`, the tagged-template `sql` function cannot run plain SQL strings. Use `sql.query(statement)` instead when executing migration statements programmatically.

## Common Pitfalls

Before generating code, read **all** files in `references/pitfalls/` and follow their rules strictly. These are real bugs encountered in production.

| Pitfall                                 | Reference file                                      |
| --------------------------------------- | --------------------------------------------------- |
| API routes catch DB errors and never report a failed write as done | `references/pitfalls/api-error-handling.md`         |
| Sign-up: one opaque reply, duplicates recognized by error code, no re-throw | `references/pitfalls/signup-rethrow.md`             |
| Auth helpers return a typed principal or `null`, never throw or a truthy error | `references/pitfalls/auth-helpers-no-throw.md` |
| Client handles non-JSON; only a 401 means signed out | `references/pitfalls/client-json-parsing.md`        |
| OAuth redirect must not use request.url | `references/pitfalls/oauth-redirect-request-url.md` |
| API key hash/gen must not be duplicated | `references/pitfalls/api-key-shared-utils.md`       |
| MCP tokens must be audience-bound       | `references/pitfalls/mcp-token-audience.md`         |
| MCP must not pass tokens upstream       | `references/pitfalls/mcp-token-passthrough.md`      |
| MCP 401 / recoverable 403 need `resource_metadata` | `references/pitfalls/mcp-www-authenticate.md` |
| MCP `.well-known` must mount at root    | `references/pitfalls/mcp-discovery-mounting.md`     |
| Single-use tokens consume atomically; attempts are reserved before comparing | `references/pitfalls/single-use-token-race.md`      |
| Emails canonicalize, then validate       | `references/pitfalls/email-case-normalization.md`   |
| Set-Cookie must survive error paths, and match what the store did | `references/pitfalls/set-cookie-on-error.md`        |
| OAuth links key on provider+account id  | `references/pitfalls/oauth-account-linking.md`      |
| Passwordless sign-in strips credentials | `references/pitfalls/pre-account-hijack-strip.md`   |
| Async proofs bind to the value proven   | `references/pitfalls/async-proof-value-binding.md`  |
| NULL owner must deny, not skip the gate | `references/pitfalls/nullable-owner-gate.md`        |
| Authorize the value the handler acts on | `references/pitfalls/authorization-must-match-the-action.md` |
| Secrets are redeemable for one purpose only | `references/pitfalls/cross-purpose-token-confusion.md` |
| A suspension holds for the person: every step that opens an account asks | `references/pitfalls/suspension-comes-back.md` |

## Reference Implementations

Full working examples are in the `references/` directory alongside this skill. Use the matching reference as a starting point and adapt to the user's specific setup:

| File                    | Stack                                     |
| ----------------------- | ----------------------------------------- |
| `nextjs-drizzle.ts`     | Next.js App Router + Drizzle + PostgreSQL |
| `express-prisma.ts`     | Express + Prisma + PostgreSQL             |
| `go-chi.go`             | Go + Chi + database/sql + PostgreSQL      |
| `fastapi-sqlalchemy.py` | FastAPI + SQLAlchemy + PostgreSQL         |
| `axum-sqlx.rs`          | Rust + Axum + sqlx + PostgreSQL           |
| `spring-boot.kt`        | Kotlin + Spring Boot + JPA + PostgreSQL   |

If the user's stack doesn't match any reference, use the closest one as a structural guide and adapt idioms accordingly.
