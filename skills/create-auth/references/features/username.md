# Username Authentication

Sign in with username as an alternative to email.

## Schema Additions

Add to **User** table:
| Field           | Type   | Constraints         |
|-----------------|--------|---------------------|
| username        | string | unique, nullable (canonical lowercase form — the lookup key) |
| displayUsername | string | nullable (the casing the user typed; cosmetic only — optional, omit if you do not need it) |

Username is nullable because existing email-only users won't have one. `displayUsername` is never a lookup key and never a uniqueness key — every comparison, uniqueness check, and sign-in resolves through the canonical `username`.

## Endpoint Changes

**POST /api/auth/sign-up** — unchanged under the default, opaque sign-up. Do **not** accept `username` there; let the user pick one after the first sign-in, through the PATCH below. Handles are public, so "that name is taken" leaks nothing by itself, but combined with an opaque sign-up it answers what the email path refuses to: sign up with a victim's address and a random handle, then ask whether that handle is now taken. Taken means a row was created, so the address was new; free means it was already registered.

Accept `username` at sign-up only with the documented alternative contract (auto-sign-in with an honest `409` on duplicates):
- Body: `{ email, password, name?, username? }`, username validated as below and stored in lowercase
- Return 409 for a taken username or a taken email. Tell the two apart by **which** unique constraint fired, never by the message text, and let any other database error be a 500

**POST /api/auth/sign-in** — accept username OR email:
- Body: `{ email?, username?, password }`, exactly one identifier, all of them checked to be strings
- Look up user by the provided identifier, then run the *same* handler as email sign-in: one password verification on every path (against the dummy hash when nobody matched), `emailVerified` required, one generic 401 for everything (do not reveal which field failed), and `completeSignIn(userId, 'password')` at the end, so the account-status and 2FA gates cannot be skipped by typing a handle instead of an address

**PATCH /api/auth/user/username**
- Requires a session (an API key gets 403) — and, because a username is a sign-in identifier here, recent authentication: `authenticatedAt` at most 15 minutes old, or a step-up (see the sudo-mode row in `skills/security-best-practice/rules/session-security.md`)
- Body: `{ username }`
- Validate username: 3-32 chars, alphanumeric + underscores only, case-insensitive; store it in lowercase
- If the project runs **immutable usernames** (see Implementation Rules), this endpoint only *sets* a username on a row that has none: the update carries `AND username IS NULL`, and no row changed is the 409. Checked beforehand instead, two overlapping requests both find it empty and the second replaces the first
- In one transaction lock the user row, re-read the calling session (401 if it is gone) and update username. Return 200 with updated user
- Return 409 if username already taken — decided by the unique constraint on the write, not by a lookup before it

## Implementation Rules

- Usernames are case-insensitive — always store and compare in lowercase
- Allowed characters: a-z, 0-9, underscore (_)
- Length: 3-32 characters
- Reserved usernames: block "admin", "root", "system", "null", "undefined", "api", "auth" etc.
- Sign-in works with either email or username. If the UI has a single box, decide which one was typed by checking for "@"
- Generic error messages on sign-in — do not reveal whether the username exists
- Username changes should be rate-limited (e.g., once per 24 hours)
- **Decide up front whether usernames are mutable.** If a username is ever used as a stable reference — profile URLs, `@mentions`, ACL entries, API paths, anything another user or system stores — offer an *immutable* mode: it can be set once (on a row that has none) and never changed. A rename releases the old handle to whoever registers it next, and every stale reference — bookmarks, mentions, sharing links, an allow-list — silently follows the new owner. If you do allow renames, hold the old handle unavailable for a reclaim window (14–30 days), never re-issue it to another account inside that window, and log the change
- The display form is cosmetic. If you keep a `displayUsername`, it is set from the same input as `username`, validated with the same character rules, and never consulted for lookup, uniqueness, or authorization; drop the column entirely if you have no UI that shows it

## Best Practices (Industry Consensus)

- **Case handling**: GitHub, Discord, and most platforms store usernames case-insensitively. Store a lowercase canonical form for lookups, but optionally preserve display casing separately (`displayUsername`) — better-auth 1.7 lets you disable that separate field entirely, which is the right default when nothing renders it
- **Reserved words**: Block platform-sensitive slugs (`admin`, `root`, `system`, `api`, `auth`, `www`, `mail`, `support`, `help`, `null`, `undefined`, `login`, `signup`). GitHub maintains a list of ~100 reserved names
- **Uniqueness enforcement**: Use a unique index on the lowercase form at the database level, not just application validation
- **Homograph protection**: Consider blocking confusable characters (e.g., Cyrillic "а" vs Latin "a") or restrict to ASCII. GitHub and most platforms restrict to `[a-zA-Z0-9-]`
- **Change policy**: GitHub allows username changes but the old username becomes available to others after a grace period. Rate-limit changes (1 per 24 hours) and consider a 14-day reclaim window — or make usernames immutable (better-auth 1.7 added `immutableUsername`) when they are used as identity references anywhere outside the profile page
- **Enumeration prevention**: The sign-in endpoint must return the same error for wrong username vs wrong password (OWASP). A separate "check username availability" endpoint is acceptable but should be rate-limited

Sources: [GitHub Username Policy](https://docs.github.com/en/account-and-profile/setting-up-and-managing-your-personal-account-on-github/managing-user-account-settings/changing-your-github-username), [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
