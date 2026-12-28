---
title: Short-Lived Token Lifecycle
impact: HIGH
tags: email-verification, password-reset, magic-link, otp, invitation, token, one-time-use
---

## Short-Lived Token Lifecycle

**Impact: HIGH**

Email-verification links, password-reset links, magic links, OTPs, invitation tokens, and 2FA sign-in challenges are all variants of the same primitive: a server-issued token a user presents to perform an action. Getting any of them wrong turns "forgot my password" into "take over any account".

### Checklist — Common

| Check | Requirement |
|-------|------------|
| Generation | Cryptographically random, ≥ 128 bits entropy (32 hex / 22 base64url). For numeric OTP: 6–8 digits. Never time-derived, sequential, or predictable. |
| Storage | Store a **hash** of the token (SHA-256) server-side, not the raw token. Look it up by that hash (see *Constant-time lookup*). A DB dump must not yield reusable tokens. |
| One-time use | Mark consumed on first successful use — **atomically**. Use a single conditional write (`UPDATE … WHERE token_hash = ? AND consumed_at IS NULL`, or `DELETE … RETURNING`) and proceed only when exactly one row changed. A find-then-update sequence is a race: concurrent requests both pass the check and the token is consumed twice (two sessions from one magic link, one reset link changing the password twice). Subsequent attempts fail even within the TTL. A token or challenge kept in a KV store is consumed with one `getAndDelete` (Redis `GETDEL`), never `get` then `delete`. |
| Order of operations | Everything that can reject or is slow — shape and size checks, password policy, breach check, hashing — runs **before** the consume; the atomic consume and the state change then share **one transaction**. A user error must not burn the link, and a failed write or revocation must roll the consume back, never leave a new password beside the attacker's live session. A *refused proof* (the address changed since issuance) is not an error: commit the consume, change nothing else. Rejecting an unknown or expired token up front, before paying for a hash, is safe for a ≥ 128-bit random token; a 6-digit code must reserve an attempt instead (see the attempt cap below). |
| Short TTL | Reset: ≤ 30 min. Email verification: ≤ 24 h. Magic link: ≤ 15 min. OTP: ≤ 10 min (shorter is better). Invitations: ≤ 7 days. Enforce server-side — don't trust a JWT `exp`. |
| Scope binding | Token stores the `userId` (and `action` — "reset", "verify", "invite"). Reject cross-type use (a "verify" token cannot complete a reset). |
| Invalidate on state change | Using a reset token, or changing the password or email, invalidates every other outstanding token that could still **open or change** the account: reset links, magic links, OTPs, pending 2FA challenges, change-email links, handoff and device codes. Requests that only sign out the other browsers (MFA on or off, a new phone number, a removed passkey or linked account, "sign out other devices") end at least what such a browser could have prepared: pending challenges, trusted devices, change-email links, handoff and device codes. A link mailed to the owner's own address may stay there, and a leftover confirm-your-email token for the same address is harmless. |
| Delivery channel binding | Where an account's email can change, the token row stores the `userId` *and* the address it was sent to. Resolve the account by that `userId`, and require its current email to still equal that address at consumption. Looking the account up *by address* is not the same check: an address that was released and registered by someone else resolves to their account. A sign-in link or code keyed by the address alone is acceptable if changing an address deletes those sent to the old one. |
| Bind async proofs to the value proved | When ownership is proved by an external round trip (DNS TXT, `.well-known` fetch, SMS/email echo, webhook callback), the write that records the proof must name the proven value **and** the row's immutable primary key: `UPDATE … SET verified = true WHERE id = $1 AND domain = $2`. Guarding on a re-registrable business key (`providerId`, slug) lets the record be deleted and re-registered mid-flight. Zero rows changed means the subject mutated: discard the proof, return `409`, do not retry the write. Any update to the proven value clears the verified flag in the same statement. |
| Proof outranks pre-existing credentials | When a magic link, an OTP, a mailed password reset or a provider's verified email proves control of an identifier and resolves to an **existing, never-verified** account, delete that account's credentials and revoke its sessions *before* marking it verified and issuing the session — one transaction, gated on the verified flip as a conditional write. Otherwise a password planted on the unverified row (open registration + enumeration-safe sign-up) survives the owner's first sign-in: pre-account hijacking, CWE-287. Requiring verification before password sign-in does not help — the passwordless proof is what lifts that gate. The confirm-your-email link that sign-up itself mails is exempt; it confirms the password that same sign-up set. A confirmation link that anyone can have sent again is not: the owner, told to check their mail, asks for a new one and so activates a stranger's password. Send a choose-a-password (reset) link there instead. **Audit it from the schema, not by analogy:** what a planted row can carry is whatever the user model can hold — read the schema/migrations for passkey, TOTP, linked-account, API-key, trusted-device and OAuth/MCP grant tables and the flows that attach them. A password reset that replaces the only credential the model has leaves nothing to strip; a magic-link or OAuth sign-in that adopts the row and leaves `passwordHash` untouched is the bug. |
| Rate-limit issuance | See `rate-limiting.md`. Cap requests per account, per IP, and global — both to prevent enumeration and to prevent email/SMS bombardment. |
| Constant-time lookup | Look tokens up by their hash, so a comparison never runs on the raw value, and give unknown, expired and consumed tokens the same response. |
| Don't log tokens | No raw tokens in application logs, error logs, or third-party error trackers. Log only the token ID (a non-sensitive UUID) for support. Storage keys end up in logs too: key KV entries by `sha256(token)`, and log a store failure without its key, value or raw error object (`error-handling.md`). |
| Don't put tokens in URL fragments that then POST | A token in `?t=...` ends up in browser history, Referer, and analytics. Mitigate: strip from `Referer` (`Referrer-Policy: no-referrer` on reset pages), redirect away from the token URL once consumed, and keep TTL short. If that reset page submits an **HTML form** rather than `fetch()`, `no-referrer` also nulls its `Origin` — the form's CSRF gate must accept `Sec-Fetch-Site: same-origin` or it will 403 the reset it was protecting (`csrf-protection.md`). |

### Checklist — Password Reset

| Check | Requirement |
|-------|------------|
| Response uniformity | "If an account exists with that email, we sent a reset link" — identical response whether or not the account exists. See `error-handling.md`. |
| Revoke everything that opens the account | On successful reset, in the transaction that writes the password, revoke **every** session for that user and whatever else lets someone back in without the new password, where the app has it: refresh tokens and OAuth/MCP grants including unredeemed authorization codes, trusted devices, unredeemed handoff codes, claimed or approved device codes, pending 2FA challenges, organization invitations this user sent that nobody has accepted, other outstanding tokens (see *Invalidate on state change*). A password change (which keeps the calling session) and a ban end the same list. Key on the user id, since a grant made during the compromise may hang off no live session (better-auth fixed this in the 1.8 beta). Do not silently delete a verified account's passkeys, API keys, linked accounts or phone number; list them in the notification below. |
| Require MFA after reset | If the account has MFA, enforce it after password reset before issuing a session — or issue none and send the user to sign in. See `mfa-passkeys.md`. |
| No password leak in the URL | The link carries the reset token, not the new password. The new password is submitted via POST over HTTPS. |
| Notify on completion | Send an email to the user's current address when a reset completes. Include IP/UA and a "wasn't me" link. |

### Checklist — Email Verification / Change

| Check | Requirement |
|-------|------------|
| Something must set the flag | If the schema carries a verified flag, exactly one kind of event may set it: proof of control over the address at that moment — a consumed verification link, a completed reset by mailed link, a magic-link / email-OTP sign-in, a change-email link opened from the new inbox, or a strictly parsed `email_verified` for that address from a provider the operator configured, never from one that a user or tenant registered (`oauth-oidc.md`). A flag nothing can set is permanently `false`, and every gate that reads it (org invitations, step-up, recovery) fails closed without ever saying so. |
| Reap unverified accounts | In an app that requires verification before first use, an account whose address was never verified is deleted on a short TTL (24–72 h, never shorter than the verification link's TTL). Where unverified users may use the app (auto-sign-in sign-up), a reaper deletes people with data: that is a product decision to raise, not a finding, and the strip in *Proof outranks pre-existing credentials* is the defence. For an app already live see "retroactive gate" in `SKILL.md`. An unverified row holding an address is a reservation an attacker can make against any address — the precondition for pre-account hijacking. Carve-out: a row that reserves no address — `email` NULL or a `*.placeholder.invalid` placeholder — survives on whatever identifier it did prove (`phoneVerified`). A row holding a real, unverified address is reaped regardless of any other proof; only verifying that address saves it. |
| Pending email change | Store the new email separately until verified. Don't update the primary email until the new address confirms. |
| Verify both sides on email change | Send a "you requested to change" notice to the **old** email (with a cancel link), and a "confirm" link to the **new** email. Otherwise an attacker who temporarily controls the session can silently change email. |
| Email-change token: bind and scope | The token has its own purpose (`change-email`) and stores `userId`, the current address and the new one. Issue it in a transaction that locks the user row and re-reads the calling session: the link goes to an inbox the caller chose, so one stored just after a password reset hands the account to the intruder the reset was for. Redeem with one conditional write, `SET email = $new WHERE id = $userId AND email = $current`: resolving the account by the old address lets a stale link act on whoever registered that address since (better-auth GHSA-hwq2-v29r-p69r). If the new address was taken meanwhile, answer like an expired token; if a different user is signed in, reject. Redemption **never creates a session** — it proves an inbox, not the account. Only the link delivered to the new address proves that address; a step that merely approves from the old one carries `emailVerified` over unchanged, and if it was false, the new address gets an ordinary verification link. |
| Email change invalidates tokens/sessions | On completion, revoke the user's other sessions (all of them if the link was opened signed out), every pending reset/verification token, magic links and codes for the old address, pending 2FA challenges, trusted devices, and handoff and device codes. Linked accounts, passkeys and API keys stay, so list them in a mail to the owner: one attached through the old address still signs in. |
| Changing a verified value voids its proof | A verified flag is a claim about the value stored at that instant, not a property of the row. Prefer the pending-change pattern above; where a value can still be edited directly (admin tool, profile `PATCH`, imported record), the write that changes `email` or any other attribute you later trust must set its verified flag to `false` in the **same statement** — not in a follow-up query an early return or a crash can skip. Stronger: key the proof to the value (a row per `(userId, normalizedValue)`) so a new value cannot inherit an old proof. One flag must never cover a **list** of values — proving one entry marks them all trusted, and an entry added later inherits the proof. |
| No unproven number in a unique phone column | If `phoneNumber` is unique and signs people in, clearing the flag is not enough: a stored claim is a reservation, so anyone could park a victim's number on their own row and lock the owner out of phone sign-in (better-auth GHSA-q747-mqgr-4gh7). The pending number lives on the code row with the requesting `userId`; the number and `phoneVerified = true` are written together after the code is consumed; sign-up, profile and IdP-mapping input can set neither. An unverified *contact* number belongs in a separate, non-unique column. Password reset by SMS acts only on a verified number and otherwise sends nothing behind the same 200. |

### Checklist — Magic Link

| Check | Requirement |
|-------|------------|
| Same-device requirement (optional) | Consider binding the link to a device cookie set at request time. The link only works in the same browser that requested it. Blocks phishing where the attacker gets the user to click their link. |
| Short TTL | ≤ 15 min. Magic links should not outlive their intended use. |
| Signal phishing | If a user opens a magic link they didn't request, show "You're signing in as X" and require an explicit click (not auto-login). |
| Magic link + passkey | For security-sensitive apps, disable magic link if passkeys are enrolled. |

### Checklist — OTP / Verification Codes

| Check | Requirement |
|-------|------------|
| Length | 6 digits is the UX floor; 8 digits for higher-value flows. With a 5-attempt lockout, 6 digits is tolerable. |
| Attempt cap | Invalidate the code after ~5 attempts. Don't just block further requests — the code must be **dead**. **Reserve the attempt, then compare**: `UPDATE … SET attempts = attempts + 1 WHERE id = $1 AND attempts < 5 AND expires_at > now() RETURNING code_hash`; no row means the submitted code is never looked at. In a KV store, `increment` first and decide on the returned value. Counting after a mismatch stops nothing: a parallel burst is compared while the counter still reads 0. An endpoint that only answers "is this code right?" is a guess too: it spends from the same counter and leaves a correct code usable (better-auth GHSA-2f9c-7xj7-gh55). |
| Single outstanding code | Issuing a new code invalidates the previous one, held by the database: a unique constraint on `(purpose, target)` and one upsert that replaces id, hash, expiry and `attempts = 0`. Delete-then-insert leaves two live codes, each with its own budget, when two sends overlap. The attempt and the consume name the row they read (`id AND code_hash`), so a slow check of the old code cannot spend or remove the new one (better-auth #12893, #12956). Never write a consumed code back. Resetting attempts on resend is safe only behind a per-target send limit. |
| Channel | Email/authenticator > SMS. SMS is vulnerable to SIM swap and pumping (see `rate-limiting.md`). |
| Cross-channel prevent | A code sent via email is not usable to verify a phone number, and vice versa. Bind `(code, target, channel)`. |

### Incorrect

```typescript
// BAD: raw token in URL stored in plain text, no expiry, no one-time use
const token = crypto.randomUUID();
await db.resetToken.create({ data: { token, userId } });
sendEmail(`https://example.com/reset?token=${token}`);

// Later — found it? Great, let them set a password.
async function confirmReset(token, newPassword) {
  const row = await db.resetToken.findUnique({ where: { token } });
  if (!row) throw new Error('invalid');
  await setPassword(row.userId, newPassword);
  // row not deleted — token is reusable forever
}
```

### Correct

```typescript
// GOOD: hashed storage, one-time, short TTL, invalidated on use, sessions revoked
function requestReset(email) {
  // Off the response path (queue, waitUntil; errors are logged), so neither
  // latency nor failure tells a registered address from an unknown one.
  runInBackground(() => issueReset(email));
  return { status: 'ok' };
}

async function issueReset(email) {
  const user = await db.user.findUnique({ where: { email } });
  if (!user) return;
  const raw = crypto.randomBytes(32).toString('base64url');
  const tokenHash = crypto.createHash('sha256').update(raw).digest('hex');
  await db.$transaction(async (tx) => {
    // Without the lock two requests both delete, then both insert, and two links work.
    await tx.$queryRaw`SELECT 1 FROM users WHERE id = ${user.id} FOR NO KEY UPDATE`;
    await tx.resetToken.deleteMany({ where: { userId: user.id } }); // invalidate siblings
    await tx.resetToken.create({
      data: { userId: user.id, email: user.email, tokenHash, expiresAt: new Date(Date.now() + 30 * 60_000) },
    });
  });
  await sendEmail(user.email, `https://example.com/reset?t=${raw}`);
}

async function confirmReset(raw, newPassword) {
  const invalid = () => new HttpError(400, 'Invalid or expired link');
  const tokenHash = crypto.createHash('sha256').update(raw).digest('hex');
  const live = () => ({ tokenHash, consumedAt: null, expiresAt: { gt: new Date() } });

  // Everything that can reject or is slow goes first: none of it burns the token.
  if (newPassword.length < 8 || newPassword.length > 128) {
    throw new HttpError(400, 'Password does not meet requirements');
  }
  const found = await db.resetToken.findFirst({ where: live() }); // junk never costs a hash
  if (!found) throw invalid();
  if (await isBreached(newPassword)) throw new HttpError(400, 'Password appears in known breaches');
  const passwordHash = await hashPassword(newPassword);

  const userId = await db.$transaction(async (tx) => {
    // The user row before the token, like every other write to this user, or two of them deadlock.
    await tx.$queryRaw`SELECT 1 FROM users WHERE id = ${found.userId} FOR NO KEY UPDATE`;
    // Still the gate: of two concurrent requests, exactly one sees count === 1.
    const consumed = await tx.resetToken.updateMany({ where: live(), data: { consumedAt: new Date() } });
    if (consumed.count !== 1) return null;
    const row = await tx.resetToken.findUniqueOrThrow({ where: { tokenHash } });
    // Credential before sessions, so an in-flight sign-in cannot slip between them.
    const changed = await tx.user.updateMany({
      where: { id: row.userId, email: row.email }, data: { passwordHash },
    });
    if (changed.count !== 1) return null; // address changed since issuance: token stays spent
    await tx.resetToken.deleteMany({ where: { userId: row.userId, consumedAt: null } });
    // …plus the rest of "Revoke everything that opens the account", if the app has it: magic links
    // and sign-in codes for this address, OAuth/MCP grants, trusted devices, pending challenges…
    await tx.session.deleteMany({ where: { userId: row.userId } }); // last
    return row.userId;
  });
  if (!userId) throw invalid();
  runInBackground(() => notifyPasswordChanged(userId)); // after commit; no session is minted
}
```

### References

- [OWASP Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html)
- [OWASP Authentication Cheat Sheet — Password Recovery](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html#password-reset)
- [NIST SP 800-63B — Memorized Secret Verifier Recovery](https://pages.nist.gov/800-63-4/sp800-63b.html)
- [Sudhodanan & Paverd — "Pre-hijacking Attacks on Web User Accounts" (USENIX Security 2022)](https://www.usenix.org/conference/usenixsecurity22/presentation/sudhodanan)
