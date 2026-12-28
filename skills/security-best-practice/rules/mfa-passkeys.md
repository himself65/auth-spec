---
title: MFA, TOTP, Passkeys / WebAuthn
impact: HIGH
tags: mfa, 2fa, totp, webauthn, passkey, recovery-codes, step-up, device-trust
---

## MFA, TOTP, Passkeys / WebAuthn

**Impact: HIGH**

MFA closes the "stolen password" attack class — but only if enrollment, recovery, and step-up flows don't themselves become bypasses. Passkeys / WebAuthn are the strongest modern option and should be the default for new systems.

### Checklist — General MFA

| Check | Requirement |
|-------|------------|
| Prefer phishing-resistant factors | Passkeys (WebAuthn) and hardware keys (FIDO2) are phishing-resistant. TOTP and push notifications are **not** — they can be relayed in real time. SMS is the weakest. |
| MFA not bypassable by alternate flows | **Every** sign-in path enforces MFA once enabled: password, magic link, email/SMS OTP, OAuth callback, "forgot password" or verify-email auto-sign-in. The reliable form is one session-minting function (`completeSignIn(userId, method)`) that returns a session or a 2FA challenge; wherever a handler inserts its own session row, whoever holds the mailbox or SIM skips the second factor. Run it *after* any pre-account-hijack strip, or a planted TOTP row locks out the real owner. Legitimate exemptions: a passkey whose user verification was required **and** checked; a federated IdP, as an explicit per-provider opt-in. A code sent to a channel is not a second factor when that channel was the first. |
| Nothing "signed in" happens while the challenge is pending | Guest-account merge, handoff/authorization codes, trusted-device cookies, "new sign-in" mail and last-login stamps run only once a full session exists. better-auth issued a desktop sign-in code from the pre-challenge session, redeemable without the second factor (GHSA-9p5w-h4pr-fcrc). |
| Step-up for sensitive actions | The freshness rule in `session-security.md` (`authenticatedAt` ≤ 15 min, else re-prompt) covers password/email/phone change, MFA factor and passkey add/remove, linking or unlinking a provider, payment changes and API key creation. When the account has MFA, the re-prompt asks for the second factor, not the password alone. |
| Recovery codes | Generate 8–10 one-time codes (≥ 64 bits entropy each) at MFA enrollment. Show once. Store **hashed** server-side. Invalidate after use — remove/mark only the consumed code and leave the remaining entries byte-for-byte untouched; re-serializing the set through a different encoding/encryption than enrollment used corrupts every remaining code. Codes kept as one list need a compare-and-swap (`SET backup_codes = $new WHERE user_id = $1 AND backup_codes = $old`) or one row per code, deleted with the row count checked; otherwise two concurrent sign-ins spend one code twice. |
| Account recovery ≠ "contact support" as a bypass | Document recovery: identity verification + cooling-off period. Never let support bypass MFA without verification + audit log. Advertise the delay publicly so attackers know it's not exploitable. |
| MFA enrollment requires re-auth | Adding or removing a factor or passkey requires *recent authentication* — `authenticatedAt` ≤ 15 min, or a step-up with an existing factor, or, when there is none yet, the password or a fresh OTP to the proven identifier — checked server-side on the options leg and again on the verify leg. The **first** passkey is the case to get right: there is nothing to confirm with yet, so an old stolen session would enrol its own and pass every later confirmation. A just-signed-in user needs no second prompt. The transaction that stores the factor locks the user row and re-reads the calling session (`FOR SHARE`), or an enrolment already past these checks lands just after a password reset and outlives it. Removing a factor or passkey also ends the user's other sessions (`session-security.md`), and the check that another way in is left runs after the lock. Send a confirmation email. |
| Enrollment requires a proven identifier | Adding or removing a factor or a passkey, linking or unlinking a provider, and creating an API key require the account's **proven primary identifier** — `emailVerified` for an email account, `phoneVerified` for a phone-only one (a row whose `email` is NULL or a non-routable `*.placeholder.invalid` synthetic) — not merely a live session. A session issued at sign-up on an identifier its owner has not yet claimed lets whoever planted it enrol persistence that survives password reset — and a passkey needs no session at all to use. Re-auth and session freshness do not cover this: the planted session is both authentic and fresh. |
| 2FA challenge state | The state between password-ok and second-factor-ok is its own short-TTL (≤ 5 min), single-use credential scoped exclusively to the challenge endpoint — every other endpoint rejects it. Completing the challenge must consume it **atomically** (concurrent verifies mint at most one session) and issue a **new** session token — rotation on the privilege boundary, never an in-place upgrade of the pending token. An expired challenge fails closed. |
| Rate-limit verification | See `rate-limiting.md` — MFA verification must be throttled per account and per IP. A cap scoped to one challenge bounds nothing on its own: the attacker abandons the challenge, signs in again, and draws a fresh budget. Run both — a per-challenge cap (~5 codes, cancels the challenge) **and** an account-scoped failure counter (~10 → 15-min cool-off, 429 + `Retry-After`), each reserved with one conditional write *before* the code is compared (`token-lifecycle.md`, attempt cap; the write that reaches the cap also sets the lock, `rate-limiting.md`). The account counter is **shared across every enrolled factor** — TOTP, backup codes, emailed/SMS codes — so alternating factors can't multiply the budget. Reset on success. Lock on the sign-in path only, never on re-verification from a valid session. |
| Trusted device | "Remember this device" is a server-side row: a hashed random token **and** the user id, with an expiry (≤ 30 days) that rotation carries forward instead of renewing. Insert it in the transaction that creates the session, under its lock on the user row; inserted after that commit, it can miss a password reset's delete and skip the second factor afterwards. Look it up after the primary factor with the user id *that sign-in* proved, never one read from the cookie. Delete all of a user's rows on MFA disable or re-enrolment, password change or reset, and sign-out-everywhere. It skips the sign-in challenge only, never a step-up. A client-readable flag, or a signed cookie with no server record, is a finding: nothing can revoke it. |
| Audit log | Log MFA enroll/remove, factor use, recovery-code use, "sign out all other sessions", and email them to the user. |

### Checklist — TOTP (RFC 6238)

| Check | Requirement |
|-------|------------|
| Secret length | ≥ 160 bits (20 bytes) of entropy, base32-encoded. |
| Algorithm | SHA-1 is still the RFC default for compatibility; SHA-256 is fine if your authenticator app supports it. |
| Time window | Accept ±1 time step (30s default) to tolerate clock drift. No more — wider windows weaken security. |
| Replay prevention | A code verifies once (RFC 6238 §5.2). Track the highest accepted time step per user and claim the matched step in **one conditional write** (`SET last_used_step = $s WHERE … AND (last_used_step IS NULL OR last_used_step < $s)`); zero rows is a replay, answered like a wrong code. Applies to every endpoint that accepts a code: challenge, step-up, disable, enrollment confirmation. |
| Secret storage | Encrypted at rest. Never returned to the client after enrollment. |
| Enrollment confirmation | Require the user to enter a code from the QR before activating TOTP — otherwise users lock themselves out. Gate sign-in's 2FA requirement on the *activated* flag, never on the mere existence of a TOTP-secret row: an abandoned half-enrollment must not demand a factor the user never finished setting up. |

### Checklist — WebAuthn / Passkeys

| Check | Requirement |
|-------|------------|
| Relying Party ID | `rpId` is a configured constant: your registrable domain (`example.com`) if passkeys must work across subdomains, a narrower host only if they deliberately do not. Never a public suffix. |
| `origin` check | On verification, `clientDataJSON.origin` must be in a **configured** allow-list of exact origins, scheme and port included (`https://app.example.com`; `android:apk-key-hash:…` for an Android app; localhost in development only). No wildcards, not derived from the RP ID, and never taken from the request's `Origin`, `Host` or `X-Forwarded-Host`: the caller would choose what it is checked against (better-auth GHSA-gv75-j3v8-3crm), and this check is what keeps out a compromised sibling subdomain, which can also produce assertions for the RP ID. An empty list refuses the ceremony. |
| Challenge | Server-generated random challenge (≥ 128 bits). One-time use — consumed with a single atomic read-and-delete (`DELETE … RETURNING`, KV `getAndDelete`) *before* the ceremony is verified, so two concurrent submissions of one response cannot both mint a session and a failed attempt asks for fresh options. Bound to the session / short TTL (≤ 5 min). |
| User verification (UV) | For passkey-only login, require `userVerification: "required"` **and** reject a response without the UV flag, at registration and at authentication: the option is only a request to the browser, and verifier libraries differ in their default, so pass `requireUserVerification: true` or its equivalent. `preferred` is fine if the passkey follows a password, or if an assertion without UV counts as one factor and goes to the 2FA challenge. Tightening a live system locks out passkeys on authenticators without UV: leave those users another way in to re-register. |
| Attestation | `attestation: "none"` is fine for consumer apps. Use `"direct"` + attestation verification only if you need to restrict to specific authenticator vendors. |
| Credential ID storage | Store the credential's ID, public key, sign counter, transports, and backup-state. The credential ID is globally **unique**: a usernameless sign-in looks it up with no user id. Refuse to register one that already exists. |
| Sign counter | If the authenticator reports a counter, reject on counter regression (indicates cloning). Resident-key / synced passkeys often report 0 — don't treat 0 as regression. The check is **one conditional write in the transaction that inserts the session**, after the lock on the user row: `UPDATE passkey SET counter = $new WHERE id = $1 AND user_id = $2 AND (counter < $new OR (counter = 0 AND $new = 0))`. Zero rows is a 401: the passkey was removed meanwhile, or its counter has moved on. With a compare followed by an unconditional update, a passkey the owner has just removed still opens a session, and an original and its clone both pass. Reading the passkey row `FOR SHARE` before that write is a deadlock when one passkey signs in twice at once. |
| Multiple passkeys per user | Allow users to register ≥ 2 passkeys (primary + backup). A single-authenticator lockout is a common support issue. |
| Conditional UI / autofill | Use `mediation: "conditional"` for the nicer passkey UX, but never depend on the UI for security — always re-verify server-side. |
| Discoverable credentials (resident keys) | Prefer `residentKey: "required"` for passkey sign-in without a username step. |
| Passkey + password downgrade | Once a user has passkeys, consider disabling password sign-in or gating it behind an extra factor. Otherwise the weakest factor still sets the security level. |

### Incorrect

```typescript
// BAD: TOTP — no replay tracking, too-wide window
function verifyTotp(secret, code) {
  for (let w = -5; w <= 5; w++) { // 10 steps!
    if (totp(secret, nowStep() + w) === code) return true;
  }
  return false;
}
```

```typescript
// BAD: password reset skips MFA
async function confirmReset(token, newPassword) {
  const userId = await consumeResetToken(token);
  await setPassword(userId, newPassword);
  await createSession(userId); // no MFA step — takeover complete
}
```

### Correct

```typescript
// GOOD: TOTP with a tight window; each step is claimed once, atomically
async function verifyTotp(user, code) {
  const now = nowStep();
  const step = [now + 1, now, now - 1].find((s) => constantTimeEq(totp(user.totpSecret, s), code));
  if (step === undefined) return false;
  const claimed = await db.user.updateMany({
    where: { id: user.id, OR: [{ totpLastUsedStep: null }, { totpLastUsedStep: { lt: step } }] },
    data: { totpLastUsedStep: step },
  });
  return claimed.count === 1; // 0 = replay, or a concurrent request won
}

// GOOD: every sign-in path ends here; no handler inserts its own session
async function completeSignIn(userId, method, tx) {
  const [user] = await tx.$queryRaw`SELECT id, banned, totp_enabled FROM users WHERE id = ${userId} FOR SHARE`;
  if (!user || user.banned) throw new HttpError(401, 'Invalid credentials');
  // Under this lock, here or in the caller: look again at what proved the sign-in (password
  // hash, linked account, passkey counter write) and refuse if it changed. See session-security.md
  // 'passkey' is exempt only because that handler requires and checks UV
  if (user.totp_enabled && method !== 'passkey') {
    return { status: 'mfa_required', pendingId: await issuePendingMfaSession(tx, userId) };
  }
  // Private insert. Its one other caller is the 2FA challenge handler, once it has re-read
  // the user row as above and consumed the challenge in the same transaction
  return createSession(tx, userId, { authenticatedAt: new Date() });
}
// Password reset mints nothing: the user signs in again, through this gate
// (transactional confirmReset in token-lifecycle.md).
```

### References

- [OWASP Multifactor Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html)
- [RFC 6238 — TOTP](https://datatracker.ietf.org/doc/html/rfc6238)
- [W3C WebAuthn Level 3](https://www.w3.org/TR/webauthn-3/)
- [passkeys.dev — Developer guidance](https://passkeys.dev/)
- [FIDO Alliance — FIDO2 specs](https://fidoalliance.org/specifications/)
