---
title: Error Handling & Information Leakage
impact: CRITICAL
tags: enumeration, timing-attack, stack-trace, generic-errors, side-channel
---

## Error Handling & Information Leakage

**Impact: CRITICAL**

Verbose error messages and inconsistent response behavior leak whether accounts exist, what tech stack is used, and internal implementation details — all of which help attackers. The fix is not just the error body: attackers also observe **status codes, response timing, and response size**.

### Checklist

| Check | Requirement |
|-------|------------|
| Generic auth errors | Sign-in failure must return generic "Invalid email or password" — never "User not found" or "Wrong password". |
| Status-code symmetry | "User not found" and "wrong password" must return the same HTTP status (both 401). Attackers distinguish 401 vs 404 just as easily as text. |
| Response-size symmetry | The "no such user" and "wrong password" branches, and both branches of any always-200 endpoint, should return similarly sized bodies. Differing sizes leak state even with identical text. |
| Sign-up enumeration | Two honest contracts exist. **Opaque** (create-auth's default): a created and a duplicate sign-up answer the byte-identical `200` with no user object, id, token or cookie, and hash the password on both; the new address gets a confirmation link, the existing one a "someone tried to sign up, you already have an account" notice or, if nobody has confirmed it yet, a choose-a-password link (*Proof outranks pre-existing credentials* in `token-lifecycle.md`). **Auto-sign-in**: mint the session, answer duplicates with a rate-limited `409`. That reveals registration openly — a product choice to note, not a vulnerability. The finding is the **hybrid**, auto-sign-in plus a fake token or user id for duplicates: it looks uniform, but one `GET /session` with that token answers 401 only when the address was taken. |
| Unverified sign-in | Behind an opaque sign-up, a correct password on an unverified account gets the same 401 as a wrong one. Otherwise an attacker signs up with the target's address, then signs in with that password: "please verify your email", or a session, means the address was free. Offer "did not get the link?" to everyone on the sign-in page, and let it mail a choose-a-password link, not another confirmation link. With an honest-409 sign-up a distinct message leaks nothing more. |
| Password reset enumeration | Always respond "If an account exists, we sent a reset email" — never confirm whether the email is registered. |
| Work done only for existing accounts | On every endpoint that answers alike for known and unknown addresses (reset, verify-email send, magic link, OTP send, opaque sign-up), token issue and mail run on only some branches, so an awaited send is slower and an uncaught store or transport error answers 500 for exactly those addresses. Do both off the response path, after any commit they depend on — a queue, `waitUntil`, a background task the runtime guarantees to finish, not a bare floating promise on serverless — and log failures instead of returning them. If you cannot defer, pad every branch, errors included, to one fixed floor. |
| Verify-step ordering | On an endpoint taking an identifier plus a server-issued secret (OTP, magic link, reset token), verify the secret first and load the account afterwards. A `findUserByEmail` → 404 placed ahead of the token check is an existence oracle no error wording can fix. Once possession is proven, a specific "no such account" leaks nothing. (Password sign-in is the exception — the hash lives on the user row; use the dummy-hash trick instead.) |
| Authorize before state-dependent validation | On an authenticated endpoint, evaluate the caller's permission on the target **before** validating the body against server state — whether the requested role exists, whether the member/org/record exists, whether a value is already taken. A validation error returned to a caller who is not allowed to make the request at all is an oracle: a non-admin learns which roles and members exist from the difference between "unknown role" and 403 (better-auth 1.7 reordered `updateMemberRole` this way). Pure shape checks (schema parse, size limits) may run first — they reveal nothing about state. Unauthorized callers get one uniform 403 (or 404 for resources whose existence is itself sensitive) regardless of body content. |
| Forgot-username / email-exists UX | The "check if email is available" UX at sign-up does leak enumeration. If you ship it, rate-limit it aggressively and CAPTCHA-gate it. |
| Stack traces | Production error responses must never include stack traces, SQL errors, internal paths, or library versions. Log server-side; return opaque error IDs to the client for support. |
| Timing attacks — password | Use constant-time verify (bcrypt/argon2 `verify` is constant-time), and run **exactly one** verification on every path: the stored hash, or a dummy when the user or their password is missing. Generate the dummy at boot with the same algorithm and cost; a truncated or malformed literal makes `verify` throw or return early and becomes the oracle. Check that email and password are strings before the lookup, or a malformed body fails differently for accounts that exist. |
| Timing attacks — tokens | A secret looked up by its SHA-256 in an indexed column needs no further comparison. Where code does compare a secret in memory (CSRF token, HMAC, a stored OTP or API-key hash after the row was read), use `crypto.timingSafeEqual` / `hmac.compare_digest`, never `==` / `===`. |
| Side-channel via rate-limit responses | If your 429 appears only when the account exists, attackers enumerate via the rate-limit. Apply the limiter uniformly. |
| Verbose headers | Strip `X-Powered-By`, `Server`, framework-version headers. |
| Debug mode | Verify debug/dev mode is off in prod: Django `DEBUG=False`, Rails `config.consider_all_requests_local=false`, Express `NODE_ENV=production`, Next.js `next build` not `next dev`. |
| Source maps | Don't ship production JS source maps unless they're behind auth. They reveal original file paths and logic. |
| Error IDs for support | On 500s, return `{ error: "Internal server error", errorId: "<uuid>" }` and log the UUID server-side. Lets support correlate without leaking internals. |
| Errors carry secrets | Do not log a store or ORM error object as-is, even server-side: ORMs put bound values in the message and some KV clients attach the failed command, so one timeout prints live session tokens (better-auth #12969, #12317). Log the operation and the error's name and code. |

### Incorrect

```typescript
// BAD: leaks whether email exists (text + status + timing)
const user = await db.user.findUnique({ where: { email } });
if (!user) return res.status(404).json({ error: "User not found" });
const ok = await bcrypt.compare(password, user.passwordHash);
if (!ok) return res.status(401).json({ error: "Wrong password" });
```

```python
# BAD: stack trace in response
except Exception as e:
    return jsonify(error=str(e), trace=traceback.format_exc()), 500
```

```typescript
// BAD: token comparison not constant-time
if (providedToken === expectedToken) { /* ... */ }
```

### Correct

```typescript
// GOOD: same status, same shape, constant-time-ish regardless of user existence
// Real hash of a random value, made at boot with the options sign-up uses
const DUMMY_HASH = await argon2.hash(crypto.randomBytes(32).toString('hex'), ARGON2_OPTIONS);

async function signIn(req, res) {
  const { email, password } = req.body ?? {};
  if (typeof email !== 'string' || typeof password !== 'string') {
    return res.status(400).json({ error: "Email and password are required" });
  }
  const user = await db.user.findUnique({ where: { email } });
  const hash = user?.passwordHash ?? DUMMY_HASH;
  const ok = await argon2.verify(hash, password);
  // Opaque sign-up only: unverified gets the same 401, or sign-up's answer is undone here.
  // On a live app, first make sure existing users can become verified
  if (!ok || !user?.emailVerified) {
    return res.status(401).json({ error: "Invalid email or password" });
  }
  // ...
}
```

```python
# GOOD: generic error, correlation ID, real details server-side
import uuid, logging, traceback
try:
    ...
except Exception as e:
    error_id = str(uuid.uuid4())
    # type and frames only: str(e) of an ORM error holds the bound values
    frames = "".join(traceback.format_tb(e.__traceback__))
    logging.error("auth error %s: %s\n%s", error_id, type(e).__name__, frames)
    return jsonify(error="Internal server error", errorId=error_id), 500
```

```typescript
// GOOD: constant-time token compare
import crypto from 'crypto';
const a = Buffer.from(providedToken);
const b = Buffer.from(expectedToken);
if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
  return res.status(401).json({ error: 'Invalid token' });
}
```

### References

- [OWASP Authentication Cheat Sheet — Authentication Responses](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html#authentication-responses)
- [CWE-209: Error Message Containing Sensitive Information](https://cwe.mitre.org/data/definitions/209.html)
- [CWE-208: Observable Timing Discrepancy](https://cwe.mitre.org/data/definitions/208.html)
- [OWASP Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html)
