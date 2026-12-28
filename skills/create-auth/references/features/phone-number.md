# Phone Number Authentication

SMS-based OTP authentication using phone numbers.

## Schema Additions

Add to **User** table:
| Field       | Type   | Constraints |
|-------------|--------|-------------|
| phoneNumber | string | nullable, unique (only ever holds a number this user has proved) |
| phoneVerified | boolean | not null, default false (set in the same statement as `phoneNumber`) |

**PhoneVerificationCode**
| Field       | Type     | Constraints                    |
|-------------|----------|--------------------------------|
| id          | string   | primary key                    |
| purpose     | string   | not null (`"sign-in"` or `"attach"`; `"password-reset"` if an SMS reset is built) |
| phoneNumber | string   | not null                       |
| userId      | string   | nullable (the signed-in user attaching this number; null for sign-in) |
| codeHash    | string   | not null (salted SHA-256 of the 6-digit code, stored as `salt:hash`) |
| attempts    | int      | not null, default 0 (attempts spent, right or wrong) |
| expiresAt   | datetime | not null (default: 10 minutes) |
| createdAt   | datetime | default now                    |

Unique on `(purpose, phoneNumber)`: one live code per target, enforced by the database.

Same storage rules as `references/features/email-otp.md`: never persist the raw code, and use a fast hash (SHA-256 with a per-row salt) rather than bcrypt — these are short-lived and low-entropy, so slow hashing buys latency, not brute-force resistance. An SMS code is worth *more* than an email one here, because it is the credential a stolen database turns into account takeover on a channel the owner cannot revoke.

## Endpoints

**POST /api/auth/phone/send**
- Body: `{ phoneNumber }`
- Validate phone number format (E.164: +country code + number)
- Generate a 6-digit numeric code (crypto-random)
- Store the salted SHA-256 hash of the code (never the raw code) with 10-minute expiry, `purpose = 'sign-in'` and `userId = NULL`, through the upsert below
- Send code via SMS (use the project's SMS service) in the background: a slow or failed send is logged and never changes the response
- Return 200 (always)
- Rate limit: max 3 requests per phone per 10 minutes, counted across `/phone/send` and `/phone/attach`

**POST /api/auth/phone/verify**
- Body: `{ phoneNumber, code }`
- **Reserve the attempt in a write that commits on its own, then compare** (a rollback on the 401 path would refund the guess): `UPDATE phone_verification_code SET attempts = attempts + 1 WHERE purpose = 'sign-in' AND phone_number = $1 AND attempts < 5 AND expires_at > now() RETURNING id, code_hash`. No row means exhausted, expired or never sent: return the generic 401 without looking at the code. A 6-digit code is a 20-bit secret, and counting only after a mismatch lets a parallel burst compare thousands of guesses while the counter still reads 0
- Compare against the returned hash, constant-time. On a match the rest is one transaction that locks the user row, found by this number, before it touches the code, in the order given under **Signing in with a mailed link or a code** (`SKILL.md`, Implementation Rules); a code consumed in a write of its own lets the new session outlive a password reset
- **Consume the row atomically** — `DELETE … WHERE id = $1 AND code_hash = $2`, affected rows checked (`references/pitfalls/single-use-token-race.md`) — so concurrent verifies mint at most one session
- If no User has this phone: create User + Account (providerId: "phone", accountId: the user's id, not the number, which can change hands), writing `phoneNumber` and `phoneVerified = true` in the same insert
- If a User has it, they proved it, because an unproven number is never stored: do not strip anything; upsert the Account on `(providerId, accountId)`
- Either way finish with `completeSignIn(userId, 'phone-otp')`, in the same transaction, and return what it returns: token + user, or a 2FA challenge when the user has 2FA enabled (`references/features/two-factor.md`). It also refuses a banned or disabled account. Never insert a Session here
- If invalid or expired: return 401 with generic error

**POST /api/auth/phone/attach** and **POST /api/auth/phone/attach/verify** — add or change the number of a signed-in user
- Both legs require a session (an API key gets 403), a proven primary identifier, and recent authentication (`authenticatedAt` at most 15 minutes old, or a step-up): a phone number is a sign-in method, so adding one enrols a credential
- `attach` takes `{ phoneNumber }` and works like `/phone/send`, storing `purpose = 'attach'` and the session's `userId`. The transaction of the upsert locks the caller's user row and re-reads the calling session first. Return 200 even when the number belongs to someone else, and change no User row. Say in the SMS that the code *adds this number to an account*
- `attach/verify` takes `{ phoneNumber, code }` and makes the same reservation with `purpose = 'attach' AND user_id = $sessionUser`, then compares and consumes
- After the consume has committed, open one transaction: lock the user row (`FOR UPDATE`, because the number is unique), re-read the calling session and refuse if it is gone (a password reset may have ended it since the check above), then write number and proof together: `UPDATE users SET phone_number = $2, phone_verified = true WHERE id = $1`. A unique violation means another account has proved the number: return the same generic error as a wrong code and change nothing. The code stays spent, a deliberate exception to the same-transaction rule in `references/pitfalls/single-use-token-race.md`: the violation would abort a shared transaction and hand the code back
- In that same transaction, after the update, delete the outstanding codes for the older number if the locked row held one, then everything on the shorter list under **What a new password ends** (`SKILL.md`), the one for signing out the *other* browsers, with the other sessions last. Otherwise whoever holds the old SIM stays signed in, or signs in with a code that was already sent
- After the commit, notify the user of every number added or changed, by email if there is a proven address and by SMS to the older number if there was one. A first number that an intruder adds would otherwise go unnoticed, and it survives a password reset

**DELETE /api/auth/phone** — remove the number; without it an owner cannot get rid of one they do not recognize
- Same gates as `attach`: a session (an API key gets 403), a proven primary identifier and recent authentication
- In one transaction: lock the user row (`FOR UPDATE`) and re-read the calling session. Refuse with 400 if `emailVerified` is false, because the number is then the only proven identifier, or if no other way in is left, counted as for removing a passkey (`references/features/passkey.md`). Then set `phone_number = NULL, phone_verified = false`, delete the "phone" Account and the outstanding codes for the number, and end the other browsers with the same shorter list
- After the commit, notify the user, by email and by SMS to the removed number

## Implementation Rules

- Phone numbers must be stored in E.164 format (+1234567890)
- Codes MUST be 6 digits, zero-padded
- Generate with crypto-random, not Math.random
- Store only the salted SHA-256 hash of the code; look up by phone number and compare hashes
- Each code is single-use — consume with one conditional write (affected-rows check), never find-then-delete
- Cap attempts at 5 per code. An exhausted row simply stops matching; only a new send replaces it. If the verifier itself errors, answer 500 and give the attempt back with an atomic decrement `WHERE id = $1`
- **Issue with one upsert, never delete-then-insert**, in a transaction that first locks the user row: for `sign-in` the row that holds the number, if there is one, for `attach` the caller's. `INSERT … ON CONFLICT (purpose, phone_number) DO UPDATE SET id = EXCLUDED.id, user_id = EXCLUDED.user_id, code_hash = EXCLUDED.code_hash, attempts = 0, expires_at = EXCLUDED.expires_at, created_at = now()`. The reasons, and the rules for a check-only endpoint, are in `references/features/email-otp.md`
- Constant-time comparison for code verification
- `revokeAccess` (**What a new password ends** in `SKILL.md`) deletes the unspent codes for the user's number. The number itself stays on a verified account, and the mail after a reset names it, masked
- On successful verification, resolve the User through the shared sign-up gate in `SKILL.md`'s Implementation Rules rather than inserting one here; if it permits a new account, create User + Account (providerId: "phone")
- The core **User** schema requires an email and a phone-only sign-up has none — prefer making `email` nullable. If it must stay non-null, synthesize a non-routable placeholder on the RFC 6761 reserved `.invalid` TLD (`<user id>@phone.placeholder.invalid`; not the number, which can change hands: its next owner's sign-up would hit the old placeholder on the unique email index every time), leave `emailVerified` false forever, and never send mail to it or resolve it in an email-keyed "create or find user" lookup. A placeholder on a domain you actually receive mail for lets whoever reads that mailbox drive a magic link or password reset into the phone user's account. A placeholder is never itself a provable identifier: `phoneVerified` is this account's **proven primary identifier**, and every enrolment gate and unverified-account cleanup MUST read it, not the email column — otherwise phone-only users can never enrol a passkey and get reaped as unverified.
- **An unproven number never enters `User.phoneNumber`.** The column is unique, so a stored claim is a reservation: anyone with a verified email could park a victim's number on their own row and turn the owner's correct code into a permanent 401 (better-auth GHSA-q747-mqgr-4gh7). A pending number lives only on its `PhoneVerificationCode` row. Reject `phoneNumber` and `phoneVerified` in the sign-up, profile and sign-in-with-email schemas, and drop them from IdP profile mapping; a sync never overwrites a verified number
- If you are adding this to a database that already stored unproven numbers, move them to a plain, non-unique contact column in the migration. Do not teach the verify endpoint to work around them
- SMS password reset, if you build it, has its own `purpose`, so that a sign-in code cannot set a password, and acts only on a row whose number is verified; for anything else it returns the same 200 and sends nothing

## Best Practices (Industry Consensus)

- **NIST SP 800-63B classifies SMS as a "restricted" authenticator.** It is not prohibited, but agencies/apps using it must offer an alternative, inform users of the risks (SIM swap, interception), and maintain a migration plan toward phishing-resistant methods. Still widely supported because of its ubiquity.
- **E.164 format validation is critical.** Reject any phone number that does not match `^\+[1-9]\d{1,14}$` before processing. Normalize on intake to avoid duplicate accounts from formatting differences.
- **Rate limit: max 3 SMS per phone number per 10 minutes** to prevent SMS pumping fraud, where attackers trigger mass sends to premium-rate numbers for revenue share. This also serves as a cost control since every SMS has a per-message cost.
- **International considerations:** Some countries block short codes or have carrier-level filtering. Support alphanumeric sender IDs where required, and consider geo-rate-limits (stricter limits for high-fraud regions).
- **Cost awareness:** Each SMS costs $0.01-$0.05+ depending on country. Rate limiting is both a security and financial control. Consider CAPTCHA or device attestation before sending.
- **Code parameters:** 6 digits, 10-minute expiry, single use. A new code replaces the previous one for the same number. Use constant-time comparison to prevent timing attacks.
