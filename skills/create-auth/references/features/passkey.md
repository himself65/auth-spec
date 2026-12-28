# Passkey (WebAuthn/FIDO2)

Passwordless authentication using platform authenticators (Touch ID, Windows Hello, Face ID) and cross-platform security keys (YubiKey, etc.). Based on W3C WebAuthn Level 3 and FIDO2/CTAP 2.2.

## Schema Additions

Add to **User** table:
| Field          | Type   | Constraints      |
|----------------|--------|------------------|
| webauthnUserId | string | nullable, unique (32 random bytes, base64url; created at the first registration, then reused) |

**Passkey**
| Field           | Type     | Constraints                                  |
|-----------------|----------|----------------------------------------------|
| id              | string   | primary key                                  |
| userId          | string   | foreign key -> User, not null                |
| credentialId    | string   | unique, indexed, not null (base64url)        |
| publicKey       | bytes    | not null (COSE public key, store as raw bytes/BYTEA/BLOB) |
| counter         | bigint   | not null, default 0                          |
| deviceType      | string   | not null ("singleDevice" or "multiDevice")   |
| backedUp        | boolean  | not null, default false                      |
| transports      | string   | nullable (JSON array: "internal", "usb", "ble", "nfc", "hybrid") |
| aaguid          | string   | nullable (authenticator model identifier)    |
| name            | string   | nullable (user-given label, e.g. "MacBook Touch ID") |
| lastUsedAt      | datetime | nullable                                     |
| createdAt       | datetime | default now                                  |

**PasskeyChallenge** (ephemeral — can live in the KV cache instead of a table; either way it is consumed with one atomic read-and-delete, see below)
| Field     | Type     | Constraints                    |
|-----------|----------|--------------------------------|
| id        | string   | primary key                    |
| userId    | string   | nullable (null only when sign-in options were requested without a matching `email`) |
| challenge | string   | not null (base64url)           |
| type      | string   | not null ("registration" or "authentication") |
| expiresAt | datetime | not null (5 minutes from now)  |

## Endpoints

### POST /api/auth/passkey/register/options

Generate WebAuthn registration options. Requires an existing session (user must be signed in), **a proven primary identifier** — `emailVerified` for an email account, `phoneVerified` for a phone-only one — **and recent authentication** (see Security below).

- **Auth**: session (an API key gets 403), `authenticatedAt` at most 15 minutes old or a step-up just completed
- **Response 200**: `PublicKeyCredentialCreationOptionsJSON`

Server must:
1. Generate a crypto-random challenge (min 32 bytes), base64url-encode it
2. Build `PublicKeyCredentialCreationOptions`:
   ```
   {
     rp: { id: <configurable, default: domain>, name: <app name> },
     user: {
       id: <the user's `webauthnUserId` — NOT the user table PK>,
       name: <the identifier this account proved — email, username, or E.164 phone; never null, never a *.placeholder.invalid string>,
       displayName: <user display name, falling back to that same identifier>
     },
     challenge: <base64url challenge>,
     pubKeyCredParams: [
       { type: "public-key", alg: -7 },    // ES256 (preferred)
       { type: "public-key", alg: -257 }    // RS256 (broad compat)
     ],
     timeout: 300000,  // 5 minutes
     authenticatorSelection: {
       residentKey: "preferred",
       userVerification: "required",   // from the one shared constant, see User Verification
     },
     attestation: "none",
     excludeCredentials: [
       // All user's existing passkeys, to prevent re-registration
       { id: <credentialId>, type: "public-key", transports: [...] }
     ]
   }
   ```
3. Store challenge in PasskeyChallenge (or cache) with 5-minute expiry and `type: "registration"`
4. Return the options as JSON

### POST /api/auth/passkey/register/verify

Verify WebAuthn registration (attestation) response and store the new passkey.

- **Auth**: session — re-check both gates from the options leg here as well (proven identifier, recent authentication); this is the leg that persists the authenticator
- **Body**: `{ credential: RegistrationResponseJSON }`
- **Response 200**: `{ id, name, deviceType, backedUp, transports, createdAt }`
- **Response 400**: invalid/expired challenge, verification failed

Server must:
1. Parse the body shape first (schema, base64url decode, `clientDataJSON` parses) — a malformed request is a 400 that spends nothing. Then read `clientDataJSON.challenge` (a pure parse) and **consume** the stored challenge with one atomic read-and-delete keyed on it — `DELETE FROM passkey_challenge WHERE challenge = $1 AND type = 'registration' AND expires_at > now() RETURNING user_id`, or KV `getAndDelete('passkey-challenge:registration:{challenge}')` — *before* any check that depends on the challenge or on server state. Nothing back means absent, expired, or already used by a concurrent request: reject. The returned `user_id` must equal the session's user. A challenge is single-use whether or not the ceremony then succeeds; a failed attempt asks for fresh options. Find → verify → *unconditional* delete lets two concurrent submissions of one response both pass; consume-first is the simpler shape and the one this spec uses (a conditional delete used as the gate is equally race-free — `references/pitfalls/single-use-token-race.md`)
2. Verify the attestation response:
   - `clientDataJSON.type` === `"webauthn.create"`
   - `clientDataJSON.challenge` matches stored challenge
   - `clientDataJSON.origin` is one of the configured `WEBAUTHN_ORIGINS`
   - RP ID hash in authenticator data matches expected RP ID
   - User presence (UP) flag is set
   - **User verification (UV) flag is set** — pass the library's option explicitly (`requireUserVerification: true` or equivalent)
   - Extract public key, credential ID, counter, device type, backed-up flag
3. Check credential ID is not already registered (prevent duplicate)
4. In one transaction, lock the user row, re-read the calling session `FOR SHARE` and refuse if it is gone (a password reset or a revocation may have ended it since the check above), then store the new Passkey record with all extracted fields (**Whatever opens the account is stored under that same lock** in `SKILL.md`)
5. Email the user that a passkey was added, and return passkey metadata (never return the public key to the client)

### POST /api/auth/passkey/authenticate/options

Generate WebAuthn authentication options. No session required — this is passwordless.

- **Auth**: none
- **Body**: `{ email? }` (optional — omit for discoverable credential flow)
- **Response 200**: `PublicKeyCredentialRequestOptionsJSON`

Server must:
1. Generate crypto-random challenge (min 32 bytes)
2. If `email` provided, look up user's passkeys for `allowCredentials`. When there are none, return one made-up entry of the same shape, its id derived from the address with an HMAC under a server secret, so that it is the same on every call. An empty list would tell anyone which addresses have an account with a passkey
3. If no `email`, leave `allowCredentials` empty (discoverable credential / conditional UI flow)
4. Build `PublicKeyCredentialRequestOptions`:
   ```
   {
     challenge: <base64url challenge>,
     rpId: <RP ID>,
     timeout: 300000,
     userVerification: "required",
     allowCredentials: [
       // Empty for discoverable, or list user's passkeys:
       { id: <credentialId>, type: "public-key", transports: [...] }
     ]
   }
   ```
5. Store challenge with 5-minute expiry and `type: "authentication"`, plus `userId` when `email` matched a user
6. Return the options as JSON

### POST /api/auth/passkey/authenticate/verify

Verify WebAuthn authentication (assertion) response and sign the user in.

- **Auth**: none
- **Body**: `{ credential: AuthenticationResponseJSON }`
- **Response 200**: whatever `completeSignIn` returns — normally `{ user: { id, email, name }, token }`
- **Response 401**: invalid credential, expired challenge, counter mismatch

Server must:
1. Extract credential ID from the response
2. Look up the Passkey record by credential ID
3. **Consume** the stored challenge with the same atomic read-and-delete as registration, keyed on `clientDataJSON.challenge` and `type = 'authentication'` (there is no session and `userId` may be null, so the challenge value is the only handle) — before verifying, single-use regardless of outcome. If the row carries a `user_id`, it must equal the credential's owner
4. Verify the assertion response:
   - `clientDataJSON.type` === `"webauthn.get"`
   - `clientDataJSON.challenge` matches stored challenge
   - `clientDataJSON.origin` is one of the configured `WEBAUTHN_ORIGINS`
   - RP ID hash matches
   - User presence (UP) flag is set
   - **User verification (UV) flag is set** — same explicit library option as registration. This is what lets a passkey stand in for both factors
   - Signature is valid against stored public key
   - Counter > stored counter, unless both are 0 (see Counter Verification)
5. In one transaction, lock the user row (`FOR SHARE`), then write the counter with a condition, and let that write decide:
   ```sql
   UPDATE passkey SET counter = $new, last_used_at = now()
   WHERE id = $id AND user_id = $userId AND (counter < $new OR (counter = 0 AND $new = 0));
   ```
   No row changed means the passkey was removed or its counter has moved on since step 2: roll back and answer 401. Without that check a passkey the owner has just removed still opens a session. Do not read the passkey row `FOR SHARE` before this write: two sign-ins with one passkey would each block the other's update and deadlock
6. Finish in the same transaction with `completeSignIn`, passing the method `'passkey'` and the passkey's id. It refuses a banned or disabled account and does not ask for a second factor, because the UV flag was checked above (`references/features/two-factor.md`). Never insert a Session here

### DELETE /api/auth/passkey/:passkeyId

Remove a registered passkey, and sign out the user's other browsers, since one of them may have been opened with it.

- **Auth**: session (an API key gets 403) with a proven identifier and recent authentication, as for registration
- In one transaction: lock the user row (`FOR NO KEY UPDATE`), re-read the calling session `FOR SHARE` (gone: 401), count the other ways in, delete the passkey, and delete what **What a new password ends** in `SKILL.md` lists for signing out *other* browsers. After the commit, email the user
- **Response 200**: `{ success: true }`
- **Response 403**: passkey does not belong to authenticated user
- **Response 400**: this is the last way in. Count every sign-in route the project offers, not only a password: a password, magic link or email OTP with a verified email, phone sign-in with a verified phone, a linked OAuth account. Refuse only when none is left, or a user without a password can never remove a stolen device. Count after the lock: two overlapping removals would otherwise each count the method that the other one deletes

### GET /api/auth/passkey

List all passkeys for the authenticated user. Requires valid session.

- **Auth**: session (an API key gets 403)
- **Response 200**: `{ passkeys: [{ id, name, deviceType, backedUp, transports, lastUsedAt, createdAt }] }`

Never return `publicKey` or `credentialId` to the client in listing responses.

## Implementation Rules

### Libraries (use these, do NOT implement WebAuthn crypto yourself)

| Language    | Library                         | Notes                          |
|-------------|---------------------------------|--------------------------------|
| JS/TS       | `@simplewebauthn/server`        | Most popular, well-maintained  |
| Python      | `py_webauthn`                   | Spec-compliant, async support  |
| Go          | `github.com/go-webauthn/webauthn` | Standard Go library          |
| Rust        | `webauthn-rs`                   | Type-safe, well-tested        |
| Java/Kotlin | `com.yubico:webauthn-server-core` | From Yubico, reference impl |
| Ruby        | `webauthn-ruby`                 | ActiveRecord integration       |
| C#/.NET     | `Fido2NetLib`                   | FIDO2 certified               |

### Algorithms

- **MUST** support ES256 (alg: `-7`) — ECDSA with SHA-256 on P-256 curve. This is the most universally supported.
- **SHOULD** support RS256 (alg: `-257`) — RSASSA-PKCS1-v1_5 with SHA-256. Needed for older Windows Hello and some security keys.
- **MAY** support EdDSA (alg: `-8`) — Ed25519. Exclude on Node.js <18 or Firefox ≤118.
- List them in preference order: `[{ alg: -7 }, { alg: -257 }]`

### RP (Relying Party) Configuration

- RP ID = registrable domain (e.g. `example.com`), not the full origin
- Must be configurable (environment variable or config file)
- `WEBAUTHN_ORIGINS` is a configured list of exact origins, scheme and port included (`https://app.example.com`; add `http://localhost:3000` in development only, and `android:apk-key-hash:...` if you ship an Android app). It is separate from the RP ID: the app often runs on a subdomain while the RP ID is the parent domain, so do not derive one from the other
- **Never take the expected origin from the request** (`Origin`, `Host`, `X-Forwarded-Host`): the caller would then choose what it is checked against. A browser lets any subdomain of the RP ID produce assertions for it, so this check is what keeps a compromised sibling host out. No wildcards and no suffix match. An empty list is a server misconfiguration: refuse the ceremony (better-auth GHSA-gv75-j3v8-3crm)

### User Verification

- `userVerification` in the options is only a request to the browser; the UV flag check in the verifier is what enforces it. UP alone means someone touched the key, so without UV a stolen security key signs in by itself. Before 1.7.16 upstream asked for `preferred` and never required UV when signing in, whatever policy was configured (better-auth GHSA-gv75-j3v8-3crm)
- Keep the policy in one constant used by both option builders and both verifiers. Library defaults differ: `preferred` options with a verifier that requires UV reject honest security keys, and the reverse accepts a touch
- Passkeys already registered on an authenticator without UV stop working under `required`: keep another sign-in route open for those users and let them register again
- If you deliberately run `preferred`, an assertion without UV proves possession only. Pass that to `completeSignIn` as a method that does not satisfy 2FA, so an enrolled second factor is still asked for

### Challenges

- Crypto-random, minimum 32 bytes, base64url-encoded
- 5-minute expiry (configurable)
- Single-use: consumed with one atomic read-and-delete *before* verification (prevents replay, and stops two concurrent submissions of one response from both minting a session)
- Store server-side only (KV cache with `getAndDelete`, DB with `DELETE … RETURNING`, or session)

### Credential Storage

- `publicKey`: store as raw bytes (BYTEA/BLOB), NOT base64 string — avoids re-encoding on every verification
- `credentialId`: base64url string, **must be indexed** for fast lookup during authentication
- `counter`: use bigint — some authenticators use large counter values
- `transports`: store as JSON array string, return during `allowCredentials` to help the browser pick the right transport

### Counter Verification

- On each authentication, assert `response.counter > stored.counter`. The conditional update in step 5 of the authenticate endpoint repeats this, and is the check that counts: an original and its clone signing in at once both pass a comparison made before it
- If counter goes backwards or stays at 0 when stored > 0, the authenticator may be cloned — reject and alert
- Some authenticators (especially synced passkeys) always return counter = 0; handle this by only failing if stored counter was > 0

### Security

- **Registration requires an existing session AND a proven primary identifier** (`emailVerified` for an email account, `phoneVerified` for a phone-only one). Where sign-up signs the user in at once, a session proves possession of a password, not of the identifier. A passkey registered on an unclaimed identifier is a worse persistence primitive than the password that created it: it survives password reset, and its own sign-in path needs no session at all (see the authenticate endpoints above). Never gate registration on a live session alone.
- **A verified identifier says the account is real, not that the caller is its owner.** Both register legs and `DELETE /passkey/:id` therefore also require *recent authentication*: this session came from a real sign-in within the last 15 minutes, or the user has just re-entered the password, a current TOTP code, an assertion from an existing passkey, or a fresh OTP to the proven identifier. Read it from `authenticatedAt` on the session, which only such a proof sets — never a token rotation, never a flag the client sends. The **first** passkey is the case to get right: there is nothing to confirm with yet, so an old stolen session would enrol its own and then pass every later passkey confirmation. Email the user on every add or remove, and keep a recovery path for someone who lost every factor.
- **Passkey-first onboarding keeps that order.** "Sign up with a passkey" is fine, but only as a variant of the rule above, not an exception to it: if you build it, both register legs accept a server-signed **registration context** *in place of* the session — issued only by a completed email-OTP or magic-link proof, bound to that identifier, ≤ 10 min, consumed atomically when the account is created, and good only for creating one (refuse it if the identifier has a user by now: a context issued before a password reset would otherwise add a passkey after it) — and the User row is created through the shared sign-up gate in `SKILL.md`, in the same transaction as the Passkey, after which sign-in finishes through `completeSignIn` (upstream's `registration.requireSession: false` + `resolveUser` validating the context + `createSession` is the same shape). The proven-identifier gate is unchanged. The simplest equivalent needs no new machinery: OTP or magic-link sign-in first, which mints a verified and freshly authenticated session, then ordinary registration. Never let a WebAuthn ceremony create an account whose identifier nobody has proved: that is a passkey planted on an unclaimed address, the exact persistence the gate above exists to prevent
- **Authentication is passwordless** — no prior session needed
- **Attestation**: use `"none"` for consumer apps. Only use `"direct"` or `"enterprise"` when compliance requires device provenance.
- **Never expose `publicKey` or raw `credentialId` in API list responses** — only return metadata
- **RP ID validation prevents phishing** — the browser only offers a passkey to origins under its RP ID; which of those origins you accept is your server's check

### Discoverable Credentials (Resident Keys)

- Set `residentKey: "preferred"` (not `"required"`) — some older authenticators don't support it
- Discoverable credentials enable autofill / conditional UI: user doesn't need to type their email
- The `user.id` in registration options should be a random opaque identifier (NOT email, NOT user table PK) — it comes back during authentication in `userHandle`
- Store it on the user record (`webauthnUserId`) to map assertion responses back to users

### Multi-Device / Backup Awareness

- `deviceType: "singleDevice"` = credential lives on one device only (e.g. hardware security key)
- `deviceType: "multiDevice"` = credential can sync across devices (e.g. Apple/Google passkey)
- `backedUp: true` = credential has been synced to cloud
- Store these flags to give users visibility into their credential security posture

Sources: [W3C WebAuthn Level 3](https://w3c.github.io/webauthn/), [FIDO Alliance CTAP 2.2](https://fidoalliance.org/specs/fido-v2.2-rd-20230321/fido-client-to-authenticator-protocol-v2.2-rd-20230321.html), [SimpleWebAuthn](https://simplewebauthn.dev/), [passkeys.dev](https://passkeys.dev/docs/reference/specs/)
