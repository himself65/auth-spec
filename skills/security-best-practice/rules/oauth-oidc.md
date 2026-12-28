---
title: OAuth 2.0 / OIDC / SAML Security
impact: HIGH
tags: oauth, oidc, pkce, state, redirect-uri, account-takeover, token-exchange, discovery, issuer-validation, id-token, jwks, account-linking, device-code, saml, ssrf
---

## OAuth 2.0 / OIDC / SAML Security

**Impact: HIGH**

OAuth bugs are the most common source of modern account takeover. The protocol is flexible; the specific choices you make decide whether "sign in with Google/GitHub" becomes a universal takeover primitive.

### Checklist

| Check | Requirement |
|-------|------------|
| Authorization Code + PKCE | Always use the **Authorization Code** flow. Always include **PKCE** (`code_challenge`, `S256`) even for confidential (server-side) clients: the Security BCP (RFC 9700 §2.1.1) makes it a MUST for public clients and RECOMMENDED for confidential ones, and OAuth 2.1 (draft) goes further. Never use the Implicit flow (deprecated) or Resource Owner Password Credentials. Build **every** provider's authorization URL through one shared function that takes the verifier and always emits `code_challenge` + `code_challenge_method=S256`. A provider with its own URL-building branch is where the challenge silently goes missing while the callback still sends `code_verifier` at token exchange — the flow reads as PKCE-protected end to end, passes its tests, and protects nothing. Audit each provider path separately, and assert in a test that the generated URL carries an S256 challenge and never the verifier. |
| `state` parameter | Always include a cryptographically random `state` (≥ 128 bits) on the authorization request. Bind it to the session (store in cookie or server-side). Verify on callback — reject if missing or mismatched. Stops CSRF on the OAuth callback, login CSRF included (see `csrf-protection.md`). An unsolicited callback (IdP-initiated login, a user clicking the app tile at their IdP) has no matching record: never accept it — bounce into a fresh, properly bound authorization request instead. |
| Check record bound to the provider | **Two or more providers** (or tenant-registered ones): the sealed record holding `state`, `nonce`, the PKCE verifier and `iss` also names the **provider** (and for federated IdPs the issuer and client id) it was minted for, and the callback for provider B rejects a record minted for provider A before anything else is checked. Otherwise, in a multi-provider app that allows linking while signed in, the victim is lured into starting a legitimate flow with a provider whose authorization request the attacker can observe; the attacker lifts `state`, gets a code for *their own* account at the target provider, and drives the victim's browser to that callback — the global cookie matches and the attacker's account is linked to the victim's user (Auth.js GHSA-x445-f3h2-j279, CWE-345/346/940). One sealed cookie whose payload names the provider is enough (that is the Auth.js fix), sealed under a key derived for this purpose alone — the state endpoint seals caller-influenced data, so any other component sharing its key can be fed forgeries (better-auth GHSA-r4xp-prcw-77qf; see the *One key per purpose* row in `credential-storage.md`); a server-side record for concurrent flows is keyed by `state` **and** tied to the browser's pre-auth cookie, never reachable by `state` alone. PKCE on every provider is the advisory's mitigation and raises the bar, but an attacker who observes the whole authorization request also sees `code_challenge`, so it does not replace the binding. |
| `nonce` (OIDC) | For OIDC flows, include `nonce` in the auth request and verify it in the returned ID token. Stops ID-token replay. |
| Nonce for directly submitted ID tokens | A mobile SDK or one-tap widget posts an ID token with no redirect, so there is no `state` record to hold a nonce, and comparing the token's `nonce` with one sent in the same request proves nothing. Issue it yourself: a rate-limited endpoint returns 128+ random bits stored under a purpose key (`id-token-nonce:<provider>:<nonce>`) for ~5 minutes; the client hands it to the SDK and returns it with the token. Consume it with one atomic delete **before** verifying the token, then require the claim to match. Apple apps conventionally pass the SDK the SHA-256 of the nonce, so allow the hashed form per provider only. Missing, unknown or already used → 400. If an SDK cannot set a nonce, make the token itself single-use: atomically reserve its SHA-256 until `exp` and require a recent `iat`. Without either, a leaked ID token signs in repeatedly until it expires (better-auth's 1.8 beta requires the nonce for One Tap, #11823). |
| `iss` on the callback (RFC 9207) | **Two or more authorization servers** (with exactly one, mix-up cannot happen; a missing check is a note, not a finding): before redirecting, record the provider's `issuer` — from its discovery document or a hardcoded constant, never from anything the authorization request could influence — in the same per-request record that holds `state` and the PKCE `code_verifier`. On callback compare the returned `iss` with **simple string comparison** (RFC 3986 §6.2.1): no case folding, no default-port elision, no trailing-slash trimming, no percent-decoding. Reject if the provider advertises `authorization_response_iss_parameter_supported: true` and `iss` is missing; compare whenever `iss` is present, advertised or not; proceed only when it is both unadvertised and absent — that last branch is what keeps GitHub working, while Google advertises the parameter and sends `iss` today. On mismatch, discard the code without redeeming it and do not render the provider's `error` / `error_description` / `error_uri` — on a mismatch those strings came from the attacker. A valid `state` proves the request was yours; only `iss` proves which provider answered. Stops AS mix-up. For providers that send no `iss`, use a distinct callback path per provider instead (Security BCP §4.4.2.2 — weaker, fallback only). |
| Redirect URI — exact match | The `redirect_uri` registered with the provider must be **exact string match**, no wildcards, no substring. An attacker who can register `https://example.com.evil.com` when the match is a prefix gets the code. |
| Redirect URI allow-list | If you proxy / accept a dynamic `redirect_uri` (e.g. for preview deploys), validate against a strict allow-list with full URL equality. |
| Code redemption order (your own token endpoint) | Codes are redeemed exactly once and are short-lived (60 s is plenty; 10 minutes is the ceiling). Order: authenticate the client; look the code up **without** consuming it; check `client_id`, `redirect_uri`, PKCE, and `resource` or a DPoP proof if used; **then** consume atomically (single conditional write, exactly-one-row check) and issue in the same transaction. A request that fails a check leaves the code usable: consume first, and anyone who saw the code but lacks the verifier can burn it (better-auth #12499). A reused code is always `invalid_grant`, but it revokes the tokens issued from it only when the replay passed those same checks — then even if the code has since expired. Unconditional revocation turns a leaked, spent code plus a public `client_id` into an unauthenticated logout button (OAuth 2.1 §7.5.3; better-auth 1.8 beta). Keep a redeemed row's code hash and challenge until its last token has expired, or a late replay has nothing to match. Refresh-token reuse detection has the same precondition. |
| Grant revocation reaches in-flight requests | Revoking a grant (proven code or refresh reuse, the user disconnecting an app) marks the grant itself, unredeemed codes included, and then its access and refresh tokens. Issuing takes the same row lock and refuses a marked grant. An `UPDATE` over existing token rows alone misses the pair a concurrent exchange or rotation is about to insert, which then outlives the revocation (better-auth 1.8 beta, #12581, #12736, #12737). |
| Client secret | Server-side only — never in SPA / mobile bundles. Use PKCE-only (public client) for browser and native apps. Rotate on suspected leak. |
| Token storage | Access, refresh **and ID** tokens from IdPs must be encrypted at rest (AES-GCM with KMS key) if you persist them; the ID token carries the user's email, name and subject. Do not store the ID token at all unless you need it (for example as `id_token_hint` at logout). Encrypt tenant-supplied OIDC client secrets the same way. Tag ciphertext with an explicit version prefix; never guess from its shape, since a legacy plaintext token can be valid hex. Don't log them. |
| Refreshing a stored provider token | Success means a non-empty string `access_token` in the body, not a 2xx: GitHub refuses a refresh with **200** and `{"error":"bad_refresh_token"}` (better-auth #12369). Only a refused grant (`invalid_grant`, `bad_refresh_token`) marks the link as needing reconnection. A timeout, a 5xx or `temporarily_unavailable` keeps the row and retries later; `invalid_client` is your own misconfiguration, so alert and keep the row. Keep the existing refresh token when the response omits one. If the response includes an ID token, verify signature, `aud` and `exp`, and require the same `iss` and `sub` as the linked account before writing anything (OIDC Core §12.2). Do not require a `nonce` there; if one is present it must match the original. |
| Account linking — verified email only | When linking an OAuth account to a local account by email, **require the IdP to mark the email as verified** (`email_verified: true` for Google/OIDC, GitHub's verified-emails API). Otherwise an attacker registers an IdP account with victim's email and takes over. Only a provider the **operator** configured counts; one that a user or tenant registered can assert any address. Attach in one transaction that locks the user row (`FOR NO KEY UPDATE`) and ends in the shared session-minting function. If the matched row's address was never verified, claim and strip it before inserting the link (*Proof outranks pre-existing credentials* in `token-lifecycle.md`), or a planted password starts working. |
| Account linking — re-auth | A linked IdP is a new way to sign in. Require a proven primary identifier and a recent authentication (`authenticatedAt` ≤ 15 min, or a step-up now) before linking one and before unlinking one. For a link, check it before the redirect and let the pre-redirect record expire after about 10 minutes; the callback then checks that the session is alive (next row). |
| Link callback re-checks the initiating session | A link flow spans a redirect the user can sit on for minutes. The pre-redirect record therefore names the **session** that started it (its id or a hash of its token, inside the sealed or server-side record; never the raw token in a readable cookie), not just the target `userId`. In the transaction that inserts the link, the callback locks the user row and then re-reads that session `FOR SHARE` from the durable store: exists, unexpired, same user. Otherwise a thief starts a link from a stolen session, the owner revokes every session, and the thief completes the callback: their provider account is now a sign-in method that outlives the revocation and any password reset (better-auth #12198). A missing or dead session fails the link and discards the code. If the session was rotated in between, the user starts again; do not fall back to `userId` alone. |
| Unlinking lasts | In one transaction: lock the user row (`FOR NO KEY UPDATE`), re-read the calling session, refuse if no other way in is left (counted after the lock), delete the link by its full tuple and user id, and end the user's other sessions (`session-security.md`). Where a verified email attaches an identity automatically, the unlinked `(user, provider, provider_account_id)` must also be remembered and refused until the user links it again from a signed-in session; otherwise the next sign-in through that provider account attaches it again. A sign-in through a link reads the link again under the user lock, or a callback that found it just before the unlink still gets a session. |
| Provider identity binding | Key the link on `(provider, provider_account_id)` with a composite unique constraint, not the email. Emails change; the tuple must not. Lookups must always filter by the **full tuple** — never by `provider_account_id` alone. Providers use overlapping ID spaces (numeric IDs especially), so a bare-ID lookup can resolve an attacker's provider-A account to a victim's provider-B link. |
| What `provider` names | The authority that vouches for the subject. **Operator-configured provider:** the ID token's `iss`, the SAML entity id, or an immutable id you map 1:1 to it — a config label qualifies only while it does. One label aimed at several customer IdPs collides subjects across tenants; two labels for one IdP split a person into two accounts, the second inheriting none of the first's MFA enrollment. If such a label has to stay on the row, add a separate `issuer` column and make `(issuer, provider_account_id)` the unique key — the shape better-auth 1.7 adopted; locally issued factors use a fixed `local:<factor>` issuer, and a plain-OAuth provider with no `iss` gets a synthetic value you never rename (`local:oauth:<encoded providerId>` upstream). **User- or tenant-registered provider:** the server-generated id of the registration that verified the assertion, because the registrant types the issuer — an attacker-registered provider claiming a real IdP's issuer must not reach accounts linked through the real one (better-auth GHSA-mx9r-x6ww-qjw9). |
| Domain → tenant routing | Any lookup that resolves an identifier to a **trust target** (an email domain or hostname matched against tenants' claimed domains) first filters to claims whose ownership was **verified** (DNS TXT or equivalent), then fetches **all** matches: zero denies, one routes, two or more denies, logs both target ids and alerts. Unverified claims never affect routing and never block another tenant from claiming the domain; otherwise anyone who can register a provider adds an `acme.com` row and locks the real Acme out. Enforce uniqueness on verified claims only: a partial unique index, or a nullable `verifiedDomain` column with a unique constraint where those are unavailable (MySQL). Never let `findFirst` / `LIMIT 1` decide: storage order is not a security property, and whoever can plant the second row picks the winner. Match exactly by default; if subdomains are supported, match on label boundaries (`notacme.com` is not under `acme.com`) and let the most specific verified domain win. |
| Subject claim — stable and verified | Take the account subject from the verified ID token or signed assertion (`sub`, SAML `NameID`, plain OAuth `id`) — never from a profile-mapping callback or a follow-up profile API, which populate display attributes and must not redefine identity. Use the claim the provider **documents** as immutable: Microsoft Entra's `sub` is pairwise to *your application registration*, so rotating your own app registration orphans every existing link — key on `oid` instead. |
| Provider profile `id` guard | Reject the callback when the provider profile's `id` is null/undefined/empty — never stringify it. `String(undefined)` persists the literal `"undefined"` as the account key, collapsing every broken profile into one shared account: the first attacker to hit the bug owns every user who hits it after. A **numeric** id above 2^53 fails the same way: parsed as a double (JavaScript, or Go decoding into `any`) it is rounded, so two people can share one key. Decode ids as strings or 64-bit integers, use the provider's string form if it has one, and in JavaScript reject a number that fails `Number.isSafeInteger`. The database must also compare the key exactly (see the identifier-equality row in `input-validation.md`). |
| `email` from IdP is not authoritative | Treat the IdP-provided email as unverified unless `email_verified=true` is explicit. Some providers (e.g. Azure AD personal accounts) allow unverified emails. Parse the claim **strictly**: IdPs routinely serialize booleans as strings and every non-empty string is truthy, so `if (claim)` accepts the literal `"false"`. Accept only `true` or `"true"`; treat `"false"`, `"0"`, `""`, numbers and objects as unverified. SAML attributes arrive as `string \| string[]` — unwrap a one-element array *before* the strict check, or a legitimate `["true"]` also fails. |
| Front-channel fields are not identity | Everything the browser hands to your callback — query params and, with `response_mode=form_post`, the entire POST body — is attacker-settable; a matching `state` only proves the flow started in that browser, not that the fields came from the IdP. The account key, email, and email-verified flag must come from the ID token you verified, or from a server-to-server userinfo response fetched with an access token **your own code exchange returned**. A provider's one-time front-channel profile blob (Apple's `user`) may fill cosmetic columns (display name, avatar) and nothing else — and stays cosmetic if a proxy forwards the callback on. |
| Client-submitted access tokens are not identity | A userinfo endpoint answers for a token minted for **any** app, so calling it with an access token the client posted signs in whoever that token belongs to: any other app the victim uses can replay it at yours. On a direct-token path read identity from the verified ID token only, and ignore the access and refresh tokens sent beside it. Where a provider has only opaque tokens, call its inspection endpoint first (Facebook `debug_token`) and require valid + `app_id` = your client id + a user id, then require the fetched profile to carry that same id. If it has no inspection endpoint, refuse the direct path and use the code exchange. Never store a refresh token that arrived from the client; only the code exchange proves whose it is. |
| Userinfo matches the ID token | On **every** flow that has both, compare the userinfo `sub` with the verified ID token's as exact strings before reading any userinfo field, and reject the sign-in when they differ or the userinfo `sub` is missing (OIDC Core §5.3.2; better-auth #12198). Otherwise one person's verified email can land beside another's subject, and email linking completes the takeover. |
| Provider profile → local user fields | The whole profile is untrusted input, not just `email`. Map it through the **same** allow-list schema every other create/update path uses (see `input-validation.md`), so a field the client cannot write stays unwritable when the account is provisioned by OAuth, re-synced on sign-in, or synced on account link. A mapper that spreads the profile into the user row writes `role`, `plan`, or `emailVerified` straight from the provider — and at a self-service IdP the attacker owns those claims. Otherwise "which sign-up method did this user use" becomes a privilege difference. |
| Authorize from the stored row, not the carried object | Before any privilege grant — creating a membership, linking an identity, elevating a role, releasing data — re-read the subject by primary key and evaluate the policy against **those** columns. The user object threaded through a callback (the IdP profile, `id_token` claims, the session's cached user, a DTO passed down the call stack) is an input, not a fact: derive the email domain from the stored email, and read the stored `email_verified`, not the asserted one. A missing row fails closed — never fall through to the in-memory copy. |
| Domain restriction is a claim check, not a request hint | Passing a hosted-domain hint on the authorization request (Google's `hd`, Microsoft's `tenant`) only pre-fills the account chooser — the returned token can still carry any domain. Enforce the restriction against the **verified claim** on the ID token, and apply the same predicate on every path that accepts that identity: redirect callback, direct ID-token sign-in, and any embedded one-tap widget. A second surface onto the same provider that skips the check is a full bypass. |
| Wildcard in an allow-list means "present", not "skip" | An allow-list entry meaning "any" (`hd: "*"`, "any tenant") must still require the claim to be present, non-empty, and read from a signature-verified token. Implemented as an early `return true` before the claim is read, "any Workspace domain" silently becomes "no domain check", and a personal `@gmail.com` identity passes. |
| Discovery document self-attestation | When you build a metadata URL from an identifier — `https://issuer/.well-known/oauth-authorization-server`, `.../.well-known/openid-configuration`, a per-tenant config blob — the `issuer` the fetched document declares about itself **MUST** be identical to the identifier you used to build that URL, by simple string comparison (RFC 3986 §6.2.1: no case folding, no default-port elision, no trailing-slash forgiveness). Compare **before** reading any `authorization_endpoint`, `token_endpoint`, or `jwks_uri` out of it, and discard the whole document on mismatch. A document served from `https://attacker.example/.well-known/oauth-authorization-server` claiming `"issuer": "https://honest.example"` must be rejected: the document's self-declared identity is the only thing binding those bytes to the principal you meant to reach, so without the check every endpoint inside it is attacker-controlled and the authorization request, the code exchange, and the signing keys all point at the attacker. Required by RFC 8414 §3.3 and OIDC Discovery §4.3. Cache the validated document under a TTL **you** choose — never one the document's own origin dictates. |
| ID token verifier fails closed | Verify the signature against the provider's JWKS, plus `iss`, `aud`, `exp`, `iat` and `nonce`. JWT libraries check a claim only if it is there and an expectation only if you passed one, so absence reads as success. Require `iss`, `sub`, `aud`, `exp`, `iat` to be **present**. Refuse to verify when the expected audience is unset, empty or `[]`: otherwise a token the IdP minted for any other app is accepted. If the flow issued a nonce and the callback cannot recover it, reject; never skip the comparison. Pin the algorithm list per provider in config, never from the token header, and do not rely on the JWK carrying `alg` (Microsoft Entra omits it; its ID tokens are RS256). With more than one `aud`, require `azp`. On the redirect flow `azp`, when present, must be your client id. On a directly submitted token it must be in your configured list of **your own** client ids: Google's mobile SDKs issue `aud` = your server client and `azp` = your Android/iOS client, so equality with one id rejects real users. Allow ~30 s leeway on `exp`/`nbf`/`iat`: zero turns ordinary clock drift into failed sign-ins. |
| One verifier, one completion function | Route **every** path that accepts an ID token through the same verifier — the redirect callback, a mobile SDK handing you an `id_token` directly, an embedded one-tap widget — each configured per provider with its JWKS source, issuer and expected audience; a provider with no such configuration *rejects* the direct-token path rather than decoding and trusting the token (better-auth's PayPal path accepted any decodable `id_token` unverified until 1.7 collapsed the per-provider verifiers into one). Likewise every route that finishes a callback (main, proxied, preview) calls one completion function: better-auth's proxied callback had its own copy and skipped the `iss` and `nonce` checks (#11930). |
| JWKS cache | Cache **per issuer** (a shared cache cross-contaminates keys between issuers) for ~5 minutes. An unknown `kid` triggers one refetch, which is how a rotated key is picked up; concurrent misses share it, and an issuer is refetched at most every 30 s, or made-up `kid`s make you fetch once per request. Time the fetch out (~5 s). A failed fetch means the token was never judged: answer with a retryable 503, not "invalid token". `skills/create-auth/references/features/mcp-server.md` has the full recipe, outage window included. |
| Outbound endpoint fetches (SSRF) | Your token, refresh, introspection, JWKS and discovery URLs are attacker-influenced the moment a tenant registers its own SSO/OIDC provider or you trust a discovery document's contents. Validate the **resolved** IP against the private-range block-list, and refuse redirects outright — `redirect: 'manual'`, any 3xx or opaque-redirect treated as a failure, never followed. See `input-validation.md`. |
| `scope` minimization | Request the minimum scopes. Review on each provider update — `profile` + `email` is enough for sign-in; don't request `offline_access` unless refresh is needed. |
| Consent / incremental auth | Reauthorize ("incremental consent") for elevated scopes. Don't silently acquire drive/contact/repo scopes on first sign-in. |
| Logout propagation (RP-initiated / back-channel) | On logout, revoke refresh tokens at the IdP when possible. For SSO-heavy apps, support back-channel logout (OIDC Front-Channel / Back-Channel Logout). |
| Dynamic provider registration | Don't enable dynamic client registration at your IdP endpoint unless strictly required — it's a footgun. |
| Device-code / cross-device approval | Ownership checks do not stop phishing: the attacker starts the request and the victim approves it with their own valid session (better-auth GHSA-q84f-53jg-9ppm, High). The approval page **must** show, from server-side records, the *registered* client's name (never the bare `client_id` the device sent), the exact scopes and resource, and the code to compare with the device in the user's hand, plus a warning not to approve a code received in a message or call. Approve stays disabled until those details load; Deny is always available. Show this page every time, even for a first-party client or remembered consent: the question is who holds the device, not whether the client is trusted (RFC 8628 §5.4). Accept device requests only from registered clients. Approving needs a recent authentication, like linking a provider. Read the approver's session from the store on claim, approve and deny, not from a cookie cache: a revoked session must not approve (better-auth #12198, #12216). |
| Open-redirect via `redirect_uri` trick | The `redirect_uri` parameter on your own authorize endpoint is a classic open-redirect vector. Validate it server-side before sending the user to the IdP. Reject dangerous schemes (`javascript:`, `data:`, `vbscript:`) and any value containing a fragment — RFC 6749 §3.1.2 forbids fragments in redirect URIs. |

### Checklist — SAML service provider

Use a maintained SAML library for XML parsing and signature checks; canonicalization is the one part of auth not to hand-write. Audit what is left to you:

| Check | Requirement |
|-------|------------|
| Read only what was signed | Usually the assertion is signed and the outer `Response` is not. Take every value you act on (`NameID`, attributes, `Audience`, `Recipient`, `NotOnOrAfter`, `InResponseTo`) from the element whose signature verified, never from the outer document. Require exactly one assertion and exactly one `Conditions`: XML-to-object parsers return an array for duplicates, and `conditions.notOnOrAfter` on an array is `undefined`, which reads as "no expiry". `Audience` (you), `Recipient` (your ACS URL) and `NotOnOrAfter` must be present and match. |
| Solicited responses | Tie the response to a request you sent: the `InResponseTo` in the signed bearer `SubjectConfirmationData` names a pending request, consumed once. An assertion without one is unsolicited; reject it unless IdP-initiated sign-in is an explicit opt-in, and never fall back to the outer `Response` attribute, which can be stripped or re-aimed. |
| Replay | Independently, every accepted assertion is single-use. Read its `ID` from the same parsed, signature-verified node the verifier used, never with a regex or a second parser: `ID="&#95;abc"` and `ID="_abc"` are the same signed value but different raw strings, and better-auth's replay cache let the re-spelled copy through when IdP-initiated sign-in was allowed (#12421). A missing or empty `ID` is a rejection, not a warning. Reserve `(IdP entity id, assertion ID)` with one atomic insert-if-absent **before** minting the session, and keep it until the assertion can no longer be accepted: the earlier of bearer `SubjectConfirmationData/@NotOnOrAfter` (required, SAML Profiles §4.1.4.2) and `Conditions/@NotOnOrAfter`, plus your leeway. A fixed 15-minute record lets a longer-lived assertion back in. |
| Clock leeway | Pass one configured leeway to the SAML library **and** to your own checks; a library default of zero rejects valid assertions before your tolerance applies. |
| Algorithm policy | Allow-list signature and digest algorithms (no SHA-1), read from the verified XML signature itself, on every binding, HTTP-POST included. |

### Incorrect

```typescript
// BAD: no state, no PKCE, implicit flow
const url = `https://accounts.google.com/o/oauth2/v2/auth?response_type=token&client_id=${id}&redirect_uri=${cb}`;
```

```typescript
// BAD: account linking on unverified email
async function onGithubCallback(profile) {
  const existing = await db.user.findUnique({ where: { email: profile.email } });
  if (existing) {
    await db.account.create({ data: { userId: existing.id, provider: 'github', providerAccountId: profile.id } });
  }
}
```

```typescript
// BAD: loose parse of an IdP claim — booleans arrive as strings, so "false" is truthy
if (idTokenClaims.email_verified) await linkToExistingUser(idTokenClaims.email);
```

### Correct

```typescript
// GOOD: ONE builder for every provider — authorization code + PKCE + state + nonce
const state = crypto.randomBytes(32).toString('hex');
const nonce = crypto.randomBytes(32).toString('hex');
const verifier = crypto.randomBytes(32).toString('base64url');
const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
// The issuer this request is bound to — compared byte-for-byte on the callback
const { issuer } = await getProviderMetadata('google'); // 'https://accounts.google.com'
// Names the provider too: B's callback rejects a record minted for A. When linking, add the session id.
await setTempCookies({ provider: 'google', state, nonce, verifier, issuer }); // sealed, HttpOnly, Secure, Path=/auth/callback

const url = new URL('https://accounts.google.com/o/oauth2/v2/auth');
url.search = new URLSearchParams({
  response_type: 'code',
  client_id,
  redirect_uri, // EXACT match to what's registered
  scope: 'openid email profile',
  state,
  nonce,
  code_challenge: challenge,
  code_challenge_method: 'S256',
}).toString();

// On the callback, before the token request:
const iss = new URL(req.url).searchParams.get('iss');
if (iss !== null && iss !== expected.issuer) throw new HttpError(400, 'Issuer mismatch');
if (iss === null && providerAdvertisesIss) throw new HttpError(400, 'Missing iss');
// `!==` IS the required comparison — do not normalize either side first.
```

```typescript
// GOOD: verified-email-only linking, keyed by provider account id
async function onGithubCallback(profile, verifiedEmails) {
  const id = profile.id; // never String(undefined), never a number already rounded above 2^53
  if (!(typeof id === 'string' && id.trim() !== '') && !Number.isSafeInteger(id)) {
    throw new HttpError(502, 'Provider returned no usable account id');
  }
  const providerAccountId = String(id);
  const emailVerified = verifiedEmails.some(e => e.email === profile.email && e.verified);
  const existingLink = await db.account.findUnique({
    where: { provider_providerAccountId: { provider: 'github', providerAccountId } },
  });
  // Refuses banned users, reads this link again under the user lock, and runs the 2FA gate
  const method = { provider: 'github', providerAccountId };
  if (existingLink) return db.$transaction((tx) => completeSignIn(existingLink.userId, method, tx));

  if (!emailVerified) {
    // Don't auto-link. Sign in as a new user or prompt for manual link.
    return createNewUser({ email: profile.email, emailVerified: false, provider: 'github', providerAccountId });
  }
  // The operator configured GitHub, so its verified email may attach to an existing user
  const attached = await db.$transaction(async (tx) => {
    const [user] = await tx.$queryRaw`SELECT id, email_verified FROM users
      WHERE email = ${profile.email} FOR NO KEY UPDATE`;
    if (!user) return null;
    if (await wasUnlinked(tx, user.id, method)) throw new HttpError(401, 'Sign in another way, then link GitHub');
    // Never verified: flip the flag and delete every credential and session, which a stranger may have planted
    if (!user.email_verified) await claimAndStrip(tx, user.id, profile.email);
    // A unique violation means a parallel callback was first: start the sign-in again
    await tx.account.create({ data: { userId: user.id, provider: 'github', providerAccountId } });
    return completeSignIn(user.id, method, tx);
  });
  if (attached) return attached;
  return createNewUser({ email: profile.email, emailVerified: true, provider: 'github', providerAccountId });
}
```

```typescript
// GOOD: strict parse of an IdP-supplied verified flag (OIDC claim or SAML attribute)
function isVerifiedClaim(raw: unknown): boolean {
  const value = Array.isArray(raw) && raw.length === 1 ? raw[0] : raw; // SAML attrs are string | string[]
  return value === true || value === 'true';       // anything else, incl. "false", is unverified
}

const emailVerified = isVerifiedClaim(idTokenClaims.email_verified);
```

### References

- [RFC 9700 — Best Current Practice for OAuth 2.0 Security](https://datatracker.ietf.org/doc/html/rfc9700)
- [OAuth 2.1 (draft)](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1)
- [RFC 7636 — PKCE](https://datatracker.ietf.org/doc/html/rfc7636)
- [RFC 9207 — OAuth 2.0 Authorization Server Issuer Identification](https://datatracker.ietf.org/doc/html/rfc9207)
- [RFC 8252 — OAuth 2.0 for Native Apps (BCP 212)](https://datatracker.ietf.org/doc/html/rfc8252)
- [RFC 8414 — OAuth 2.0 Authorization Server Metadata (§3.3 issuer validation)](https://datatracker.ietf.org/doc/html/rfc8414#section-3.3)
- [OpenID Connect Discovery 1.0 §4.3 — Provider Configuration Validation](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderConfigurationValidation)
- [OIDC Core — `nonce`](https://openid.net/specs/openid-connect-core-1_0.html#NonceNotes)
- [OpenID Connect Core §3.1.3.7 — ID Token Validation](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation)
- [RFC 8628 §5.4 — Device flow: Remote Phishing](https://datatracker.ietf.org/doc/html/rfc8628#section-5.4)
- [SAML 2.0 Profiles §4.1.4](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf)
- [OAuth 2.0 Form Post Response Mode](https://openid.net/specs/oauth-v2-form-post-response-mode-1_0.html)
- [Dirk Balfanz / Google — "Pre-Account Takeover" pattern via OAuth account linking](https://www.descope.com/blog/post/account-takeover-oauth)
