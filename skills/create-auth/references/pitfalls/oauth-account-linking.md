# Pitfall: OAuth account lookups key on the (providerId, accountId) tuple

A family of account-takeover bugs lives in OAuth callback code. Most treat the provider's user id as globally unique or mutable; the rest let a callback finish a flow it should not, one started with another provider or from a session that has since been revoked:

**Cross-provider ID collision.** Provider user ids share no namespace — GitHub's numeric `12345` and another provider's `12345` are different people. A lookup by `accountId` alone signs the GitHub user into whichever row some other provider created first.

**Null id stringification.** When a provider returns a malformed or scope-restricted profile, `profile.id` is `undefined`; interpolating it stores the literal string `"undefined"` as the account key. Every broken profile then maps to the *same* account row — the first person to hit the bug creates the row, and everyone who hits it after signs in as them.

**The key must survive parsing exactly.** A numeric id above 2^53 is altered when JSON numbers become doubles (JavaScript, or Go decoding into `any`), so `String(profile.id)` can store a neighbour's id and two people share one row. Decode ids as strings or 64-bit integers (a typed `int64` field or `json.Number` in Go). In JavaScript accept only a non-empty string or a `Number.isSafeInteger` number; if the provider also returns a string form of the id, use that. The database must compare the key exactly too: MySQL and SQL Server defaults match `AbC` to `abc`, so give both columns a binary collation and re-compare the fetched row in code (see the exact-comparison rule for identifiers in `SKILL.md`).

**One label in front of two authorities.** `providerId` must name the *issuing authority*, not the config key you happened to type. Point one `"sso"` / `"oidc"` label at several customer IdPs and subject `12345` from tenant A resolves to tenant B's row — the collision above, now inside a single provider. Two config entries for one IdP fail the other way: one person becomes two accounts, and the second carries none of the first's 2FA enrollment or revocations. For federated providers derive the value from the protocol issuer — `iss` in the ID token, the SAML entity id — or from an immutable id you map 1:1 to it, never from a renameable display name. Locally issued factors (`"credential"`, `"magic-link"`, `"email-otp"`, `"phone"`) are each their own authority and keep their fixed labels.

**An issuer string is only an authority while the operator alone registers providers.** Keying on `iss` / the SAML entity id assumes every provider configuration was written by you. Once users or tenants can register their own OIDC or SAML provider (personal SSO, per-organization SSO), the registrant *types* the issuer and owns the endpoints and signing keys behind it: they register a provider claiming the real IdP's issuer, sign an assertion carrying the victim's subject or NameID, and an `(issuer, accountId)` lookup hands them the victim's account — the assertion was valid for *their* registration and proved nothing about the real IdP's namespace. better-auth GHSA-mx9r-x6ww-qjw9 (`@better-auth/sso` 1.7.0–1.7.2) shipped exactly this; the fix restores lookup on the registration's own `providerId` plus the asserted subject. So: for a registrable provider, the authority half of the key is the **server-generated id of the registration that verified the assertion**, never the issuer it asserts; an identity row is never shared across registrations owned by different principals; and the issuer-grouping shape below is reserved for operator-configured providers. Do not try to fix this by rejecting duplicate issuers at registration — the first registrant of a popular issuer would then squat it.

**The pre-redirect record must name the provider it was minted for.** `state`, `nonce`, and the PKCE `code_verifier` are written before the redirect and read back on the callback. If that record — a cookie, a KV entry, a DB row — is not bound to the provider that created it, a value minted while starting a sign-in with provider A satisfies the callback for provider B. In an app that allows linking a second provider while signed in: the *victim* is lured into starting a legitimate same-origin flow with a provider whose authorization request the attacker can observe (one the attacker runs, say); the attacker lifts `state` from that request, obtains a code for *their own* account at the target provider B, and drives the victim's browser to B's callback with that code — the global check cookie matches, and the attacker's B account is linked to the victim's user. Auth.js shipped this as GHSA-x445-f3h2-j279 (CWE-345/346/940). Store the provider id (and, for federated providers, the issuer and client id) *inside* the sealed record next to `state`/`nonce`/`verifier`, and on the callback require the record's provider to equal the callback's provider before anything else is checked — a mismatch discards the code unredeemed. A single sealed cookie is fine as long as its payload names the provider (that is exactly the Auth.js fix); if you need concurrent flows, keep the record server-side, keyed by `state` **and** tied to the browser's pre-auth cookie — a record reachable by `state` alone is the login-CSRF the `state` check exists to stop. PKCE on every provider is the advisory's stated mitigation and raises the bar, but it does not replace the binding: an attacker who can observe the whole authorization request also sees `code_challenge` and can put it on their own request at B.

**The record must also name the session that started a link.** A link flow spans a redirect the user can sit on for minutes. Store the initiating **session id** in the server-side record (or a hash of its token — never the raw token in a readable cookie) next to the target `userId`, and in the transaction that inserts the Account row lock the user row first (`FOR SHARE`; `BEGIN IMMEDIATE` on SQLite), then re-read that session from the durable store with the same row lock, so neither a password reset nor the revocation of that one session can commit between the read and the insert. Locking only the session deadlocks with a reset that holds the user row `FOR UPDATE`. The session exists, is unexpired, and belongs to the same user. With only `userId` in the record, a thief who started a link from a stolen session completes the callback after the owner has revoked every session, and their provider account becomes a sign-in method that outlives the revocation and any password reset (better-auth #12198). A missing or dead session fails the link and discards the code; if the session was rotated in between, the user starts again — never fall back to `userId` alone.

**The subject must come from a token minted for *you*.** A userinfo endpoint answers for a token issued to **any** app, so resolving identity from an access token the client posted signs in whoever that token belongs to. On a direct-token path (mobile SDK, one-tap) read the subject from the verified ID token only and ignore the access and refresh tokens beside it; on every flow, a userinfo response whose `sub` differs from the ID token's is rejected (OIDC Core §5.3.2). Providers with only opaque tokens need the inspection step in `skills/security-best-practice/rules/oauth-oidc.md`.

**"The provider's id" is not always immutable.** Read the subject from the verified ID token or signed assertion — OIDC `sub`, SAML `NameID`, plain OAuth `id` — never from a profile-mapping callback or a follow-up profile API. Those exist to populate display attributes; let one define identity and a mapping change silently re-points a live link. Then use the claim the provider *documents* as immutable: Microsoft Entra's `sub` is pairwise to your application registration, so rotating your own app registration orphans every link you hold; `oid` is the tenant-stable one.

```typescript
// BAD — bare-id lookup, id never checked for null
const account = await db.account.findFirst({
  where: { accountId: String(profile.id) },
});

// GOOD — reject missing or rounded ids, then look up by the full tuple
function accountKey(id: unknown): string {
  if (typeof id === 'string' && id !== '') return id;
  if (typeof id === 'number' && Number.isSafeInteger(id)) return String(id);
  throw new HttpError(502, 'Provider returned no usable account id');
}
const account = await db.account.findUnique({
  where: {
    providerId_accountId: { providerId: 'github', accountId: accountKey(profile.id) },
  },
});

// Federated / multi-tenant: both halves of the key come from the verified token
const claims = await verifyIdToken(idToken); // signature, iss, aud, exp, nonce
const subject = provider === 'microsoft' ? claims.oid : claims.sub; // Entra sub is per-app-registration
if (!claims.iss || !subject) throw new HttpError(502, 'No stable issuer/subject');
const federated = await db.account.findUnique({
  where: { providerId_accountId: { providerId: claims.iss, accountId: subject } },
});
```

Back the lookup with a unique constraint on `(providerId, accountId)` — the core schema in this skill defines it — so even a buggy code path cannot create colliding rows. The same tuple rule applies when unlinking a provider and when checking "is this provider already linked".

If `providerId` has to stay a *configuration* label — because two configurations legitimately point at one authority (a consumer client and a workspace client for the same Google issuer), or because the row also records which client configuration last minted its tokens — add a separate `issuer` column carrying the authority and move the unique constraint to `(issuer, accountId)`: `iss` for OIDC, the SAML entity id, a fixed `local:<factor>` for locally issued factors, and for a plain-OAuth provider that has no `iss` (GitHub) a synthetic value you commit to never renaming (better-auth 1.7 uses `local:oauth:<encodeURIComponent(providerId)>`). Two configurations for one issuer then share one identity row — one person, one account, the last configuration's tokens on it. Either way, exactly one column names the authority, that column is what the unique constraint and every lookup use, and it is never derived from an email, an unverified request value, or a config key you might later rename.
