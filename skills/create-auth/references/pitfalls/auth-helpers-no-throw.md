# Pitfall: Shared auth helpers return a typed principal or `null` — never throw, never a truthy error

Helper functions like `getPrincipal()` sit behind every protected route, and end in an existence check: `if (!auth) return 401`. That contract has three parts, and the first two have each shipped as an advisory.

**Never throw.** A DB outage, a timeout, a malformed cookie, or a malformed `Authorization` header must all resolve to `null`, not propagate. Auth.js's `getToken()` URL-decoded the bearer value before validating it whenever no session cookie was present, so a single unauthenticated request carrying `Authorization: Bearer %E0%A4%A` — invalid percent-encoding — threw out of every route that called it (GHSA-xmf8-cvqr-rfgj). Attacker-controlled bytes reach this helper before anything has been authenticated: bad base64, bad JSON in a signed cookie, a token of the wrong length, a header with no space after `Bearer` — decode and parse defensively, and treat every failure as "no session".

**Never return anything truthy on failure.** The failure value is exactly `null`/`None`/`nil` — not `{ error }`, not `undefined`-vs-`null` ambiguity, not a user object with an `error` field. Auth.js v5 populated the `auth` object with `{ message: "There was a problem with the server configuration…" }` when configuration was broken; every `if (req.auth)` gate then evaluated true for every visitor, and a deploy that dropped an env var silently turned into "everyone is signed in" (GHSA-8fpg-xm3f-6cx3, CWE-636). Configuration errors fail **closed** at the request boundary and **loudly** at startup — validate secrets and provider config at boot (module load / cold start on serverless), not on first use, and treat a config-error log line as a failed health check.

**Say how the caller authenticated.** A bare user hides whether a person or an API key is calling, and both arrive in the same `Authorization: Bearer` header. Return `{ userId, via: 'session' | 'api-key', sessionId?, scopes? }`. Routes accept sessions only by default and opt in to keys per route, naming the scope; credential, account, session and key management never opt in, or a leaked read-only key mints itself an unscoped one. A key with no scopes is still not a session, and never build a fake Session object for one: every `if (session)` would accept it.

```typescript
// BAD — one DB hiccup, or one malformed header, crashes all authenticated routes
export async function getPrincipal(request: Request) {
  const raw = request.headers.get('authorization')?.slice('Bearer '.length) ?? '';
  const token = decodeURIComponent(raw);            // throws on bad %-encoding
  const session = await findSessionByToken(token);  // throws on DB error
  // ...
}

// BAD — truthy on failure: `if (auth)` in every caller now passes
export async function getAuth(request: Request) {
  try { /* ... */ } catch (e) { return { error: e.message }; }
}

// GOOD — graceful degradation, and exactly null on every failure path
type Principal =
  | { userId: string; via: 'session'; sessionId: string }
  | { userId: string; via: 'api-key'; scopes: string[] | null }; // null = any route that opted in to keys

export async function getPrincipal(request: Request): Promise<Principal | null> {
  try {
    const token = bearerFrom(request);          // returns null when absent or malformed
    if (!token) return null;
    if (looksLikeApiKey(token)) return await principalFromApiKey(token); // same null contract
    const session = await findSessionByToken(token);     // looks up sha256(token): only the hash is stored
    if (!session || session.expiresAt < new Date()) return null;
    if (session.twoFactorVerified === false) return null; // Two-Factor: a pending challenge is not a session
    const user = await findUserById(session.userId);
    if (!user || !isActive(user)) return null;  // row gone, banned or disabled
    return { userId: user.id, via: 'session', sessionId: session.id };
  } catch (err: any) {
    // observable, but not to the caller; not `err` itself, ORM messages carry the token as a bound param
    logger.error('auth helper failed', { name: err?.name, code: err?.code });
    return null;
  }
}

// The guard every route uses. No `scope` = sessions only, so a key gets in only where a route names one
export async function authorize(request: Request, scope?: string) {
  const auth = await getPrincipal(request);
  if (!auth) return { deny: 401 } as const;
  if (auth.via === 'api-key' && (!scope || (auth.scopes && !auth.scopes.includes(scope)))) return { deny: 403 } as const;
  return { auth } as const;
}
```

Routes go through the guard, not through a bare `if (await getPrincipal(req))`, which a key would pass, and they authorize on a concrete property when they need more than "signed in" (`auth.via === 'session'`, the user row's `emailVerified` or `role`), never on the bare truthiness of a value that could be something other than a principal.

`null` therefore means "not authenticated *or* could not tell". That is safe for granting access and wrong for reporting a revocation: sign-out must not call this helper first, or an outage reads as "already signed out" and answers 200 while the session lives. It deletes by token directly and reports the store's error (`references/pitfalls/api-error-handling.md`). `GET /session` likewise answers 500, not 401, when the store fails, because the client drops its token on a 401.
