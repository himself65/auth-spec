# Pitfall: API routes must catch database errors — and never report a failed write as done

All API route handlers that touch the database **must** wrap DB calls in try/catch and return a JSON error response on failure. Never let a database error (e.g., missing table, connection failure) propagate as an unhandled exception — many frameworks will return the raw error text, and the client will fail to parse it as JSON.

```typescript
// BAD — raw DB error leaks to client as non-JSON text
export async function GET(request: Request) {
  const session = await findSessionByToken(token); // throws if table missing
  // ...
}

// GOOD — always returns JSON
export async function GET(request: Request) {
  try {
    const session = await findSessionByToken(token);
    // ...
  } catch {
    return jsonResponse({ error: "Internal server error" }, 500);
  }
}
```

This applies to **every** route: sign-up, sign-in, session, sign-out, and all feature routes (passkey, OTP, etc.).

## Catching is not swallowing: the write decides the response

The opposite mistake is an error that is caught and then ignored (`let _ =`, an unchecked `ExecContext`, an empty `catch`) in front of `{ "success": true }`. The user is told a stolen session is dead while it still works, which is worse than an error page (better-auth #12858).

```typescript
// BAD — reports a sign-out that may not have happened, and drops the token needed to retry it
await db.session.deleteMany({ where: { token } }).catch(() => {});
return jsonResponse({ success: true }, 200, { "Set-Cookie": clearedCookie });

// GOOD — zero rows is success (already gone); an error is a 500 that leaves the cookie alone
try {
  await db.session.deleteMany({ where: { token } });
} catch {
  return jsonResponse({ error: "Could not sign out, try again" }, 500);
}
return jsonResponse({ success: true }, 200, { "Set-Cookie": clearedCookie });
```

- Sign-out, revoke, ban and delete succeed only after **every** store confirmed the removal. Order: commit, purge cached sessions, then notifications and hooks that can throw. A failed purge fails the request. One KV write comes before the commit, under the user row lock: the `sessions-revoked-before` cutoff for sessions that live in KV (`references/features/kv-cache.md`). Written after it, a crash in between leaves every old session alive.
- A session token, link, code or challenge is returned or sent only after its row is stored. Inside a transaction check each statement: PostgreSQL turns the `COMMIT` of an aborted transaction into a rollback, and many drivers do not report it.
- The exception is an endpoint that hides whether an account exists: log the failure, send nothing, and keep the generic reply, because an error only one branch can raise is an oracle.
