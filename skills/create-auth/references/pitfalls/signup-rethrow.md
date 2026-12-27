# Pitfall: Sign-up gives one opaque reply — recognize duplicates by error code, and never re-throw

Sign-up catches the unique violation on `email` so that it does not reveal which addresses are registered. Three things go wrong around that catch.

**The reply is itself an oracle.** Returning a fake user and a fake token for a duplicate looks indistinguishable, but one `GET /session` with that token tells them apart: 200 means new, 401 means already registered. Opaque sign-up and auto-sign-in are mutually exclusive, so both branches return the same `{ status: "check_email" }`, with no user, no token, no Session and no cookie. If the product wants auto-sign-in, take the honest `409` in `SKILL.md` instead.

**The re-throw.** A `throw err` fallback turns a database outage or a missing table into a raw error response the client can't parse. Return a generic JSON `500`.

**The guess.** A catch-all that treats *every* exception as a duplicate answers each sign-up during an outage with a cheerful 200 and creates nothing. Matching "unique" in the message is no better: see below.

```typescript
// BAD — a fake token is an oracle, the matcher reads text, the fallback re-throws
} catch (err) {
  if (err.message.includes("unique")) return jsonResponse({ user: fakeUser, token: fakeToken });
  throw err;
}

// GOOD — one reply for both branches, everything else a logged JSON 500
const passwordHash = await hashPassword(password); // before the insert: both branches pay for it
let created = true;
try {
  await db.$transaction(async (tx) => { /* insert User, credential Account, VerificationToken */ });
} catch (err: any) { // outside the transaction, which has rolled back
  // ?? true: the driver does not name the index, and email is the only one sign-up can violate
  const duplicateEmail = isUniqueViolation(err) && (violatedIndex(err)?.includes("email") ?? true);
  if (!duplicateEmail) {
    logger.error("sign-up failed", { name: err?.name, code: err?.code }); // not err: it carries bound params
    return jsonResponse({ error: "Internal server error" }, 500);
  }
  created = false;
}
runInBackground(() => (created ? sendVerifyEmail(email, rawToken) : sendAlreadyRegisteredNotice(email)));
return jsonResponse({ status: "check_email" });
```

`runInBackground` is a queue or `waitUntil` that catches and logs: a mail outage must not answer 500 on one branch only.

## `isUniqueViolation` reads the driver's code, not the message

ORMs wrap the driver error, and the wrapper's message is often the SQL plus its bound **params**, which are user input. Drizzle's does this: matching its text misses a real duplicate (500 for registered addresses, 200 for the rest) and fires on another failure when the user's name is "unique". Follow `cause` to the error that carries a code (better-auth #12853, #12957).

```typescript
// Keep only the codes your driver uses
const UNIQUE = new Set(["23505", "P2002", "ER_DUP_ENTRY", "1062", "SQLITE_CONSTRAINT_UNIQUE", "2067", "2601", "2627"]);
function isUniqueViolation(err: unknown): boolean {
  for (let e: any = err, i = 0; e && i < 5; e = e.cause, i++) {
    if ([e.code, e.errcode, e.errno, e.number].some((c) => c != null && UNIQUE.has(String(c)))) return true;
  }
  return false;
}
// The index name, where the driver exposes it (pg: constraint, postgres.js: constraint_name,
// Prisma: meta.target, or with a Prisma 7 driver adapter the nested index name)
function violatedIndex(err: unknown): string | undefined {
  for (let e: any = err, i = 0; e && i < 5; e = e.cause, i++) {
    const name = e.constraint ?? e.constraint_name ?? e.meta?.target
      ?? e.meta?.driverAdapterError?.cause?.constraint?.index;
    if (name != null) return String(name);
  }
}
```

- **Go**: `errors.As(err, &pgErr) && pgErr.Code == "23505"` with `*pgconn.PgError`; the index is `pgErr.ConstraintName`
- **sqlx**: `e.as_database_error().is_some_and(|d| d.is_unique_violation())`, then `d.constraint()`
- **SQLAlchemy**: catch `IntegrityError` and check the SQLSTATE on `.orig`. **Spring**: catch `DataIntegrityViolationException` and check that the root `SQLException.sqlState` is `23505`. Both classes also cover NOT NULL and foreign-key failures, so the class alone proves nothing
- A driver that reports only a base code (`SQLITE_CONSTRAINT` on libSQL and D1) is the one case for matching SQLite's fixed text `UNIQUE constraint failed: users.email`, on the *driver* error and never on a wrapper

Only the **email** index earns the opaque reply. When the same insert can violate another one (a username), check which index fired; if the driver does not say, look the email up after the rollback.
