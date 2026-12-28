# Pitfall: Single-use tokens must be consumed atomically, and attempts reserved before comparing

Every "check then consume" sequence on a single-use credential is a race. Two concurrent requests both find the token unconsumed, both pass the check, and the token is redeemed twice — two sessions minted from one magic link, one reset link changing the password twice, a 2FA challenge accepted after it already completed. Duplicate form submissions and client retries trigger this in practice, not just attackers.

Consume with a single conditional write and gate on the affected-row count. This works on every SQL database without locks or serializable transactions — the database serializes the writes for you.

```typescript
// BAD — find, check, then delete: two requests interleave between the
// findUnique and the delete, and both mint a session
const row = await db.magicLinkToken.findUnique({ where: { tokenHash } });
if (!row || row.expiresAt < new Date()) return unauthorized();
await db.magicLinkToken.delete({ where: { id: row.id } });
return signInByEmail(row.email);

// GOOD — read for data if needed, but the *gate* is one conditional write;
// exactly-one-row-changed decides who wins
const row = await db.magicLinkToken.findUnique({ where: { tokenHash } });
if (!row) return unauthorized();
return db.$transaction(async (tx) => {
  await lockUserByEmail(row.email, tx); // first, or the session can outlive a password reset
  const consumed = await tx.magicLinkToken.deleteMany({
    where: { id: row.id, expiresAt: { gt: new Date() } },
  });
  if (consumed.count !== 1) return unauthorized(); // a concurrent request got here first
  return signInByEmail(row.email, tx); // sign-up gate, strip if unverified, then completeSignIn
});
```

In raw SQL the read and the gate collapse into one statement: `DELETE FROM magic_link_token WHERE token_hash = $1 AND expires_at > now() RETURNING email` — proceed only if a row came back. For tokens that must be retained for audit, use `UPDATE … SET consumed_at = now() WHERE token_hash = $1 AND consumed_at IS NULL AND expires_at > now()` and check the row count.

This applies to every single-use credential: password-reset tokens, magic links, email/phone OTP codes, 2FA sign-in challenges, 2FA backup codes, WebAuthn challenges, organization invitations, OAuth authorization codes, and refresh-token rotation. Backup codes kept as one JSON list are a read-modify-write: guard the update with the list you read (`… SET backup_codes = $new WHERE user_id = $1 AND backup_codes = $old`), or give each code its own row — see `references/features/two-factor.md`.

## Guessable codes: reserve the attempt, then compare

A 6-digit code is protected by its attempt cap, and counting *after* a mismatch does not enforce it: a parallel burst is compared thousands of times while the counter still reads 0. Spend the attempt first, in one conditional write, and compare only against what it returns. **Commit that write before comparing**: inside the handler's own transaction (Spring `@Transactional`, a per-request SQLAlchemy session), the exception that answers 401 rolls it back and every wrong guess is free.

```sql
UPDATE email_verification_code SET attempts = attempts + 1
WHERE id = $1 AND attempts < 5 AND expires_at > now()
RETURNING code_hash;
```

No row means exhausted or expired, and the submitted code is never looked at. On a match, consume with the conditional delete.

- **An "is this code right?" step is a guess.** A check-only endpoint makes the same reservation (parallel guesses got past the limit on better-auth's, GHSA-2f9c-7xj7-gh55); a correct check leaves the row usable for the final call but still costs an attempt.
- **If the verifier itself errors**, answer 500 and give the attempt back with an atomic decrement on the row's `id`, not on its target: a code sent meanwhile would gain a guess. A wrong code never gets it back.
- **Counters are `NOT NULL DEFAULT 0` in the database**, not only in the ORM: `NULL + 1` is `NULL`, so depending on the guard the cap never fires or always does.
- **One live code per target, enforced by the database.** Put a unique constraint on the target (or `(purpose, target)`) and issue with one upsert that replaces the id, hash and expiry and resets `attempts`. Delete-then-insert leaves two live codes, each with its own budget, when two sends overlap. The upsert's reset is safe only behind a per-target send limit, or resending buys guesses.
- **Consume the code you compared**: `DELETE … WHERE id = $1 AND code_hash = $2`, so a slow check of the old code cannot remove one sent meanwhile. Never consume a row and write it back to record a wrong guess; that is how a used code comes back to life.

## The same race in a KV store

The fix is the same. A challenge or token kept in Redis/KV (`PasskeyChallenge` may live there; the `email-verify:{sha256(token)}` pattern in `references/features/kv-cache.md`) must be consumed with one read-and-delete operation — `getAndDelete` (Redis `GETDEL`, `DELETE … RETURNING` on a table-backed store) — never `get` followed by `delete`. When the presented value *is* the lookup key — a magic-link or reset token hash, an OAuth `state`, a WebAuthn challenge — consume first and treat "nothing came back" as the failure: a fresh options call or a fresh link is the remedy, and there is nothing to guess. A **low-entropy code keyed by its target** (`otp:{target}`, a 6-digit SMS/email code) is different: `increment` the attempt counter first, refuse if the value it returns is over the cap, compare, and consume with `getAndDelete` **only on a match**, treating it as a failure unless the value that came back is the one you compared — consuming on every presentation would let a single typo burn the owner's code, and the attempt cap, not the consume, is what bounds guessing. Counters that gate anything — OTP attempts, lockout counts, rate-limit buckets — are the read-modify-write version of the bug: `get` → compare → `set(count + 1)` lets a burst of concurrent requests all read the same stale count and all pass. Bump them with an atomic `increment` and decide on the value it returns (`INCR` + `EXPIRE` set only when the key is created; `INSERT … ON CONFLICT DO UPDATE SET value = value + 1 RETURNING value`).

## Order: check, then consume and write together

Run every check that does not depend on the token — new-password policy, breach check, field shapes, required fields, size limits — and the password hashing before the conditional write; a too-short new password must not burn the reset link. Then put the consume in the **same transaction** as the mutation it authorizes. For a sign-in that mutation is the new session: lock the user row, consume, then mint (**Signing in with a mailed link or a code** in `SKILL.md`). An *error* rolls both back and leaves the link usable. A *refused proof*, such as an address that changed since issuance, commits the consume and changes nothing else. This is a rule about ordering, not a licence to keep the token alive on failure — a wrong or expired code still counts against the attempt cap and still dies at the ceiling.

A related but distinct rule covers proofs rather than counts: when the thing being recorded is *that a value was verified* — a phone number, a domain, an email — and the verification made an external round trip, the write must also name the value proved — see `references/pitfalls/async-proof-value-binding.md`.
