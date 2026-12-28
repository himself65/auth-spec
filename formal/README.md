# Races, checked by a model

`AuthRaces.tla` is a [TLA+](https://lamport.azurewebsites.net/tla/tla.html) model of what the `create-auth` skill says about locking: which rows a request locks, in which order, and in which transaction. The checker, TLC, tries every order in which concurrent requests for one user can interleave, and prints the steps when a rule breaks.

```bash
node formal/check.mjs
```

It needs Java. It first checks the design, then puts known mistakes back in one at a time and expects each to be caught, so a clean result is not just a model that notices nothing. Add `3` to run three requests at a time as well.

```bash
node formal/compare.mjs
node --test formal/flows.test.mjs
```

The first gives the same requests, with the same mistakes, to TLC and to the checker that ships with the `find-auth-races` skill, and compares the answers pair by pair. The second tests what only that checker knows. `pnpm formal` runs all three.

## What it covers

**Requests:** password sign-in, completing a 2FA challenge, magic-link sign-in, confirming an email, password reset, ban, sign-out, and sending each of the three links.

**Rules**, each an invariant at the end of the file:

- No session and no link from before a password reset outlives it.
- A banned user has no session, and a completed ban stays.
- When the owner claims a row that somebody else may have made, nothing planted on it is left.
- One live link per purpose; a link or challenge works once, only for its own purpose, and is spent only together with what it was for.
- With 2FA on, only the second factor gives a full session.
- No deadlock.

A request can also die at any step.

## What it does not say

- **It checks the design, not the code.** Nothing ties a reference file to the model automatically. When a file's locking changes, compare the two by hand.
- **PostgreSQL at READ COMMITTED only.** At REPEATABLE READ a reset can miss a session that a sign-in inserted while the reset waited for the lock. MySQL and SQLite lock differently.
- **One connection per transaction.** If all requests share a single database connection, no lock keeps them apart.
- **A few requests, one user.** Races that need more at once are not excluded.
- **Not modelled:** sign-up, passkeys, OAuth, email and SMS codes, changing the email address, deleting the account, expiry, links or sessions kept in KV.
- **Not everything it uses is needed.** It passes with `FOR UPDATE` in place of `FOR NO KEY UPDATE` too; that choice is about not blocking unrelated inserts.
- **Nothing about usefulness.** A sign-in that answers "ok" without creating a session breaks no rule.
- **Nothing about waiting.** A steady stream of sign-ins can delay a ban, and the model does not notice.

## Changing it

`Program` lists each request as SQL statements. Change the statements there and run the check. A new mistake worth remembering goes in as a fault: branch on `Has("name")` and add the name to `check.mjs`.
