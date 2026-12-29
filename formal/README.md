# Races, checked by a model and a proof

`AuthRaces.tla` is a [TLA+](https://lamport.azurewebsites.net/tla/tla.html) model of what the `create-auth` skill says about locking: which rows a request locks, in which order, and in which transaction. The checker, TLC, tries every order in which concurrent requests for one user can interleave, and prints the steps when a rule breaks.

```bash
node formal/check.mjs
```

It needs Java. It first checks the design, then puts known mistakes back in one at a time and expects each to be caught, so a clean result is not just a model that notices nothing. Add `3` to run three requests at a time as well.

```bash
node formal/compare.mjs
node --test formal/flows.test.mjs
node --test formal/template.test.mjs
```

The first gives the same requests, with the same mistakes, to TLC and to the checker that ships with the `find-auth-races` skill, and compares the answers pair by pair. The second tests what only that checker knows, and that it notices when a lock, a second look or a delete is taken out of `flows.json`. The third is about the small TLA+ template that the skill gives to its users: it must run, every defect in it must be caught, and its runner must notice a model that is not in order.

```bash
node formal/prove.mjs
```

This one is about any number of requests. It needs [Lean 4](https://lean-lang.org/install) and is explained [below](#the-proof). `pnpm formal` runs them all.

## What it covers

**Requests:** password sign-in, completing a 2FA challenge, magic-link sign-in, confirming an email, password reset, password change, ban, sign-out, asking for a reset link, for a magic link or, when the first confirmation link was lost, for one that sets a new password, and asking for and confirming another email address.

**Rules**, each an invariant at the end of the file:

- No session, link or trusted device from before a new password outlives it, and no password is changed on the strength of one that did.
- A link works only while the account has the address it was sent for.
- A banned user has no session, and a completed ban stays.
- When the owner claims a row that somebody else may have made, nothing planted on it is left.
- Once somebody has asked for another confirmation mail, no link is left that would confirm the password already on the row.
- One live link per purpose; a link or challenge works once, only for its own purpose, and is spent only together with what it was for.
- With 2FA on, only the second factor gives a full session.
- No deadlock.

A request can also die at any step.

## What it does not say

- **It checks the design, not the code.** Nothing ties a reference file to the model automatically. When a file's locking changes, compare the two by hand.
- **PostgreSQL at READ COMMITTED only.** At REPEATABLE READ a reset can miss a session that a sign-in inserted while the reset waited for the lock. MySQL and SQLite lock differently.
- **One connection per transaction.** If all requests share a single database connection, no lock keeps them apart.
- **A few requests, one user.** The model does not exclude races that need more at once. The proof does, for the rules it covers.
- **Not modelled:** sign-up, passkeys, API keys, OAuth, email and SMS codes, phone numbers, handoff and device codes, invitations, signing in on a trusted device, deleting the account, expiry, links or sessions kept in KV.
- **Not everything it uses is needed.** It passes with `FOR UPDATE` in place of `FOR NO KEY UPDATE` too; that choice is about not blocking unrelated inserts.
- **Nothing about usefulness.** A sign-in that answers "ok" without creating a session breaks no rule.
- **Nothing about waiting.** A steady stream of sign-ins can delay a ban, and the model does not notice.

## The proof

`Revocation.lean` proves two things about any number of requests, in any order, each free to stop at any step:

- `safe`: if every request follows one rule, then after a reset, ban or other revocation nothing is open that it had to end, and nothing of those kinds that was made on the strength of such a row.
- `used_once`: a one-time row that is found and spent in one statement is never spent twice. This needs no rule.

The rule is `Request.ok`. Whoever stores something that opens the account holds the lock on the user row and has looked again, under that lock, at everything it rests on. Whoever ends access takes the lock alone and deletes every kind it has to, in one transaction.

The lock on another row can stand in for the lock on the user row. A refresh token is stored under the lock on the row of its grant. That is as good if the request finds the grant still there under that lock and looks again at everything else the token rests on, and if every revocation that ends the tokens also ends the grants, all of them, and deletes the grants in an earlier statement than the tokens. A revocation then waits for whoever holds a grant, and sees the token that one stored. Whoever comes later finds no grant.

The end of the file has sixteen requests that leave a part of the rule out, each with an order in which that goes wrong.

`flows.json` says what `create-auth` tells the requests in it to do. `prove.mjs` turns it into Lean, which checks that every request follows the rule. It also checks, on thousands of random requests, that the copy of the rule in `find-auth-races` agrees with Lean.

What the proof does not say:

- **The same limits as the model** on the design versus the code, PostgreSQL at READ COMMITTED, one connection per transaction, and usefulness.
- **How PostgreSQL works is assumed.** A statement is one step here. Only a `delete` can begin earlier: it waits for whoever holds a row it saw, and misses rows that were stored meanwhile. Locks are on the user row and on rows that a request locks, spends or deletes; that a new row also locks the rows it refers to is left out. The model has the finer picture. A step after the lock must be a statement of its own: rows joined into the locking `SELECT` are older than the lock.
- **Only what a revocation ends.** `flows.json` says which kinds those are, and why it leaves the others. If a reset leaves a kind alone, a row made from a row of that kind is not followed back to the old password.
- **Not every request.** `flows.json` lacks sign-up, usernames, a password reset by SMS, and deleting the account.
- **Not organizations.** The map is about one user, and an organization is shared by several. An invitation is in it as a row of whoever sent it. The lock on the organization, roles, removing a member, the last owner and auto-join are not.
- **Not the end of a single row.** Only `delete` ends a kind, and it ends all rows of it. Sign-out, an API key that is revoked, and a passkey or linked account that is removed are in the map, but nothing checks that what was made with that one row ends too. The second look at the passkey in a sign-in is tried only against a claim, which deletes them all. Revoking another session by its id, disconnecting an app, and a code or refresh token that is used twice are missing, as are access tokens.
- **Not what is no kind.** The second factor itself, passkey challenges, attempt counters, the list of unlinked providers, and whether a sign-in is recent enough. So nothing notices when "turn off 2FA" does not look at the session again.
- **Not deadlocks, 2FA being skipped, which rows have to be claimed, or links to an old address.** Those are the model's.
- **The rule is enough, not necessary.** A request can break it and still be safe.

## Changing it

`Program` lists each request as SQL statements. Change the statements there and run the check. A new mistake worth remembering goes in as a fault: branch on `Has("name")` and add the name to `check.mjs`. Then make the same change in `flows.json` and run `prove.mjs`.
