---
name: find-auth-races
description: Find login bugs that reading the code misses, and prove each one against a running app. Use when the user wants to test their login, password reset, session revocation, account ban, magic link, 2FA or refresh-token code for race conditions, for access that outlives a password reset or a ban, or for one-time links that work twice; or asks to "prove", "reproduce", "model-check" or write a TLA+ model of auth code.
---

# Find Auth Races

A login system can be right in every single request and still be wrong when two overlap. A thief signs in with the stolen password; while the server is still hashing it, the owner resets the password and all sessions are deleted; then the thief's session is stored. The owner was told the account is safe.

Some holes do not even need an overlap: the reset ends the sessions, and nobody thought of the remembered device.

You find these in three steps: **copy** the flows out of the code, let a program **try every order** in which they can overlap, then **run** the bad orders against the real app and a real database.

**Only what you reproduced is a finding.** The first two steps give candidates. Many are harmless because of code elsewhere, and a report with invented holes costs the reader more than it gives.

`${CLAUDE_SKILL_DIR}` below is this skill's directory.

## Step 1: Map what opens an account

Read the whole repository, not only `auth/`. List:

1. **Everything that opens an account**, and every line that creates one: sessions, refresh tokens, remembered devices, API keys, OAuth codes and grants, passkeys, linked logins, reset and sign-in links, one-time codes, pending 2FA challenges, sessions for support staff, sessions handed to a WebView or CLI. Search for writes to each table, not for function names: the forgotten writer is the usual bug.
2. **Everything that ends one**: password change, reset, reset by staff, sign out everywhere, disable, delete, credential removal, reuse detection.
3. **What each request relies on** when it opens something: the password hash it compared, the link, the session of the caller.
4. **What decides who gets in** without being access itself: the phone or app of the second step, a recovery address. If a thief can change it, and a reset leaves it, the owner's own codes go to the thief.
5. **Where access is checked on use.** If every request reads the user row and refuses a disabled one, a leftover session of a disabled user does nothing, until somebody enables the account again.

### Who forgot to clean up?

Make a table: one row for everything in lists 1 and 4, one column for every action in list 2, and one for the moment the owner first proves the address, if anybody can sign up with an address they have not proven. Each cell says **ended** (with the line that does it), **kept on purpose** (with the reason) or **forgotten**.

| | Password reset | Password change | Ban |
|---|---|---|---|
| session | ended, `reset.ts:34` | ended, `change.ts:51` | ended, `ban.ts:12` |
| remembered device | **forgotten** | ended, `change.ts:52` | refused on use, `device.ts:20` |
| unused sign-in link | ended, `reset.ts:35` | **forgotten** | refused on use, `link.ts:18` |
| passkey | kept, and named in the mail to the owner, `reset.ts:40` | kept, same | refused on use, `passkey.ts:41` |

A forgotten cell needs no overlap and no luck, so it is worse than a race, and often the first real bug to turn up. It goes to step 3 like every other candidate, with a test that sends one request after the other. Also name what is missing altogether: with no sign-out, no device list and no password change, a reset is the only way to get a thief out.

### The map

Then write the map as `auth-flows.json`, outside the repository unless the user wants to keep it. Read [references/flow-map.md](references/flow-map.md) first; it has the steps, an example, and the translations that are easy to get wrong. Copy what the code **does**, statement by statement, with `@ file:line`. An ORM call without an explicit transaction is its own transaction.

`ends` is not copied from the code. It says what the request **should** end. Ask the user where that is a product decision (does a password change end API keys?); otherwise take the strict answer for a reset and say so in the report. What the table keeps on purpose goes into `leaves`.

## Step 2: Try every order

```bash
node ${CLAUDE_SKILL_DIR}/scripts/check-flows.mjs auth-flows.json --requests 3
```

It needs only Node 18. Without `--requests 3` it tries pairs only: faster, for while you correct the map. For each problem it prints the shortest order of statements that leads there. One forgotten delete can show up several times. Put it right in a **copy** of the map and run that too, to see what is left. Fix the map when it says a step makes no sense, and compare every printed line with the code once more: a wrong line gives a wrong candidate, a missing lock gives a false alarm, and a lock that is not in the code hides a bug.

When it finds nothing, it also says how far that goes. Two or three requests at a time are tried; for kinds of access that every request treats by one locking rule, there is a proof for **any number**. For the others it names the first step that breaks the rule. That is not a bug by itself, because another lock may do the job (a ban whose first statement is the `UPDATE` of the user row is fine), but it is the place to look first, and the statement to move if the user wants more than "we tried".

It covers PostgreSQL at READ COMMITTED (the default), and Redis-like stores through `"kv": true`. For MySQL, SQLite or another isolation level, use its output only as a list of what to try.

It cannot see everything. **For planted passwords, two-step verification, limits on guesses and "the last one cannot be removed"**, write a small TLA+ model if the code does not settle it: [references/tla.md](references/tla.md) has a template that runs. Also look for these by hand:

| Look for | Goes wrong as |
|---|---|
| Every way in, one by one: does it ask for the second step? Links, reset, social login, remembered devices, sign-up | A link that skips two-step verification |
| Does asking for a new code give a fresh set of tries? | No limit at all, and no overlap needed |
| `count` or `select attempts`, then `update attempts + 1` | More guesses at a code than the limit allows |
| "Is there already a user / a passkey / another login method?", then a write | Two accounts for one address; the last login method removed twice |
| Slow work between check and write (password hashing, a breach lookup, sending mail) | The overlap is not milliseconds but the length of that work |
| Mail or a queue job sent before the commit | A link that works although the request failed |
| Cached sessions, JWT access tokens | A revoked session that works until the cache or token expires; say how long |
| A read replica behind the session check | The same, for as long as the replica lags |

## Step 3: Reproduce

Read [references/reproduce.md](references/reproduce.md). In short: start the app against a throwaway database, install `scripts/gates.sql` there, stop one request at the statement from the trace, run the other request to its end, let the first one go, then **try to use the access** over HTTP. The app is not changed, so this works for any language.

- **Ask before you start anything** outside a local throwaway setup. Never run this against production, staging that others use, or a database with real users.
- **Judge by use, not by rows.** A session row that every endpoint refuses is not a finding. If the account can be enabled again, try that too: the old session may work once more.
- **Write each test as what should hold**, so a failing test is the proof and the same test guards the fix. Tell the user so, or red tests look like a broken check. Start the name of a test with `DECISION:` if it shows something only the user can judge.
- **Run controls.** Without the overlap, the old password must fail after the reset, and a normal sign-in must work. Otherwise the test proves nothing.
- **A candidate that does not reproduce** gets one more look at the map. Then report it as ruled out, with the line of code that saves it.
- **For a race, ask what the overlap gives.** Would the same person have the same access after the reset without it? Then the overlap adds nothing. Report the plain hole instead, if there is one.
- **Show that a test which passes could fail**, above all if you found nothing: take the locks and second looks out of a **copy** of the app, outside the repository, and run them there.
- **No way to run the app?** Say so. Report the candidates as unconfirmed, apart from the findings.

## Step 4: Report

Sort by what an attacker gets. For each finding: what the attacker does and gains, in one or two plain sentences; the order of events; `file:line` of the statement that has to change; the test that shows it and its output; how wide the window is, measured where you can: run the pair many times without gates and count ([how](references/reproduce.md#how-wide-is-the-window)). State what they need first: a finding that needs the current password or an open session is less than one that needs nothing, but surviving a reset is the reason resets exist.

### Hand over something they can run

Nobody has to believe a model, or you. Whoever reviews the finding or merges the fix must be able to see it happen without reading TLA+:

- **One command**, run from a fresh checkout, that starts its own throwaway database, or says exactly which one it needs. Put the reproduction, any gates and the seed in one folder, and give the command in the report.
- **It prints what the attacker gets**, in plain words, not only a failed assertion: `the old API key still opens the account`.
- **It shows both sides**: the controls pass, the attack works on the code as it is, and it stops working with the fix. If you were not asked to fix, make the fix in a **copy** of the app, say that it is a copy, and offer it as a patch.
- **Say what it cannot show.** If it holds a request with a gate, say so in the output, next to how often it happened without one.

Run that command yourself from a clean copy, and paste its real output into the report and the pull request. Then take the fix out once more and see it fail. If a finding has no such command, call it unconfirmed.

### Decisions

Keep apart what reproduces but is a decision for the user: a session from before a ban that works again once the ban is lifted, or a new device that needs no recent sign-in. Say what happens and what each answer would cost. Do not count it as a bug.

Say when one fix makes another finding worse. If the sign-in link skips the second step, closing it may also close the owner's only way back after a thief has changed the phone.

Then, briefly: the table from step 1, candidates ruled out and why, what was not covered, and which `ends` you assumed.

## Step 5: Fix, if asked

Most of these have one cause and one cure: **every write that opens the account and every write that ends access takes the same row lock first, and checks again under it.**

1. In one transaction, lock the user row before any other row: `SELECT … FROM users WHERE id = $1 FOR NO KEY UPDATE`.
2. Under that lock, read again what the request relies on: the same password hash, the link still unused, the device or session still there, the account not disabled. Refuse if not. The check before the lock does not count.
3. Then write, and commit. A reset stores the password and deletes everything in the same transaction.
4. Spend one-time things with one conditional statement (`DELETE … RETURNING`, or `UPDATE … WHERE used_at IS NULL`) and stop when it matches no row.
5. Do slow work such as password hashing before the transaction, never while holding the lock.
6. For sessions in Redis or a JWT, no database lock helps by itself: store a version on the user row, copy it into the session, and compare it on every use.

Always lock in the same order, or the cure is a deadlock. Update the map, run step 2 again until it finds nothing you have not explained, and keep the reproductions as regression tests: they must fail without the fix. The pull request gives the command, its output before and its output after. The model is for finding the order of events; the command is what convinces a reviewer.

If they are installed, the `create-auth` skill has these flows written out for several stacks, and `security-best-practice` covers what goes wrong in a single request: password storage, cookies, OAuth checks, enumeration.
