# Reproduce an order against the running app

You need the app, a **throwaway** PostgreSQL database with its schema, and one extra connection for the test. The app stays as it is.

## Get it running

- **Database.** `bash ${CLAUDE_SKILL_DIR}/scripts/test-db.sh start 54329` starts one without Docker, also as root, and prints its address.
- **App.** For a published project the released package or binary is quicker than a build. Check which version of the runtime it asks for before you install. Keep the documented defaults and write down every setting you change: a hole that needs an unusual setting is a smaller one.
- **Mail.** Let the app write it to its log or a file, or give it a small SMTP server that prints what it receives.
- **The app's own limits** on sign-ins, resets and invitations answer 429 and spoil a test. Turn them off, or give each request an address of its own through the trusted-proxy setting, and say so in the report. Test the limits themselves with the defaults.
- **Is the check for "signed in" right?** It must say no for a wrong password and for a disabled user. Some apps answer 200 with a page that says "not allowed".

## Which way first

If the gap in the trace is slow work, such as a password hash, or the attacker's request can simply be repeated, start with [a loop](#how-wide-is-the-window): it needs no gate, and its number is the one readers believe. Use gates when the loop shows nothing, and to prove the exact order.

## Stopping a request at a statement

| Stop | How |
|---|---|
| Before a row is inserted, updated or deleted | A gate: `race_gate.add('sessions', 'insert')`. At an update or delete, the request already holds that row's lock. |
| After its last statement, before its commit | A gate: `race_gate.add('sessions', 'commit')` |
| Between a read and a lock that the other request needs too | Not this request: stop the **other** one at its commit gate, start this one, wait for `race_gate.blocked()`, open the gate. |
| At a lock that the other request does not need | Lock that row from the test connection: `begin; select 1 from … for update`, later `rollback` |
| Between reading the user row and saving that same row | Not with a gate: at the `update` it already holds the lock. Hold the row yourself, see below. |
| At a plain `SELECT` | Not possible, and not needed: stop at the next write instead, or use the second row. |

The second row matters. Who waits for a lock first gets it first. If the test itself holds the user row and both requests queue for it, they run in the order they arrived, and a real bug passes for a false alarm.

**Two writers of one row.** A request that saves an old copy of the user row must read before the other one writes, and write after it. Lock the row from the test connection. Start the ban, or whatever should last, and wait until `race_gate.blocked()` is 1. Then start the request that saves the old copy; its plain `SELECT` is not held up, so wait until `blocked()` is 2. `rollback`: they write in the order they queued, the old copy last. Then see whether the ban still holds.

A gate is a trigger that waits for an advisory lock. `gates.sql` adds them, and refuses a database without `test` or `race` in its name. Its first lines list the functions. A closed gate belongs to the connection that closed it, so use one connection for the whole test, not a pool, and not one behind a transaction-mode pooler.

Then wait until the request **is** there, by asking `race_gate.arrived(…)`, or `race_gate.blocked()` when it must wait for a lock of the other. Never sleep a fixed time and hope.

**Both requests write the gated table?** The thief's sign-in and the owner's sign-in link both insert a session, and a plain gate stops both. That looks as if a lock protected the account. Close it for the first one only, `race_gate.close('sessions', 'insert', 1)`, start the thief, wait for `arrived`, then start the owner. The gate counts rows.

**A `DELETE` that finds nothing fires no trigger.** Gate the commit of a table that the request does write.

**A limit on guesses**: gate the `update` of the counter and send more wrong guesses than the limit. The first stands at the gate and holds the row, so the others show in `blocked()`, up to the size of the app's connection pool. Open the gate and count the answers that say "wrong code".

Which statement to stop at comes from the trace: find the last line of request A before request B starts to matter, and stop A at its next write.

## Example

Node, but nothing in it is special to Node: HTTP requests and one SQL connection. Change the paths, tables and the seed. Prefer the project's own test runner and helpers.

```js
// DATABASE_URL and APP_URL point at the same throwaway database and a running app.
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import fs from "node:fs";
import { after, beforeEach, test } from "node:test";
import pg from "pg";

const gates = new pg.Client({ connectionString: process.env.DATABASE_URL }); // one connection: it holds the closed gates
await gates.connect();
const sql = async (text, values) => (await gates.query(text, values)).rows;
await sql("drop schema if exists race_gate cascade");
await sql(fs.readFileSync(process.env.GATES_SQL, "utf8")); // scripts/gates.sql of the skill
await sql("select race_gate.add('sessions', 'insert'), race_gate.add('email_links', 'update')");
after(async () => { await sql("drop schema race_gate cascade"); await gates.end(); });

const post = (path, body) => fetch(process.env.APP_URL + path, {
  method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
const cookieOf = (res) => res.headers.get("set-cookie")?.split(";")[0] ?? "";
const signedIn = async (cookie) =>
  (await fetch(`${process.env.APP_URL}/me`, { headers: { cookie } })).status === 200;

/** Poll until the SQL expression `count` reaches `want`, or `request` has ended. Says which. */
async function waitFor(count, want, request) {
  let ended = false;
  request.finally(() => { ended = true; }).catch(() => {});
  for (const giveUp = Date.now() + 20_000; ;) {
    const n = Number((await sql(`select ${count} as n`))[0].n);
    if (n >= want) return "there";
    if (ended) return "ended";
    assert.ok(Date.now() < giveUp, `still waiting: ${count} is ${n}, not ${want}`);
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

let email, resetToken, signInToken;
beforeEach(async () => {
  email = `${randomUUID()}@example.com`;
  // Yours: use the app's own endpoints and read the tokens from its log, or insert the rows with its hash functions.
  ({ resetToken, signInToken } = await seedUser(email, "old"));
});

test("control: before a reset the old password works, afterwards it does not", async () => {
  assert.equal(await signedIn(cookieOf(await post("/sign-in", { email, password: "old" }))), true);
  assert.equal((await post("/reset", { token: resetToken, password: "new" })).status, 200);
  assert.equal(await signedIn(cookieOf(await post("/sign-in", { email, password: "old" }))), false);
});

test("a sign-in under way during a reset gets no working session", async () => {
  await sql("select race_gate.close('sessions', 'insert')");
  const signIn = post("/sign-in", { email, password: "old" });
  let reset;
  try {
    assert.equal(await waitFor("race_gate.arrived('sessions', 'insert')", 1, signIn), "there");
    reset = post("/reset", { token: resetToken, password: "new" });
    await waitFor("race_gate.blocked()", 1, reset); // fixed code makes the reset wait; broken code lets it end
  } finally {
    await sql("select race_gate.open('sessions', 'insert')");
  }
  assert.equal((await reset).status, 200);
  assert.equal(await signedIn(cookieOf(await signIn)), false);
});

test("a sign-in link works once", async () => {
  await sql("select race_gate.close('email_links', 'update')"); // the statement that spends the link
  const both = [1, 2].map(() => post("/sign-in/link", { token: signInToken }));
  try {
    await waitFor("race_gate.arrived('email_links', 'update') + race_gate.blocked()", 2, Promise.all(both));
  } finally {
    await sql("select race_gate.open('email_links', 'update')");
  }
  const working = await Promise.all((await Promise.all(both)).map((res) => signedIn(cookieOf(res))));
  assert.equal(working.filter(Boolean).length, 1);
});
```

The first race fails before the fix and passes after it: once both take the user's lock, the reset waits for the sign-in and then deletes its session. A test that simply awaits the reset would hang there.

Outside the app's folder `pg` does not resolve; use `createRequire` on the app's `package.json`. Without Node, keep one `psql` process open and write the commands to its input; the gates stay closed as long as it runs.

## When it does not work

- **The request never reaches the gate.** The app talks to another database, writes another table, or refuses earlier. Send the request alone first.
- **Everything hangs.** The app has one connection, or the second request needs the same gate. Give the pool at least three connections; close the gate for the first request only.
- **The second request never ends.** It waits for a lock the first one holds. That is the protection at work: note the line, open the gate, and look at the result.
- **The token never reaches you.** Insert the hash of one you made up.
- **A timeout of the app hits first.** Look for `statement_timeout`, `lock_timeout`, an ORM transaction timeout. Such a limit also narrows the window in production; say so.
- **It passes.** Print the order that really happened before you call it harmless: was the first request still standing at the gate when the second one ended?

## Without gates

The same idea works with other stores: MySQL has `GET_LOCK` in triggers but no trigger at commit; for Redis or an in-process store, wrap the client in the test and hold the call. If neither is possible, send many overlapping pairs and count how many go wrong. That can prove a bug but never its absence, so report the number of tries.

## How wide is the window

A gate shows that an order is possible, not how likely it is. Remove the gates first (`drop schema race_gate cascade`): even an open one adds work to every write.

**Can the attacker repeat the request?** Then nobody needs luck, and this is the number to report: they loop, the owner acts once.

```js
/** Repeat `attack` in `workers` loops, spread in time, while `owner` acts once. */
async function during(owner, attack, { workers = 1, warmUp = 300, after = 300 } = {}) {
  const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
  const results = [];
  let stop = false;
  const loops = Array.from({ length: workers }, async (_, i) => {
    await pause((i * warmUp) / workers); // loops that start together hash together and leave the same gaps
    while (!stop) results.push(await attack());
  });
  await pause(warmUp + Math.random() * 100);
  const answer = await owner();
  await pause(after);
  stop = true;
  await Promise.all(loops);
  return { answer, results };
}
```

Use a new account each time, 10 to 20 times, first with `workers: 0` as the control, then 1, then 4. Report "the old password still works after 9 of 10 resets, with one sign-in at a time". Check that the owner's request answered that it worked. An app may refuse too many sign-ins in a minute; then say how many the loop needed.

**One pair, aimed.** If the attacker has a single try, such as one link, measure the slowest step, usually the password hash, and work out when each commit lands. A reset that hashes first has to start *before* the sign-in it should meet, so try negative delays too, and spread them closely around that point: a bug that never showed in an even spread of 0 to 600 ms came up 4 times in 200 when aimed at 260 to 360 ms. Send the pair 30 to 100 times and report "27 of 30 when the sign-in starts 50 ms after the reset". This says more to a reader than any trace. Zero hits do not take back a finding that a gate proved; say that only the gate reached it.
