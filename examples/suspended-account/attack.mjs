// Suspends a person in before.mjs and after.mjs, and then lets the person try to come back.
// One request after the other: no overlap, no stolen password, nothing mocked but the mail.
import assert from "node:assert/strict";
import fs from "node:fs";
import { PGlite } from "@electric-sql/pglite";

/** One version of the app, with an empty PostgreSQL that lives in memory. */
async function startApp(file) {
  const db = new PGlite();
  await db.exec(fs.readFileSync(new URL("schema.sql", import.meta.url), "utf8"));
  const inbox = {};
  const routes = (await import(file)).createRoutes(db, (to, code) => { inbox[to] = code; });
  const post = (route, body = {}, token = "") => routes[route](body, token);
  let people = 0;
  return {
    post,
    stop: () => db.close(),
    newAddress: () => `ann${++people}@example.com`,
    async signIn(email) {
      await post("/send-code", { email });
      const answer = await post("/sign-in", { email, code: inbox[email.toLowerCase()] });
      assert.equal(answer.status, 200, "the code from the mail signs in");
      return answer.token;
    },
    canRead: async (token) => (await post("/read", {}, token)).status === 200,
    /** A row from before the app stored addresses in lower case. */
    oldAccount: (email) => db.query("insert into users (email, access) values ($1, 'member')", [email]),
    async staff(action, email) {
      const { rows } = await db.query("select id from users where email = $1", [email]);
      assert.equal((await post(`/staff/${action}`, { id: rows[0].id })).status, 200);
    },
  };
}

/** Without this, "refused" below would prove nothing: each way in works, and a suspension works until it is lifted. */
async function control(app) {
  const invited = app.newAddress();
  assert(!(await app.canRead(await app.signIn(invited))), "a new sign-up is closed");
  await app.post("/staff/invite", { email: invited });
  assert(await app.canRead(await app.signIn(invited)), "an invitation opens the account");

  const email = app.newAddress();
  const token = await app.signIn(email);
  await app.post("/start-trial", {}, token);
  assert(await app.canRead(token), "the free trial opens the account");
  await app.staff("suspend", email);
  assert(!(await app.canRead(token)), "a suspension closes it");
  assert(!(await app.canRead(await app.signIn(email))), "signing in again does not open it");
  await app.staff("lift", email);
  assert(await app.canRead(token), "lifting the suspension opens it");
}

const attacks = {
  "Suspended, then starts a free trial": async (app) => {
    const email = app.newAddress();
    const token = await app.signIn(email);
    await app.post("/start-trial", {}, token);
    await app.staff("suspend", email);
    await app.post("/start-trial", {}, token);
    return app.canRead(token);
  },

  "Suspended, then signs in with an invitation": async (app) => {
    const email = app.newAddress();
    await app.signIn(email);
    await app.staff("suspend", email);
    await app.post("/staff/invite", { email });
    return app.canRead(await app.signIn(email));
  },

  "Suspended as Ann@Example.com, then signs in as usual": async (app) => {
    const email = app.newAddress();
    const stored = email.replace("ann", "Ann").replace("example", "Example");
    await app.oldAccount(stored);
    await app.staff("suspend", stored);
    const token = await app.signIn(stored); // finds no "Ann@Example.com" in lower case, and makes a second account
    await app.post("/start-trial", {}, token);
    const bad = await app.canRead(token);
    // The fix must not keep the person out for ever.
    await app.staff("lift", stored);
    await app.post("/start-trial", {}, token);
    assert(await app.canRead(token), "once the suspension is lifted, the person is back");
    return bad;
  },
};

let failed = false;
for (const [file, expected] of [["./before.mjs", true], ["./after.mjs", false]]) {
  const app = await startApp(file);
  console.log(`\n${file.slice(2)}`);
  await control(app);
  console.log("  ok       Invitation and trial open an account, a suspension closes it, lifting it opens it again");
  for (const [name, attack] of Object.entries(attacks)) {
    const bad = await attack(app);
    console.log(`  ${bad ? "BROKEN " : "safe   "}  ${name}: ${bad ? "the person is back in" : "still closed"}`);
    if (bad !== expected) failed = true;
  }
  await app.stop();
}
process.exitCode = failed ? 1 : 0;
console.log(failed ? "\nNot as expected: before.mjs should be broken by every attack, after.mjs by none.\n"
  : "\nEvery attack works on before.mjs and none on after.mjs. See the fix with: npm run diff\n");
