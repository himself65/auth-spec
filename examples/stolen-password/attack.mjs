// Runs four attacks over HTTP against before.mjs and after.mjs, on a real PostgreSQL.
// Nothing is paused, slowed down or mocked: the requests are sent, and then the thief tries what they got.
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import pg from "pg";

const ROUNDS = Number(process.env.ROUNDS ?? 10);

/** DATABASE_URL if it is set, otherwise a PostgreSQL from npm that is thrown away afterwards. */
async function startDatabase() {
  if (process.env.DATABASE_URL) return { url: process.env.DATABASE_URL, stop: async () => {} };
  const { default: EmbeddedPostgres } = await import("embedded-postgres");
  const databaseDir = fs.mkdtempSync(path.join(os.tmpdir(), "stolen-password-"));
  const port = await new Promise((resolve) => {
    const probe = http.createServer().listen(0, "127.0.0.1", () => {
      const { port } = probe.address();
      probe.close(() => resolve(port));
    });
  });
  const server = new EmbeddedPostgres({
    databaseDir, port, user: "postgres", password: "postgres", persistent: false,
    createPostgresUser: process.getuid?.() === 0, onLog: () => {}, onError: () => {},
  });
  await server.initialise();
  await server.start();
  return { url: `postgres://postgres:postgres@127.0.0.1:${port}/postgres`, stop: () => server.stop() };
}

/** One version of the app behind a real HTTP server, with its own empty schema. */
async function startApp(file, url) {
  const schema = path.basename(file, ".mjs") + "_example";
  const pool = new pg.Pool({ connectionString: url, max: 20, options: `-c search_path=${schema}` });
  await pool.query(`drop schema if exists ${schema} cascade; create schema ${schema}`);
  await pool.query(fs.readFileSync(new URL("schema.sql", import.meta.url), "utf8"));
  const inbox = {};
  const { createRoutes } = await import(file);
  const routes = createRoutes(pool, (to, link) => { inbox[to] = link; });
  const server = http.createServer(async (request, response) => {
    let text = "";
    for await (const chunk of request) text += chunk;
    let answer;
    try {
      answer = await routes[request.url](JSON.parse(text || "{}"), request.headers.authorization ?? "");
    } catch (error) {
      answer = { status: 500, error: String(error) };
    }
    response.writeHead(answer.status, { "content-type": "application/json" }).end(JSON.stringify(answer));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  const post = async (route, body = {}, token = "") => {
    const response = await fetch(base + route, { method: "POST", headers: { authorization: token }, body: JSON.stringify(body) });
    const answer = await response.json();
    assert.notEqual(answer.status, 500, `${route}: ${answer.error}`);
    return answer;
  };
  let people = 0;
  return {
    post,
    inbox,
    /** The owner signs up. The thief knows the password. */
    async owner() {
      const email = `owner${++people}@example.com`;
      await post("/sign-up", { email, password: "stolen password" });
      return email;
    },
    /** What the owner does about it. Returns only after the app has said that it worked. */
    async reset(email, password = "new password") {
      await post("/forgot-password", { email });
      assert.equal((await post("/reset-password", { link: inbox[email], password })).status, 200);
    },
    signIn: (email, password) => post("/sign-in", { email, password }),
    isIn: async (token) => Boolean(token) && (await post("/me", {}, token)).status === 200,
    async stop() {
      server.closeAllConnections();
      server.close();
      await pool.query(`drop schema ${schema} cascade`);
      // end() does not wait for the connections to close, so stopping the database may still cut one off.
      pool.on("error", () => {});
      await pool.end();
    },
  };
}

/** Without this, the attacks would prove nothing: the app works, and a plain reset does put the thief out. */
async function control(app) {
  const email = await app.owner();
  const thief = await app.signIn(email, "stolen password");
  assert(await app.isIn(thief.token), "signing in works");
  await app.reset(email);
  assert(!(await app.isIn(thief.token)), "a reset ends the open session");
  assert.equal((await app.signIn(email, "stolen password")).status, 401, "the old password is refused");
  assert(await app.isIn((await app.signIn(email, "new password")).token), "the new password works");
  await app.post("/change-email", { newEmail: `moved-${email}` }, (await app.signIn(email, "new password")).token);
  assert.equal((await app.post("/confirm-email", { link: app.inbox[`moved-${email}`] })).status, 200, "the owner can change the address");
  const { id } = await app.post("/code");
  for (let i = 0; i < 5; i++) assert.equal((await app.post("/code/check", { id, guess: "wrong" })).status, 401);
  assert.equal((await app.post("/code/check", { id, guess: "wrong" })).status, 429, "the sixth guess, sent alone, is refused");
}

const attacks = {
  "API key made before the reset": async (app) => {
    const email = await app.owner();
    const { token } = await app.signIn(email, "stolen password");
    const key = (await app.post("/api-keys", {}, token)).token;
    assert(await app.isIn(key));
    await app.reset(email);
    const bad = await app.isIn(key);
    return { bad, text: bad ? "the key still opens the account" : "the key is refused" };
  },

  "Change-email link asked for before the reset": async (app) => {
    const email = await app.owner();
    const thiefMail = `thief-of-${email}`;
    const { token } = await app.signIn(email, "stolen password");
    await app.post("/change-email", { newEmail: thiefMail }, token);
    await app.reset(email);
    // The thief opens the link, and then resets the password through their own inbox.
    await app.post("/confirm-email", { link: app.inbox[thiefMail] });
    await app.post("/forgot-password", { email: thiefMail });
    const lastMail = app.inbox[thiefMail];
    await app.post("/reset-password", { link: lastMail, password: "thief password" });
    const bad = await app.isIn((await app.signIn(thiefMail, "thief password")).token);
    const ownerIsIn = await app.isIn((await app.signIn(email, "new password")).token);
    assert.equal(ownerIsIn, !bad);
    return { bad, text: bad ? "the thief owns the account, the owner is locked out" : "the link is refused" };
  },

  "Signing in while the owner resets": async (app) => {
    let stayed = 0;
    for (let round = 0; round < ROUNDS; round++) {
      const email = await app.owner();
      const resetting = app.reset(email);
      const tries = [];
      let done = false;
      resetting.finally(() => { done = true; }).catch(() => {});
      while (!done) { // the thief keeps trying the stolen password
        tries.push(app.signIn(email, "stolen password"));
        await sleep(40);
      }
      await resetting;
      const sessions = await Promise.all((await Promise.all(tries)).map(({ token }) => app.isIn(token)));
      if (sessions.includes(true)) stayed++;
    }
    return { bad: stayed > 0, text: `the thief is still in after ${stayed} of ${ROUNDS} resets` };
  },

  "200 guesses at a code at the same moment": async (app) => {
    // Open the connections first, as a thief would. Otherwise the guesses arrive one after the other.
    await Promise.all(Array.from({ length: 200 }, () => app.post("/me")));
    const { id } = await app.post("/code");
    const answers = await Promise.all(Array.from({ length: 200 }, () => app.post("/code/check", { id, guess: "wrong" })));
    const checked = answers.filter(({ status }) => status === 401).length;
    return { bad: checked > 5, text: `${checked} guesses were checked; the limit is 5` };
  },
};

const database = await startDatabase();
let failed = false;
try {
  for (const [file, expected] of [["./before.mjs", true], ["./after.mjs", false]]) {
    const app = await startApp(file, database.url);
    console.log(`\n${file.slice(2)}`);
    try {
      await control(app);
      console.log("  ok       The app works, and a plain reset puts the thief out");
      for (const [name, attack] of Object.entries(attacks)) {
        const { bad, text } = await attack(app);
        console.log(`  ${bad ? "BROKEN " : "safe   "}  ${name}: ${text}`);
        if (bad !== expected) failed = true;
      }
    } finally {
      await app.stop();
    }
  }
} finally {
  await database.stop();
}
process.exitCode = failed ? 1 : 0;
console.log(failed ? "\nNot as expected: before.mjs should be broken by every attack, after.mjs by none.\n"
  : "\nEvery attack works on before.mjs and none on after.mjs. See the fix with: npm run diff\n");
