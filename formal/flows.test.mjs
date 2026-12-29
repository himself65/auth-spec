// The flow checker of the find-auth-races skill, on what compare.mjs cannot check against the model.
//   node --test formal/flows.test.mjs
import assert from "node:assert/strict";
import fs from "node:fs";
import { test } from "node:test";
import { checkMap, explore, parseMap } from "../skills/find-auth-races/scripts/check-flows.mjs";

const found = (requests, kinds = {}) => checkMap({ kinds, requests }).problems.map((p) => `${p.rule} ${p.kind}: ${p.requests.join(" + ")}`);
const RESET = { ends: ["password", "session"], steps: ["begin", "lock user", "replace password", "delete session", "commit"] };
const SIGN_IN = { steps: ["read password", "begin", "lock user", "check password", "insert session", "commit"] };

test("finds nothing in a sign-in and a reset that share a lock", () => {
  assert.deepEqual(found({ "sign-in": SIGN_IN, reset: RESET }), []);
});

test("finds a sign-in that does not look again", () => {
  const blind = { steps: SIGN_IN.steps.filter((step) => step !== "check password") };
  assert.deepEqual(found({ "sign-in": blind, reset: RESET }), ["opened-late session: sign-in + reset"]);
});

test("finds what a request forgets to end, without any overlap", () => {
  const api = { steps: ["read session", "insert api_key"] };
  const reset = { ...RESET, ends: [...RESET.ends, "api_key"] };
  assert.equal(found({ api, reset })[0], "survives api_key: reset");
});

test("accepts what a request leaves on purpose, also when it is made during it", () => {
  const api = { steps: ["read session", "insert api_key"] };
  assert.deepEqual(found({ api, reset: { ...RESET, leaves: { api_key: "ends with the account" } } }), []);
});

test("finds a password change that undoes the reset it overlapped", () => {
  const change = { ends: ["password", "session"], keeps: ["session"], steps: ["read session", "read password", "replace password", "delete other session"] };
  assert.ok(found({ change, reset: RESET }).includes("opened-late password: change + reset"));
  const fixed = { ...change, steps: ["read session", "read password", "begin", "lock user", "check session", "check password", "replace password", "delete other session", "commit"] };
  assert.deepEqual(found({ change: fixed, reset: RESET }), []);
});

test("finds old sessions left by a crash between two transactions", () => {
  const [problem] = checkMap({ requests: { reset: { ends: RESET.ends, steps: ["replace password", "delete session"] } } }).problems;
  assert.equal(problem.rule, "survives");
  assert.equal(problem.died, true);
});

test("a password on the user row is protected by that row's lock", () => {
  const signIn = { steps: ["read password", "begin", "check password for share", "insert session", "commit"] };
  const reset = { ...RESET, steps: RESET.steps.filter((step) => step !== "lock user") };
  assert.deepEqual(found({ signIn, reset }, { password: { on: "user" } }), []);
});

test("a session in a key-value store is outside the transaction", () => {
  // The reset deletes the sessions, then rolls nothing back; the sign-in's session is there at once.
  const kv = { session: { kv: true } };
  const signIn = { steps: ["read password", "insert session"] };
  assert.deepEqual(found({ signIn, reset: RESET }, kv), ["opened-late session: signIn + reset"]);
  assert.deepEqual(found({ signIn: SIGN_IN, reset: RESET }, kv), []);
});

test("finds a deadlock of two lock orders", () => {
  const spend = { steps: ["read link", "begin", "use link", "lock user", "insert session", "commit"] };
  const reset = { ends: ["password", "session", "link"], steps: [...RESET.steps.slice(0, -1), "delete link", "commit"] };
  assert.ok(found({ spend, reset }, { link: { once: true } }).includes("deadlock : reset + spend") || found({ spend, reset }).includes("deadlock : spend + reset"));
});

test("refuses a map that would hide something", () => {
  const bad = (requests, message) => assert.throws(() => found(requests), message);
  bad({ reset: RESET, api: { steps: ["insert api_key"] } }, /reset: say for each of api_key/);
  bad({ a: { steps: ["read session", "delete session", "check session"] } }, /never succeeds/);
  bad({ a: { steps: ["fetch session"] } }, /cannot read the step/);
  bad({ a: { steps: ["begin", "read session"] } }, /never committed/);
  bad({ a: { steps: ["check session"] } }, /before any "read session"/);
});

const ROLE = { password: { on: "user" }, role: { on: "user" } };
const DEMOTE = { ends: ["role"], leaves: { password: "not what a demotion is about" }, steps: ["replace role"] };

test("finds a save of the whole user row that puts the old password and role back", () => {
  const save = { steps: ["check user", "read password", "write back user"] };
  const reset = { ends: ["password"], leaves: { role: "stays" }, steps: ["replace password"] };
  assert.deepEqual(found({ save, reset }, ROLE), ["survives password: save + reset"]);
  assert.deepEqual(found({ save, demote: DEMOTE }, ROLE), ["survives role: save + demote"]);
  // It is the overlap, not the save: read again under the lock, nothing old is written.
  const locked = { steps: ["begin", "lock user", "read password", "write back user", "commit"] };
  assert.deepEqual(found({ save: locked, reset, demote: DEMOTE }, ROLE), []);
});

test("finds a save of the whole user row that undoes a ban, and an upsert that undoes a deletion", () => {
  const save = { steps: ["check user", "read password", "write back user"] };
  const upsert = { steps: ["check user", "read password", "write back user or insert"] };
  const ban = { ends: [], leaves: { password: "refused on use" }, steps: ["disable user"] };
  const remove = { ends: ["password"], steps: ["delete user"] };
  const kinds = { password: { on: "user" } };
  assert.deepEqual(found({ save, ban }, kinds), ["ban-undone : save + ban"]);
  assert.deepEqual(found({ save, remove }, kinds), []);
  assert.ok(found({ upsert, remove }, kinds).includes("ban-undone : upsert + remove"));
});

test("a session that carries a copy of the password hash ends with it", () => {
  const signIn = { steps: ["read password", "insert session"] };
  const reset = { ends: ["password", "session"], steps: ["replace password"] };
  assert.ok(found({ signIn, reset }).length);
  assert.deepEqual(found({ signIn, reset }, { session: { tied_to: "password" } }), []);
  const { proven } = checkMap({ kinds: { session: { tied_to: "password" } }, requests: { signIn, reset } });
  assert.match(proven.why.session, /refused on use, not deleted/);
});

test("prefers an order without a crash to a shorter one with a crash", () => {
  const { problems } = checkMap({ requests: { "sign-in": { steps: ["read password", "insert session"] }, reset: { ends: RESET.ends, steps: ["replace password", "delete session"] } } });
  const late = problems.filter((p) => p.kind === "session" && p.requests.length === 2);
  assert.ok(late.some((p) => !p.died), JSON.stringify(late));
  assert.ok(problems.findIndex((p) => p.died) === -1 || problems.findIndex((p) => p.died) > problems.findIndex((p) => !p.died));
});

test("a kind that nothing ends may stand in the map without a step", () => {
  assert.deepEqual(found({ reset: { ...RESET, ends: [...RESET.ends, "device"] } }, { device: {} }), ["survives device: reset"]);
  assert.throws(() => found({ reset: RESET }, { device: {} }), /mentions "device"/);
});

test("reports several mistakes in a map at once", () => {
  assert.throws(() => found({ a: { steps: ["check session"] }, b: { steps: ["write back user"] } }), (error) => /a: "check session" comes before/.test(error.message) && /b: "write back user" comes before/.test(error.message));
});

const proven = (requests, kinds = {}) => checkMap({ kinds, requests }).proven;

test("says what holds for any number of requests", () => {
  assert.deepEqual(proven({ "sign-in": SIGN_IN, reset: RESET }), { kinds: ["password", "session"], why: {} });
});

test("names the step that keeps a kind from being proven", () => {
  const late = { steps: [...SIGN_IN.steps, "insert device"] };
  const reset = { ends: [...RESET.ends, "device"], steps: ["begin", "lock user", "replace password", "delete session", "delete device", "commit"] };
  const { kinds, why } = proven({ "sign-in": late, reset });
  assert.deepEqual(kinds, ["password", "session"]);
  assert.match(why.device, /^sign-in: "insert device" without holding the lock/);
});

test("proves nothing about a kind that rests on an unproven one, or that no row lock reaches", () => {
  const copy = { steps: ["read session", "begin", "lock user", "check session", "insert ticket", "commit"] };
  const reset = { ends: [...RESET.ends, "ticket"], steps: ["begin", "lock user", "replace password", "delete session", "delete ticket", "commit"] };
  const { kinds, why } = proven({ "sign-in": SIGN_IN, copy, reset }, { session: { kv: true } });
  assert.deepEqual(kinds, ["password"]);
  assert.match(why.ticket, /rests on session/);
});

test("finds a password change that rests on a password another change replaced", () => {
  const change = { ends: ["password", "session"], keeps: ["session"],
    steps: ["read session", "read password", "begin", "lock user", "replace password", "delete other session", "commit"] };
  assert.deepEqual(found({ change }), ["opened-late password: change + change"]);
});

test("a link ended by its id is not all links ended", () => {
  const forgot = { steps: ["begin", "lock user", "insert link", "commit"] };
  const reset = (gone) => ({ ends: ["password", "session", "link"],
    steps: ["read link", "begin", "lock user", "check link", "replace password", gone, "delete session", "commit"] });
  const run = (gone) => checkMap({ requests: { "sign-in": SIGN_IN, forgot, reset: reset(gone) } }, { requests: 3 });
  assert.deepEqual(run("delete link").problems, []);
  assert.deepEqual(run("delete link").proven.why, {});
  const one = run("delete one link");
  assert.ok(one.problems.some((p) => p.rule === "survives" && p.kind === "link"));
  assert.match(one.proven.why.link, /does not delete every link/);
});

test("a session joined into the locking statement is read before the lock", () => {
  const enrol = { steps: ["read session", "begin", "lock user", "check user", "insert passkey", "commit"] };
  const reset = { ends: [...RESET.ends, "passkey"], steps: ["begin", "lock user", "replace password", "delete session", "delete passkey", "commit"] };
  assert.deepEqual(found({ enrol, reset }), ["opened-late passkey: enrol + reset"]);
});

test("proves nothing about a reset that changes the password before its transaction", () => {
  const reset = { ends: ["password", "session"], steps: ["replace password", "begin", "lock user", "delete session", "commit"] };
  assert.deepEqual(proven({ "sign-in": SIGN_IN, reset }).kinds, []);
});

test("asks for what a request keeps to be in what it ends", () => {
  assert.throws(() => checkMap({ requests: { reset: { ...RESET, ends: ["password"], leaves: { session: "-" }, keeps: ["session"] } } }), /list it in "ends"/);
});

// Tokens of an OAuth grant are stored under the lock on the row of the grant, not on the user row.
const tokens = (changes = {}) => ({
  approve: { steps: ["read session", "begin", "lock user for no key update", "check user", "check session", "insert grant", "commit"] },
  exchange: { steps: ["read grant", "begin", "check grant for update", "insert token", "commit"] },
  refresh: { steps: ["read token", "read grant", "begin", "check grant for update", "use token", "insert token", "commit"] },
  reset: { ends: ["session", "grant", "token"], steps: ["begin", "lock user for no key update", "delete grant", "delete token", "delete session", "commit"] },
  ...changes,
});
const outlives = (requests, kind) => checkMap({ requests }).problems.filter((p) => p.kind === kind).map((p) => p.rule);

test("the lock on a grant can stand in for the lock on the user row", () => {
  assert.deepEqual(found(tokens()), []);
  assert.deepEqual(proven(tokens()), { kinds: ["session", "grant", "token"], why: {} });
});

test("the lock on a grant also holds against a ban, without a look at the account", () => {
  const ban = { ends: ["session", "grant", "token"], steps: ["begin", "lock user for no key update", "disable user", "delete grant", "delete token", "delete session", "commit"] };
  assert.deepEqual(found(tokens({ ban })), []);
  assert.deepEqual(proven(tokens({ ban })).why, {});
});

test("finds a token that outlives a revocation which deletes the tokens before the grants", () => {
  const reset = { ends: ["session", "grant", "token"], steps: ["begin", "lock user for no key update", "delete token", "delete grant", "delete session", "commit"] };
  assert.ok(outlives(tokens({ reset }), "token").includes("opened-late"));
  assert.match(proven(tokens({ reset })).why.token, /^exchange: "insert token" without holding the lock on the user row, and not every request that ends token ends every grant first/);
});

test("finds a token stored without the lock on its grant, or after it", () => {
  for (const steps of [["read grant", "begin", "check grant", "insert token", "commit"], ["read grant", "begin", "check grant for update", "commit", "insert token"]]) {
    assert.ok(outlives(tokens({ exchange: { steps } }), "token").includes("opened-late"));
    assert.match(proven(tokens({ exchange: { steps } })).why.token, /^exchange: "insert token" without holding the lock/);
  }
});

test("finds a token that a ban forgets to cut off from its grant", () => {
  const ban = { ends: ["session", "token"], leaves: { grant: "-" }, steps: ["begin", "lock user for no key update", "disable user", "delete token", "delete session", "commit"] };
  assert.ok(outlives(tokens({ ban }), "token").includes("alive-after-disable"));
  assert.match(proven(tokens({ ban })).why.token, /not every request that ends token ends every grant first/);
});

test("proves nothing about a token when its grant is locked too weakly, stays with the caller, or is all that is looked at", () => {
  const why = (changes) => proven(tokens(changes)).why.token;
  assert.match(why({ exchange: { steps: ["read grant", "begin", "check grant for key share", "insert token", "commit"] } }), /without holding the lock/);
  assert.match(why({ reset: { ends: ["session", "grant", "token"], keeps: ["grant"],
    steps: ["read grant", "begin", "lock user for no key update", "delete other grant", "delete token", "delete session", "commit"] } }), /without holding the lock/);
  assert.match(why({ refresh: { steps: ["read token", "read grant", "begin", "check grant for update", "insert token", "commit"] } }),
    /^refresh: "insert token" without looking at the token again under the lock/);
});

// prove.mjs says that nothing is wrong with flows.json. This says that it would notice.
test("every one of these steps in flows.json is needed", () => {
  const design = JSON.parse(fs.readFileSync(new URL("flows.json", import.meta.url), "utf8"));
  const without = [
    ["did not get the confirmation link", "lock user for no key update", "reset password", "deadlock null"],
    ["ask for an emailed code", "lock user for no key update", "confirm the other email, signed out", "deadlock null"],
    ["SMS code", "lock user for no key update", "remove the number", "deadlock null"],
    ["remove the number", "delete phone_code", null, "survives phone_code"],
    ["add or change the number", "delete handoff_code", null, "survives handoff_code"],
    ["emailed code, address never verified", "delete passkey", null, "survives passkey"],
    ["hand off to the desktop app", "check session for share", "reset password", "opened-late handoff_code"],
    ["claim a device code", "lock user for share", "reset password", "opened-late device_claim"],
    ["passkey", "check passkey for no key update", "magic link, address never verified", "opened-late session"],
    ["passkey", "check user", "ban", "alive-after-disable session"],
    ["linked account", "check linked_account for share", "reset password, address never verified", "opened-late session"],
    ["link a provider", "check session for share", "reset password, address never verified", "opened-late linked_account"],
    ["create an API key", "lock user for no key update", "reset password, address never verified", "opened-late api_key"],
    ["invite to an organization", "check session for share", "reset password", "opened-late invitation"],
  ];
  for (const [name, step, other, expected] of without) {
    const steps = design.requests[name].steps;
    assert.ok(steps.includes(step), `${name}: ${step}`);
    const map = { ...design, requests: { ...design.requests, [name]: { ...design.requests[name], steps: steps.filter((s) => s !== step) } } };
    const names = other ? [name, other] : [name];
    assert.deepEqual(explore(parseMap(design), names).problems, [], names.join(" + "));
    const rules = explore(parseMap(map), names).problems.map((p) => `${p.rule} ${p.kind || null}`);
    assert.ok(rules.includes(expected), `${names.join(" + ")} without "${step}": ${rules.join(", ") || "nothing"}`);
  }
});
