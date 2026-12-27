// The flow checker of the find-auth-races skill, on what compare.mjs cannot check against the model.
//   node --test formal/flows.test.mjs
import assert from "node:assert/strict";
import { test } from "node:test";
import { checkMap } from "../skills/find-auth-races/scripts/check-flows.mjs";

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
