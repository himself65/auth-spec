// The TLA+ template that ships with find-auth-races: it runs, and its runner notices a model that is not in order.
//   node --test formal/template.test.mjs
import assert from "node:assert/strict";
import fs from "node:fs";
import { test } from "node:test";
import { checkModel, findJar } from "../skills/find-auth-races/scripts/tlc.mjs";

const read = (file) => fs.readFileSync(new URL(`../${file}`, import.meta.url), "utf8");
const template = read("skills/find-auth-races/scripts/Login.tla");
const jar = await findJar();
const edit = (from, to) => {
  assert.equal(template.split(from).length, 2, `the template has "${from}" once`);
  return template.replace(from, to);
};
const withCode = (defects) => edit('CodeDefects == {"claim-keeps-password"}', `CodeDefects == {${defects}}`);

test("the template is in order, and its example defect is found", async () => {
  const { faults, code } = await checkModel(template, jar);
  assert.deepEqual(faults, []);
  assert.deepEqual(code.map((result) => result.broken), ["NothingPlanted"]);
  assert.match(code[0].trace, /link: claim -> sweep {3}.*@ link\.ts:27/);
});

test("code without a defect breaks nothing", async () => {
  const { faults, code } = await checkModel(withCode(""), jar);
  assert.deepEqual([faults, code], [[], []]);
});

test("every rule that the code breaks is named, and a deadlock too", async () => {
  const { code } = await checkModel(withCode('"link-skips-2fa", "count-after-check", "link-before-user"'), jar);
  assert.deepEqual(code.map((result) => result.broken), ["SecondStep", "GuessLimit", "deadlock"]);
});

test("a rule too weak to notice a defect fails", async () => {
  const { faults } = await checkModel(edit("<= Limit\n====", "<= 2\n===="), jar);
  assert.deepEqual(faults, ["count-after-check: no rule notices it"]);
});

test("a request that never gets through fails", async () => {
  const { faults } = await checkModel(edit('Insert(r, <<"link", "owner", r>>, "commit")', 'Insert(r, <<"link", "owner", r>>, "refused")'), jar);
  assert.ok(faults.includes("ask: never succeeds, so nothing about it was tried"));
});

test("a hyphen in a name, and a space, come out right", async () => {
  const { faults, code } = await checkModel(template.replaceAll('"ask"', '"ask-link"').replaceAll('"link-before-user"', '"link before user"')
    .replace('CodeDefects == {"claim-keeps-password"}', 'CodeDefects == {"link before user"}'), jar);
  assert.deepEqual(faults, []);
  assert.match(code[0].trace, /ask-link: lock -> find {3}BEGIN/);
});

test("a defect that is not listed, and a rule under a second heading, are not passed over", async () => {
  const { faults, code } = await checkModel(edit('Has("link-skips-2fa")', 'Has("link-skips-tfa")').replace("====\n", "\\* RULES, more\nExtra == tries > 0\n====\n"), jar);
  assert.ok(faults.includes('"link-skips-tfa" is not in AllDefects, so it was never tried'));
  assert.ok(faults.some((fault) => fault.startsWith("no defects: breaks Extra\n  already at the start")));
  assert.ok(code.some((result) => result.broken === "Extra"));
});

test("a sweep misses a session that was replaced while it waited", async () => {
  // A request that swaps the thief's session for a new one without the user lock, as a careless rotation does.
  const { code } = await checkModel(withCode('"rotate-without-lock"').replace('AllDefects  == {', 'AllDefects  == {"rotate-without-lock", ')
    .replace('Requests == {', 'Requests == {"rotate", ')
    .replace("\\* Without this, TLC", `Rotate == LET r == "rotate" IN
  \\/ At(r, "start") /\\ Find(r, {x \\in Of(rows, "session") : x[2] = "thief"}, IF Has("rotate-without-lock") THEN "delete" ELSE "lock")
  \\/ At(r, "lock") /\\ Lock(r, "delete")
  \\/ At(r, "delete") /\\ Matched(r) # {} /\\ Delete(r, "insert")
  \\/ At(r, "delete") /\\ Matched(r) = {} /\\ Rollback(r)
  \\/ At(r, "insert") /\\ Insert(r, <<"session", "thief", r>>, "commit")
  \\/ At(r, "commit") /\\ Commit(r, "ok")

\\* Without this, TLC`).replace("Next  == Login", "Next  == Rotate \\/ Login"), jar);
  assert.deepEqual(code.map((result) => result.broken), ["NothingPlanted"]);
  assert.match(code[0].trace, /<<"session", "thief", "rotate">>/);
});

test("one defect alone, against every rule", async () => {
  const { code } = await checkModel(template.replace("====\n", "Again == NothingPlanted\n====\n"), jar, { only: "login-without-lock" });
  assert.deepEqual(code.map((result) => result.broken), ["NothingPlanted", "Again"]);
  await assert.rejects(checkModel(template, jar, { only: "no-such-defect" }), /--only takes one of: none, code, claim-keeps-password/);
});

test("a normal request that succeeds only with defects is pointed out", async () => {
  const lines = [];
  await checkModel(edit("IF tx[r].user.pw # seen[r].user.pw /\\", 'IF tx[r].user.pw # "knwon" /\\'), jar, { log: (line) => lines.push(line) });
  assert.ok(lines.some((line) => line.startsWith("look login: succeeds only with defects")));
});

test("the prompt carries the same template", () => {
  assert.equal(read("prompts/find-auth-bugs.md").match(/```tla\n([\s\S]*?)```/)[1], template);
});
