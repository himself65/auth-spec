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
  const { faults } = await checkModel(edit('Insert(r, <<"link", "new">>, "commit")', 'Insert(r, <<"link", "new">>, "refused")'), jar);
  assert.ok(faults.includes("ask: never succeeds, so nothing about it was tried"));
});

test("the prompt carries the same template", () => {
  assert.equal(read("prompts/find-auth-bugs.md").match(/```tla\n([\s\S]*?)```/)[1], template);
});
