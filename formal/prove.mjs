// Prove that the design in flows.json is safe for any number of requests at once.
//   node formal/prove.mjs
// Revocation.lean proves it for every set of requests that follows one locking rule. This translates the design to
// Lean, which then checks that each request follows it. It also asks Lean about random requests, to see that the
// copy of the rule in the find-auth-races skill never says yes where Lean says no.
// Needs Lean 4: https://lean-lang.org/install. Set LEAN to use a `lean` that is not on the PATH.
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { checkMap, followsRule, parseMap, provenKinds } from "../skills/find-auth-races/scripts/check-flows.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
// Tokens of an OAuth grant are guarded by the lock on the grant's row, not the user's. The orders are tried, not proven.
const NOT_PROVEN = ["refresh_token"];

const map = JSON.parse(fs.readFileSync(path.join(here, "flows.json"), "utf8"));
const tried = checkMap(map);
for (const p of tried.problems) console.log(`FAIL ${p.requests.join(" + ")}: ${p.text}`);
let failed = tried.problems.length + tried.cut.length;
if (!failed) console.log(`ok   the design, every pair of requests: holds, ${tried.states} states`);

/** A flow map in Lean. Kinds are numbers, and what the proof does not cover is left out of `ends`. */
function lean({ kinds, requests }, covered) {
  const number = (kind) => Object.keys(kinds).indexOf(kind);
  const list = (names) => `[${names.map(number).join(", ")}]`;
  const op = ({ op, kind, mode, other, cas }) => {
    const k = number(kind);
    switch (op) {
      case "begin": case "commit": return [`.${op}`];
      case "lock-user": return [`.lock ${mode !== "S"}`];
      case "check-user": return [".checkUser"];
      case "disable-user": return [".disableUser"];
      case "delete-one": return []; // opens nothing, and does not end a whole kind
      case "delete": return [`.delete ${k} ${other}`];
      case "replace": return [...(cas ? [`.check ${k}`] : []), `.delete ${k} false`, `.insert ${k}`];
      default: return [`.${op} ${k}`];
    }
  };
  const known = (names) => names.filter((k) => covered.includes(k));
  const all = Object.values(requests);
  const policy = all.map((r) => known(r.ends)).filter((ends) => ends.length);
  const closes = known(all[0].closes);
  return {
    policy: `{ ends := [${policy.map(list).join(", ")}], closes := ${list(closes)} }`,
    requests: all.map((r) => `{ ops := [${r.steps.flatMap(op).join(", ")}], ends := ${list(known(r.ends))}, keeps := ${list(known(r.keeps))} }`),
    // The same for the random requests, one per line: Lean would take minutes to compile them all.
    lines: all.map((r) => [policy.map((e) => e.map(number).join(" ")).join(","),
      ...[closes, known(r.ends), known(r.keeps)].map((names) => names.map(number).join(" ")), r.steps.flatMap(op).join(",")].join("|")),
  };
}

/** Requests that are often right and often almost right. The seed is fixed, so a failure can be repeated. */
function* randomMaps(count) {
  let seed = 7;
  const random = (n) => { seed = (seed * 48271) % 2147483647; return seed % n; };
  const pick = (list) => list[random(list.length)];
  const maybe = (steps, odds = 6) => (random(odds) ? steps : []);
  const KINDS = ["password", "session", "link", "device"];
  while (count--) {
    const requests = {};
    const makes = () => {
      const from = [...new Set([pick(KINDS), pick(KINDS)])];
      const steps = [...from.map((k) => `read ${k}`), "begin", ...maybe([pick(["lock user", "lock user for share"])]), ...maybe(["check user"]),
        ...from.flatMap((k) => maybe([pick([`check ${k}`, `use ${k}`, `read ${k}`])])), `insert ${pick(KINDS)}`];
      if (!random(5)) steps.splice(2 + random(steps.length - 2), 0, pick(["lock user for share", "check user", `check ${from[0]}`]));
      return { steps: [...steps, "commit", ...(random(8) ? [] : [`insert ${KINDS.find((k) => !steps.includes(`insert ${k}`))}`])] };
    };
    const ending = () => {
      const ends = KINDS.filter(() => random(4));
      const keeps = ends.includes("session") && !random(3) ? ["session"] : [];
      const disables = !random(3);
      const steps = [...(keeps.length ? ["read session"] : []), "begin", ...maybe([pick(["lock user", "lock user", "lock user", "lock user for share"])]),
        ...(keeps.length ? maybe(["check session"]) : []), ...(disables ? ["disable user"] : []),
        ...ends.flatMap((k) => maybe([k === "password" && !disables ? pick(["replace password", "replace password", "replace password if unchanged"]) : keeps.includes(k) ? `delete other ${k}` : `delete ${k}`], 12))];
      if (!random(12)) steps.push("commit", "begin");
      return { ends, keeps, leaves: Object.fromEntries(KINDS.filter((k) => !ends.includes(k)).map((k) => [k, "-"])), steps: [...steps, "commit"] };
    };
    // Every kind has to occur in some step.
    requests.look = { steps: KINDS.map((k) => `read ${k}`) };
    requests.a = makes(); requests.b = makes(); requests.c = ending();
    if (random(2)) requests.d = ending();
    yield parseMap({ requests });
  }
}

const parsed = parseMap(map);
const { kinds: covered, why } = provenKinds(parsed);
const missing = Object.keys(why).filter((k) => !NOT_PROVEN.includes(k));
for (const kind of missing) { failed++; console.log(`FAIL ${kind}: ${why[kind]}`); }
const design = lean(parsed, covered);

const cases = [];
for (const random of randomMaps(400)) {
  const all = Object.values(random.requests);
  const ended = [...new Set(all.flatMap((r) => r.ends))];
  // Once with every kind and once with only those the skill calls proven.
  for (const kinds of [ended, provenKinds(random).kinds]) {
    const tied = (a, b) => all.some((r) => [a, b].every((k) => r.ends.includes(k) && kinds.includes(k)));
    const text = lean(random, kinds);
    const closes = all[0].closes.filter((k) => kinds.includes(k));
    all.forEach((r, i) => cases.push({ text: text.lines[i], follows: !followsRule({ ...r, closes }, kinds, tied),
      twice: r.steps.some((s, j) => s.op === "read" && r.steps.slice(0, j).some((t) => t.op === s.op && t.kind === s.kind)) }));
  }
}

const dir = fs.mkdtempSync(path.join(os.tmpdir(), "auth-proof-"));
const file = path.join(dir, "Design.lean");
fs.writeFileSync(file, `${fs.readFileSync(path.join(here, "Revocation.lean"), "utf8")}
namespace Design
def policy : Revocation.Policy := ${design.policy}
def design : List Revocation.Request := [
  ${design.requests.join(",\n  ")}]
theorem follows : ∀ r ∈ design, r.ok policy = true := by decide
/-- Any number of these requests, each number standing for one of them, in any order. -/
theorem safe (reqs : Nat → Revocation.Request) (h : ∀ p, reqs p ∈ design) (rows next off)
    (fresh : ∀ r ∈ rows, r.key.id < next) (moves t)
    (ran : Revocation.run reqs (Revocation.start reqs rows next off) moves = some t) : Revocation.Safe t.db :=
  Revocation.safe policy reqs (fun p => follows _ (h p)) rows next off fresh moves t ran
end Design
#print axioms Design.safe
#print axioms Revocation.used_once
instance : Inhabited Revocation.Op := ⟨.begin⟩
def numbers (s : String) : List Nat := (s.splitOn " ").filterMap (·.toNat?)
def op (s : String) : Revocation.Op :=
  match s.splitOn " " with
  | [".begin"] => .begin | [".commit"] => .commit | [".checkUser"] => .checkUser | [".disableUser"] => .disableUser
  | [".lock", x] => .lock (x == "true") | [".delete", k, x] => .delete k.toNat! (x == "true")
  | [".read", k] => .read k.toNat! | [".check", k] => .check k.toNat! | [".use", k] => .use k.toNat!
  | [".insert", k] => .insert k.toNat! | _ => panic! s
def follows (line : String) : String :=
  match line.splitOn "|" with
  | [policy, closes, ends, keeps, ops] =>
    let r : Revocation.Request := { ops := (ops.splitOn ",").map op, ends := numbers ends, keeps := numbers keeps }
    if r.ok { ends := (policy.splitOn ",").map numbers, closes := numbers closes } then "1" else "0"
  | _ => panic! line
#eval do IO.println ("cases " ++ String.join ((← IO.FS.lines ${JSON.stringify(path.join(dir, "cases"))}).toList.map follows))
`);
fs.writeFileSync(path.join(dir, "cases"), cases.map((c) => c.text).join("\n"));
const run = spawnSync(process.env.LEAN ?? "lean", [file], { cwd: here, encoding: "utf8" });
fs.rmSync(dir, { recursive: true, force: true });
if (run.error) {
  console.error(run.error.code === "ENOENT" ? "Lean is not installed: https://lean-lang.org/install, or set LEAN" : run.error.message);
  process.exit(1);
}
// A proof with a hole in it compiles, but then it depends on `sorryAx`.
const axioms = [...run.stdout.matchAll(/depends on axioms: \[([^\]]*)\]/g)].map((m) => m[1].split(/,\s*/));
const proven = run.status === 0 && axioms.length === 2 && axioms.flat().every((a) => ["propext", "Classical.choice", "Quot.sound"].includes(a));
if (!proven) { failed++; console.log(`FAIL Lean does not accept the proof\n${run.stdout.slice(0, 3000)}${run.stderr.slice(0, 1000)}`); }
else console.log(`ok   the design, any number of requests: proven for ${covered.join(", ")}\n     not proven, only tried: ${Object.keys(why).join(", ")}`);
const answers = run.stdout.match(/^cases ([01]*)$/m)?.[1] ?? "";
const differ = cases.filter((c, i) => answers[i] !== (c.follows ? "1" : "0") && !(answers[i] === "1" && c.twice));
const agreeing = cases.filter((c) => c.follows).length;
if (differ.length) { failed++; console.log(`FAIL the skill's copy of the rule differs from Lean in ${differ.length} of ${cases.length} requests, first\n${differ[0].text} skill: ${differ[0].follows}`); }
else console.log(`ok   the skill's copy of the rule: agrees with Lean on ${cases.length} random requests, ${agreeing} follow it;\n     it also refuses to judge a request that reads a kind twice`);
process.exitCode = failed ? 1 : 0;
