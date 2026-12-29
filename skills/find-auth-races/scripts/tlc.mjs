#!/usr/bin/env node
// Check a TLA+ model that is laid out like Login.tla, and check that the model can fail.
//   node tlc.mjs Login.tla           the four runs below
//   node tlc.mjs Login.tla --only code         one of them, quicker: none, code, or the name of a defect;
//                                              shows every rule that it breaks, not only the first
//   node tlc.mjs Login.tla --full    with everything TLC printed about what breaks
// 1. With no defects, every rule holds and nothing deadlocks.
// 2. Every defect in AllDefects, on its own, is caught.
// 3. Every request in Requests can succeed, if need be with defects; otherwise it was never really tried.
// 4. With CodeDefects, the code as it is: every rule that breaks, with the shortest order that breaks it.
// Exit code: 0 nothing breaks in 4, 1 something does, 2 the model itself is not in order (1 to 3).
// Needs Node 18 and Java 11. Downloads TLC once and checks its hash; set TLA2TOOLS to use your own jar.
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";

const JAR_URL = "https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar";
const JAR_SHA256 = "936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88";

export async function findJar() {
  if (process.env.TLA2TOOLS) return path.resolve(process.env.TLA2TOOLS);
  const jar = path.join(os.homedir(), ".cache", "auth-spec", "tla2tools-1.7.4.jar");
  if (!fs.existsSync(jar)) {
    const response = await fetch(JAR_URL);
    if (!response.ok) throw new Error(`Downloading TLC failed: ${response.status}`);
    const bytes = Buffer.from(await response.arrayBuffer());
    const hash = createHash("sha256").update(bytes).digest("hex");
    if (hash !== JAR_SHA256) throw new Error(`The TLC jar has the wrong hash: ${hash}`);
    fs.mkdirSync(path.dirname(jar), { recursive: true });
    fs.writeFileSync(`${jar}.${process.pid}`, bytes);
    fs.renameSync(`${jar}.${process.pid}`, jar);
  }
  return jar;
}

/** Run TLC in a directory of its own: `files` is name -> text and has run.cfg. Returns what it printed. */
export function runTlc(jar, files, module, { workers = "1", args = [] } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tlc-"));
  for (const [name, text] of Object.entries(files)) fs.writeFileSync(path.join(dir, name), text);
  // Its own temp directory: TLC unpacks modules there, and two starting together would clash.
  const jvm = workers === "1" ? ["-XX:+UseSerialGC", "-XX:TieredStopAtLevel=1"] : ["-XX:+UseParallelGC"];
  return new Promise((resolve, reject) => {
    const stop = () => { java.kill(); fs.rmSync(dir, { recursive: true, force: true }); process.exit(130); };
    const signals = ["SIGINT", "SIGTERM"];
    const java = spawn("java", [`-Djava.io.tmpdir=${dir}`, ...jvm, "-cp", jar, "tlc2.TLC",
      "-workers", workers, ...args, "-config", "run.cfg", module], { cwd: dir });
    let out = "";
    java.stdout.on("data", (chunk) => { out += chunk; });
    java.stderr.on("data", (chunk) => { out += chunk; });
    // Otherwise TLC goes on when this script is stopped, by a time limit for instance.
    signals.forEach((signal) => process.on(signal, stop));
    java.on("error", reject);
    java.on("close", () => { signals.forEach((signal) => process.off(signal, stop)); fs.rmSync(dir, { recursive: true, force: true }); resolve(out); });
  });
}

/** Call `work` for every item, a few at a time. Results are in the order of the items. */
export async function inParallel(items, work) {
  const results = [];
  let next = 0;
  const worker = async () => { while (next < items.length) { const i = next++; results[i] = await work(items[i]); } };
  await Promise.all(Array.from({ length: Math.min(4, os.availableParallelism?.() ?? 2) }, worker));
  return results;
}

/** One line per step: which request moved, the comment on that statement, and what changed for everyone. */
function shortTrace(out, source) {
  const lines = source.split("\n");
  const at = {};
  if (!out.includes("State 1:")) return "  already at the start, before any request";
  return out.slice(out.indexOf("State 1:")).split(/^\d+ states generated/m)[0].split(/^State (?=\d+:)/m).slice(1).map((state, i) => {
    const values = Object.fromEntries([...state.matchAll(/^\/\\ (\w+) = ([\s\S]*?)(?=^\/\\ |(?![\s\S]))/gm)].map((m) => [m[1], m[2].replace(/\s+/g, " ").trim()]));
    const moved = [...(values.pc ?? "").matchAll(/(?:(\w+) \|->|"([^"]+)" :>) "([^"]*)"/g)] // "sign-in" is printed the second way
      .map(([, plain, quoted, to]) => ["", plain ?? quoted, to]).filter(([, who, to]) => at[who] !== to).map(([, who, to]) => { const from = at[who]; at[who] = to; return `${who}: ${from} -> ${to}`; });
    // The comment at the end of the action, or else the nearest line above it that is only a comment.
    const [first, last] = (state.match(/line (\d+), col \d+ to line (\d+)/) ?? [0, 0, 0]).slice(1).map((n) => n - 1);
    let comment = lines.slice(first, last + 1).find((line) => line.includes("\\*"));
    for (let up = first - 1; !comment && lines[up]?.trim() && !/^\w.*==/.test(lines[up]); up--) if (/^\s*\\\*/.test(lines[up])) comment = lines[up];
    comment = (comment ?? `\\* ${state.match(/<(\w+)/)?.[1] ?? ""}, line ${first + 1}`).split("\\*").at(-1).trim().replace(/\s{2,}/g, "  ");
    const shared = Object.keys(values).filter((name) => !["pc", "lock", "tx", "seen"].includes(name)).map((name) => `\n       ${name} = ${values[name]}`).join("");
    return `  ${String(i + 1).padStart(2)}. ${i ? `${moved.join(", ")}   ${comment}` : "start"}${shared}`;
  }).join("\n");
}

/** All runs for one model. `code` holds what breaks with CodeDefects, `faults` what is wrong with the model itself. */
export async function checkModel(source, jar, { log = () => {}, only } = {}) {
  const name = source.match(/^-{4,}\s*MODULE\s+(\w+)/m)?.[1];
  const below = source.split(/^\\\* RULES.*$/m).slice(1).join("");
  const rules = below.match(/^[A-Za-z]\w*(?=\s*==)/gm) ?? [];
  if (!name || !rules.length) throw new Error('The model needs a MODULE line, and its rules after a line that starts with "\\* RULES"');
  const wrapper = `---- MODULE Run ----
EXTENDS ${name}, TLC
CONSTANTS Which, Who
Missing == CASE Which = "none" -> {} [] Which = "all" -> AllDefects [] Which = "code" -> CodeDefects [] OTHER -> {Which}
Never == pc[Who] # "ok"
ASSUME PrintT(<<"defects", AllDefects>>) /\\ PrintT(<<"code", CodeDefects>>) /\\ PrintT(<<"requests", Requests>>)
====
`;
  const run = async (which, { check = rules, who = "", deadlock = true } = {}) => {
    const cfg = ["SPECIFICATION Spec", "CONSTANTS", `Which = "${which}"`, `Who = "${who}"`, "Defects <- Missing",
      ...(check.length ? [`INVARIANTS ${check.join(" ")}`] : []), `CHECK_DEADLOCK ${deadlock ? "TRUE" : "FALSE"}`].join("\n");
    const out = await runTlc(jar, { [`${name}.tla`]: source, "Run.tla": wrapper, "run.cfg": cfg }, "Run.tla", { args: ["-difftrace"] });
    const broken = out.match(/Invariant (\w+) is violated/)?.[1] ?? (out.includes("Deadlock reached") ? "deadlock" : "");
    if (!broken && !out.includes("No error has been found")) {
      const said = out.slice(Math.max(0, out.search(/^(Error:|\*\*\*)/m))).split("\n").slice(0, 25).join("\n");
      throw new Error(`TLC did not finish. It said:\n${said}`);
    }
    return { out, broken, trace: broken ? shortTrace(out, source) : "", states: out.match(/([\d,]+) distinct states found/g)?.at(-1) };
  };
  const names = (out, what) => out.match(new RegExp(`<<\\s*"${what}",\\s*\\{([^}]*)\\}`))[1].match(/(?<=")[^",]+(?=")/g) ?? [];

  const faults = [];
  const report = (ok, text) => { if (!ok) faults.push(text); log(`${ok ? "ok  " : "FAIL"} ${text}`); };
  // One rule at a time: TLC stops at the first that breaks. The empty entry looks for a deadlock only.
  const everyRule = async (which) => (await inParallel([...rules, ""], (rule) => run(which, { check: rule ? [rule] : [], deadlock: !rule })))
    .filter((result) => result.broken);
  log(`rules: ${rules.join(", ")}`);
  if (only !== undefined) {
    const known = ["none", "code", ...names((await run("none", { check: [], deadlock: false })).out, "defects")];
    if (!known.includes(only)) throw new Error(`--only takes one of: ${known.join(", ")}`);
    return { faults, code: await everyRule(only) };
  }
  const design = await run("none");
  const defects = names(design.out, "defects");
  const used = [...source.replace(/\(\*[\s\S]*?\*\)|\\\*.*$/gm, "").matchAll(/\bHas\(\s*"([^"]*)"\s*\)/g)].map((m) => m[1]);
  for (const name of new Set([...used, ...names(design.out, "code")])) if (!defects.includes(name)) report(false, `"${name}" is not in AllDefects, so it was never tried`);
  report(!design.broken, design.broken ? `no defects: breaks ${design.broken}\n${design.trace}` : `no defects: every rule holds, ${design.states}`);
  await inParallel(defects, async (defect) => {
    const { broken } = await run(defect);
    report(Boolean(broken), `${defect}: ${broken ? `caught by ${broken}` : "no rule notices it"}`);
  });
  await inParallel(names(design.out, "requests"), async (who) => {
    const succeeds = async (which) => Boolean((await run(which, { check: ["Never"], who, deadlock: false })).broken);
    if (await succeeds("none")) report(true, `${who}: can succeed`);
    else if (await succeeds("all")) log(`look ${who}: succeeds only with defects. Right for an attack; a normal request must succeed without`);
    else report(false, `${who}: never succeeds, so nothing about it was tried`);
  });
  const code = await everyRule("code");
  return { faults, code };
}

if (process.argv[1] && import.meta.url === pathToFileURL(fs.realpathSync(process.argv[1])).href) {
  const args = process.argv.slice(2);
  const only = args.includes("--only") ? args.splice(args.indexOf("--only"), 2)[1] ?? "" : undefined;
  const file = args.find((arg) => !arg.startsWith("--"));
  try {
    if (!file) throw new Error("usage: node tlc.mjs Login.tla [--only none|code|<defect>] [--full]");
    const { faults, code } = await checkModel(fs.readFileSync(file, "utf8"), await findJar(), { log: console.log, only });
    const what = only && only !== "code" ? `With ${only === "none" ? "no defects" : only}` : "The code as it is";
    console.log(code.length ? `\n${what}:` : `\n${what}: no rule breaks.`);
    for (const { broken, trace, out } of code) console.log(`breaks ${broken}\n${process.argv.includes("--full") ? out : trace}`);
    if (faults.length) console.log(`\n${faults.length} FAIL above: put the model in order before you believe the last part.`);
    process.exitCode = faults.length ? 2 : code.length ? 1 : 0;
  } catch (error) {
    console.error(error.message);
    process.exitCode = 2;
  }
}
