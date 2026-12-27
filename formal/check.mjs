// Check AuthRaces.tla: the design must hold, and every known mistake must be caught.
//   node formal/check.mjs        two requests at a time
//   node formal/check.mjs 3      also three at a time; a minute or two in all
// Needs Java 11 or later. Downloads TLC once and checks its hash; set TLA2TOOLS to use your own jar.
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const JAR_URL = "https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar";
const JAR_SHA256 = "936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88";

const KINDS = ["sign-in", "2fa-challenge", "magic-link", "verify-email", "reset", "ban",
  "sign-out", "send-verify", "send-reset", "send-magic"];
const INVARIANTS = fs.readFileSync(path.join(here, "AuthRaces.tla"), "utf8")
  .split("What must hold in every reachable state.")[1]
  .match(/^[A-Z]\w+(?= ==)/gm).filter((name) => name !== "Sessions" && name !== "Links");
const noDeadlock = INVARIANTS.filter((name) => name !== "NoDeadlock");

// TLC stops at the first rule that breaks, which need not be the only one.
const FAULTS = [
  "issue-without-transaction", "issue-without-user-lock",
  "sign-in-without-recheck", "mint-without-user-lock", "challenge-locks-user-late",
  "magic-link-consumed-early", "magic-link-locks-share", "magic-link-skips-2fa",
  "verify-without-transaction", "verify-consumes-first",
  "reset-without-user-lock", "reset-deletes-no-links", "reset-spares-magic-links",
  "claim-without-strip", "link-purpose-ignored", "ban-deletes-first",
];
const runs = [
  { name: "the design, 2 requests", faults: [] },
  ...FAULTS.map((fault) => ({ name: fault, faults: [fault], broken: true })),
  // Harmless while the user row is locked; without that lock the order is what protects sign-in.
  { name: "reset-revokes-first", faults: ["reset-revokes-first"] },
  { name: "reset-revokes-first, no user lock", faults: ["reset-revokes-first", "reset-without-user-lock"],
    kinds: ["sign-in", "reset"], invariants: noDeadlock, broken: true },
];
if (process.argv[2] === "3") runs.push({ name: "the design, 3 requests", faults: [], n: 3, workers: "auto" });

async function findJar() {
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

const set = (names) => `{${names.map((name) => `"${name}"`).join(", ")}}`;

function tlc(jar, { faults, kinds = KINDS, invariants = INVARIANTS, n = 2, workers = "1" }) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "auth-races-"));
  fs.copyFileSync(path.join(here, "AuthRaces.tla"), path.join(dir, "AuthRaces.tla"));
  fs.writeFileSync(path.join(dir, "run.cfg"), [
    "SPECIFICATION Spec", "CONSTANTS", `N = ${n}`, `Kinds = ${set(kinds)}`, `Faults = ${set(faults)}`,
    `INVARIANTS ${invariants.join(" ")}`, "CHECK_DEADLOCK FALSE", // TLC's own word for "every request is done"
  ].join("\n"));
  // Its own temp directory: TLC unpacks modules there, and two starting together would clash.
  return new Promise((resolve, reject) => {
    const java = spawn("java", [`-Djava.io.tmpdir=${dir}`, "-XX:+UseParallelGC", "-cp", jar, "tlc2.TLC", "-workers", workers,
      "-config", "run.cfg", "AuthRaces.tla"], { cwd: dir });
    let out = "";
    java.stdout.on("data", (chunk) => { out += chunk; });
    java.stderr.on("data", (chunk) => { out += chunk; });
    java.on("error", reject);
    java.on("close", () => {
      fs.rmSync(dir, { recursive: true, force: true });
      resolve({
        out,
        clean: out.includes("No error has been found"),
        violated: out.match(/Invariant (\w+) is violated/)?.[1],
        who: out.match(/^\/\\ kind = <<(.*)>>$/m)?.[1].replaceAll('"', ""),
        states: out.match(/([\d,]+) distinct states found, 0 states left/)?.[1],
      });
    });
  });
}

const jar = await findJar();
let failed = 0;
let next = 0;
async function worker() {
  while (next < runs.length) {
    const run = runs[next++];
    const result = await tlc(jar, run);
    const ok = run.broken ? Boolean(result.violated) : result.clean;
    if (!ok) failed++;
    const outcome = result.violated ? `breaks ${result.violated} (${result.who})`
      : result.clean ? `holds, ${result.states} states` : result.out.slice(-1500);
    console.log(`${ok ? "ok  " : "FAIL"} ${run.name}: ${outcome}`);
  }
}
await Promise.all(Array.from({ length: Math.min(4, os.availableParallelism?.() ?? 2) }, worker));
if (failed) console.log(`${failed} of ${runs.length} runs did not end as expected`);
process.exitCode = failed ? 1 : 0;
