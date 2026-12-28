// Run TLC on AuthRaces.tla. Downloads it once and checks its hash; set TLA2TOOLS to use your own jar.
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const JAR_URL = "https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar";
const JAR_SHA256 = "936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88";

export const KINDS = ["sign-in", "2fa-challenge", "magic-link", "verify-email", "reset", "ban",
  "sign-out", "send-verify", "send-reset", "send-magic", "send-change", "change-email", "change-password"];
export const INVARIANTS = fs.readFileSync(path.join(here, "AuthRaces.tla"), "utf8")
  .split("What must hold in every reachable state.")[1]
  .match(/^[A-Z]\w+(?= ==)/gm).filter((name) => name !== "Sessions" && name !== "Links");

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

const set = (names) => `{${names.map((name) => `"${name}"`).join(", ")}}`;

/** One run: which mistakes are in, which operations, how many requests. */
export function tlc(jar, { faults, kinds = KINDS, invariants = INVARIANTS, n = 2, workers = "1", constraint }) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "auth-races-"));
  fs.copyFileSync(path.join(here, "AuthRaces.tla"), path.join(dir, "AuthRaces.tla"));
  fs.writeFileSync(path.join(dir, "run.cfg"), [
    "SPECIFICATION Spec", "CONSTANTS", `N = ${n}`, `Kinds = ${set(kinds)}`, `Faults = ${set(faults)}`,
    `INVARIANTS ${invariants.join(" ")}`, ...(constraint ? [`CONSTRAINT ${constraint}`] : []), "CHECK_DEADLOCK FALSE", // TLC's own word for "every request is done"
  ].join("\n"));
  // Its own temp directory: TLC unpacks modules there, and two starting together would clash.
  return new Promise((resolve, reject) => {
    const java = spawn("java", [`-Djava.io.tmpdir=${dir}`, ...(workers === "1" ? ["-XX:+UseSerialGC", "-XX:TieredStopAtLevel=1"] : ["-XX:+UseParallelGC"]), "-cp", jar, "tlc2.TLC", "-workers", workers,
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

/** Call `work` for every item, a few at a time. */
export async function inParallel(items, work) {
  let next = 0;
  const worker = async () => { while (next < items.length) await work(items[next++]); };
  await Promise.all(Array.from({ length: Math.min(4, os.availableParallelism?.() ?? 2) }, worker));
}
