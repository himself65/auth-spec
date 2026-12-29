// Run TLC on AuthRaces.tla. The script of find-auth-races says where TLC comes from.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { runTlc } from "../skills/find-auth-races/scripts/tlc.mjs";

export { findJar, inParallel } from "../skills/find-auth-races/scripts/tlc.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const MODULE = fs.readFileSync(path.join(here, "AuthRaces.tla"), "utf8");

export const KINDS = ["sign-in", "2fa-challenge", "magic-link", "verify-email", "reset", "ban",
  "sign-out", "send-verify", "send-reset", "send-magic", "send-change", "change-email", "change-password"];
export const INVARIANTS = MODULE
  .split("What must hold in every reachable state.")[1]
  .match(/^[A-Z]\w+(?= ==)/gm).filter((name) => name !== "Sessions" && name !== "Links");

const set = (names) => `{${names.map((name) => `"${name}"`).join(", ")}}`;

/** One run: which mistakes are in, which operations, how many requests. */
export async function tlc(jar, { faults, kinds = KINDS, invariants = INVARIANTS, n = 2, workers = "1", constraint }) {
  const cfg = [
    "SPECIFICATION Spec", "CONSTANTS", `N = ${n}`, `Kinds = ${set(kinds)}`, `Faults = ${set(faults)}`,
    `INVARIANTS ${invariants.join(" ")}`, ...(constraint ? [`CONSTRAINT ${constraint}`] : []), "CHECK_DEADLOCK FALSE", // TLC's own word for "every request is done"
  ].join("\n");
  const out = await runTlc(jar, { "AuthRaces.tla": MODULE, "run.cfg": cfg }, "AuthRaces.tla", { workers });
  return {
    out,
    clean: out.includes("No error has been found"),
    violated: out.match(/Invariant (\w+) is violated/)?.[1],
    who: out.match(/^\/\\ kind = <<(.*)>>$/m)?.[1].replaceAll('"', ""),
    states: out.match(/([\d,]+) distinct states found, 0 states left/)?.[1],
  };
}
