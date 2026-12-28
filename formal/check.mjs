// Check AuthRaces.tla: the design must hold, and every known mistake must be caught.
//   node formal/check.mjs        two requests at a time
//   node formal/check.mjs 3      also three at a time; three or four minutes in all
// Needs Java 11 or later; tlc.mjs says where TLC comes from.
import { findJar, inParallel, INVARIANTS, tlc } from "./tlc.mjs";

const noDeadlock = INVARIANTS.filter((name) => name !== "NoDeadlock");

// TLC stops at the first rule that breaks, which need not be the only one.
const FAULTS = [
  "issue-without-transaction", "issue-without-user-lock",
  "sign-in-without-recheck", "mint-without-user-lock", "challenge-locks-user-late",
  "magic-link-consumed-early", "magic-link-locks-share", "magic-link-skips-2fa",
  "verify-without-transaction", "verify-consumes-first",
  "reset-without-user-lock", "reset-deletes-no-links", "reset-spares-magic-links",
  "claim-without-strip", "link-purpose-ignored", "ban-deletes-first",
  "trust-after-commit", "reset-spares-devices", "change-link-without-session-check",
  "change-password-without-recheck", "resend-mails-confirmation", "resend-spares-first-link",
];
const runs = [
  { name: "the design, 2 requests", faults: [] },
  ...FAULTS.map((fault) => ({ name: fault, faults: [fault], broken: true })),
  // Harmless while the user row is locked; without that lock the order is what protects sign-in.
  { name: "reset-revokes-first", faults: ["reset-revokes-first"] },
  { name: "reset-revokes-first, no user lock", faults: ["reset-revokes-first", "reset-without-user-lock"],
    kinds: ["sign-in", "reset"], invariants: noDeadlock, broken: true },
];
if (process.argv[2] === "3") {
  runs.push({ name: "the design, 3 requests", faults: [], n: 3, workers: "auto" });
  // Needs a link asked for before the address changed, the change, and somebody who then uses the link.
  runs.push({ name: "redeem-ignores-address, 3 requests", faults: ["redeem-ignores-address"], n: 3,
    kinds: ["send-reset", "change-email", "reset"], broken: true });
}

const jar = await findJar();
let failed = 0;
await inParallel(runs, async (run) => {
  const result = await tlc(jar, run);
  const ok = run.broken ? Boolean(result.violated) : result.clean;
  if (!ok) failed++;
  const outcome = result.violated ? `breaks ${result.violated} (${result.who})`
    : result.clean ? `holds, ${result.states} states` : result.out.slice(-1500);
  console.log(`${ok ? "ok  " : "FAIL"} ${run.name}: ${outcome}`);
});
if (failed) console.log(`${failed} of ${runs.length} runs did not end as expected`);
process.exitCode = failed ? 1 : 0;
