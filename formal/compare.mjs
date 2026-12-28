// Does the flow checker that ships with the find-auth-races skill agree with the TLA+ model?
//   node formal/compare.mjs
// Both get the same requests, written once as TLA+ statements and once as a flow map, with the same
// mistakes put back in. For every pair of requests they must agree on whether a shared rule breaks.
import { explore, parseMap } from "../skills/find-auth-races/scripts/check-flows.mjs";
import { findJar, inParallel, tlc } from "./tlc.mjs";

const LINKS = ["reset_link", "magic_link", "change_link"];
const kinds = { challenge: { once: true }, reset_link: { once: true }, magic_link: { once: true }, change_link: { once: true } };

/** The programs of AuthRaces.tla as a flow map. `has` says which mistake is in. */
function map(has) {
  const lock = (mode) => (has("mint-without-user-lock") ? [] : [`lock user for ${mode}`, "check user"]);
  const writes = ["replace password"];
  const devices = has("reset-spares-devices") ? [] : ["delete trusted_device"];
  // In the model one DELETE ends sessions and challenges, and misses a session stored while it waits for a challenge.
  const revokes = [
    ...LINKS.filter((l) => !has("reset-deletes-no-links") && !(l === "magic_link" && has("reset-spares-magic-links"))).map((l) => `delete ${l}`),
    ...devices, "delete session", "delete challenge"];
  const ends = ["password", "session", "challenge", "trusted_device", ...LINKS];
  const requests = {
    "sign-in": { steps: has("sign-in-without-recheck")
      ? ["read password", "insert session"]
      : ["read password", "begin", "lock user for share", "check user", "check password for share", "insert session", "commit"] },
    "2fa-challenge": { steps: ["read challenge", "begin",
      ...(has("challenge-locks-user-late") ? ["use challenge", "lock user for share", "check user"] : [...lock("share"), "use challenge"]),
      "insert session", ...(has("trust-after-commit") ? ["commit", "insert trusted_device"] : ["insert trusted_device", "commit"])] },
    "magic-link": { steps: has("magic-link-consumed-early")
      ? ["use magic_link", "begin", ...lock("no key update"), "insert session", "commit"]
      : ["read magic_link", "begin", ...lock(has("magic-link-locks-share") ? "share" : "no key update"), "use magic_link", "insert session", "commit"] },
    reset: { ends, steps: ["read reset_link", "begin",
      ...(has("reset-without-user-lock") ? [] : ["lock user for no key update"]), "use reset_link",
      ...(has("reset-revokes-first") ? [...revokes, ...writes] : [...writes, ...revokes]), "commit"] },
    ban: { ends: ["session", "challenge"], leaves: { password: "a banned user is refused", reset_link: "same", magic_link: "same", change_link: "same", trusted_device: "same" },
      steps: has("ban-deletes-first")
        ? ["begin", ...revokes, "disable user", "commit"]
        : ["begin", "lock user for no key update", "disable user", ...revokes, "commit"] },
    "send-change": { steps: ["read session", "begin", "lock user for no key update",
      ...(has("change-link-without-session-check") ? [] : ["check session for share"]), "delete change_link", "insert change_link", "commit"] },
    // What a move to another address ends is not a rule both know, so "ends" is left out.
    "change-email": { steps: ["read change_link", "begin", "lock user for no key update", "use change_link", "lock user for update",
      ...LINKS.map((l) => `delete ${l}`), ...devices, "delete session", "delete challenge", "commit"] },
    "change-password": { ends, keeps: ["session"], steps: ["read session", "read password", "begin", "lock user for no key update",
      ...(has("change-password-without-recheck") ? [] : ["check password for share", "check session for share"]), ...writes,
      ...revokes.map((step) => step.replace("delete session", "delete other session")), "commit"] },
  };
  return { kinds, requests };
}

// The rules both know. The model also knows about claims, unverified addresses and one live link.
const INVARIANTS = ["NoSessionSurvivesReset", "NoLinkSurvivesReset", "NoSessionForBannedUser",
  "NoDeviceSurvivesReset", "NewPasswordIsEarned",
  "LinkUsedOnce", "ChallengeUsedOnce", "NoDeadlock"];
const DESIGNS = [[], ["sign-in-without-recheck"], ["mint-without-user-lock"], ["challenge-locks-user-late"],
  ["magic-link-consumed-early"], ["magic-link-locks-share"], ["reset-without-user-lock"], ["reset-revokes-first"],
  ["reset-revokes-first", "reset-without-user-lock"], ["reset-deletes-no-links"], ["reset-spares-magic-links"], ["ban-deletes-first"],
  ["trust-after-commit"], ["reset-spares-devices"], ["change-link-without-session-check"], ["change-password-without-recheck"]];

const names = Object.keys(map(() => false).requests);
const pairs = names.flatMap((a, i) => names.slice(i).map((b) => [a, b]));
// TLC also lets one DELETE lock its rows in another order than the next DELETE does. The flow checker
// leaves out that deadlock: two equal statements usually scan alike, so it is hard to reproduce.
const KNOWN = ["ban-deletes-first, ban + ban", "reset-without-user-lock, reset + ban",
  "reset-revokes-first + reset-without-user-lock, reset + ban"].map((name) => `${name}: model NoDeadlock, flow checker holds`);
// The caller's own session outlives their password change, and so may a link asked for with it. The model
// calls that link old, because it stamps it with what the request saw before the change.
KNOWN.push("change-link-without-session-check, send-change + change-password: model NoLinkSurvivesReset, flow checker holds");

const jar = await findJar();
let compared = 0;
const differ = [];
const steps = (faults, pair) => JSON.stringify(pair.map((name) => map((f) => faults.includes(f)).requests[name].steps));
// A pair that a mistake does not touch is the design again.
const runs = DESIGNS.flatMap((faults) => pairs
  .filter((pair) => !faults.length || steps(faults, pair) !== steps([], pair)).map((pair) => ({ faults, pair })));
await inParallel(runs, async ({ faults, pair }) => {
  const flows = explore(parseMap(map((f) => faults.includes(f))), pair);
  const model = await tlc(jar, { faults, kinds: pair, invariants: INVARIANTS, constraint: "JustThese" });
  if (!model.clean && !model.violated) throw new Error(model.out.slice(-1500));
  compared++;
  const ours = flows.problems.map((p) => p.rule);
  if (Boolean(model.violated) !== ours.length > 0) differ.push(`${faults.join(" + ") || "the design"}, ${pair.join(" + ")}: model ${model.violated ?? "holds"}, flow checker ${ours.join(", ") || "holds"}`);
});
const surprises = differ.filter((line) => !KNOWN.includes(line));
console.log(`${compared} pairs compared; ${differ.length - surprises.length} differ as described, ${surprises.length} otherwise`);
for (const line of surprises.sort()) console.log(`  ${line}`);
process.exitCode = surprises.length || differ.length !== KNOWN.length ? 1 : 0;
