// Does the flow checker that ships with the find-auth-races skill agree with the TLA+ model?
//   node formal/compare.mjs
// Both get the same requests, written once as TLA+ statements and once as a flow map, with the same
// mistakes put back in. For every pair of requests they must agree on whether a shared rule breaks.
import { explore, parseMap } from "../skills/find-auth-races/scripts/check-flows.mjs";
import { findJar, inParallel, tlc } from "./tlc.mjs";

const LINKS = ["reset_link", "magic_link"];
const kinds = { challenge: { once: true }, reset_link: { once: true }, magic_link: { once: true } };

/** The programs of AuthRaces.tla as a flow map. `has` says which mistake is in. */
function map(has) {
  const lock = (mode) => (has("mint-without-user-lock") ? [] : [`lock user for ${mode}`, "check user"]);
  const writes = ["replace password"];
  const revokes = ["delete session", "delete challenge",
    ...LINKS.filter((l) => !has("reset-deletes-no-links") && !(l === "magic_link" && has("reset-spares-magic-links"))).map((l) => `delete ${l}`)];
  const requests = {
    "sign-in": { steps: has("sign-in-without-recheck")
      ? ["read password", "insert session"]
      : ["read password", "begin", "lock user for share", "check user", "check password for share", "insert session", "commit"] },
    "2fa-challenge": { steps: ["read challenge", "begin",
      ...(has("challenge-locks-user-late") ? ["use challenge", "lock user for share", "check user"] : [...lock("share"), "use challenge"]),
      "insert session", "commit"] },
    "magic-link": { steps: has("magic-link-consumed-early")
      ? ["use magic_link", "begin", ...lock("no key update"), "insert session", "commit"]
      : ["read magic_link", "begin", ...lock(has("magic-link-locks-share") ? "share" : "no key update"), "use magic_link", "insert session", "commit"] },
    reset: { ends: ["password", "session", "challenge", ...LINKS], steps: ["read reset_link", "begin",
      ...(has("reset-without-user-lock") ? [] : ["lock user for no key update"]), "use reset_link",
      ...(has("reset-revokes-first") ? [...revokes, ...writes] : [...writes, ...revokes]), "commit"] },
    ban: { ends: ["session", "challenge"], leaves: { password: "a banned user is refused", reset_link: "same", magic_link: "same" },
      steps: has("ban-deletes-first")
        ? ["begin", "delete session", "delete challenge", "disable user", "commit"]
        : ["begin", "lock user for no key update", "disable user", "delete session", "delete challenge", "commit"] },
  };
  return { kinds, requests };
}

// The rules both know. The model also knows about claims, unverified addresses and one live link.
const INVARIANTS = ["NoSessionSurvivesReset", "NoLinkSurvivesReset", "NoSessionForBannedUser",
  "LinkUsedOnce", "ChallengeUsedOnce", "NoDeadlock"];
const DESIGNS = [[], ["sign-in-without-recheck"], ["mint-without-user-lock"], ["challenge-locks-user-late"],
  ["magic-link-consumed-early"], ["magic-link-locks-share"], ["reset-without-user-lock"], ["reset-revokes-first"],
  ["reset-revokes-first", "reset-without-user-lock"], ["reset-deletes-no-links"], ["reset-spares-magic-links"], ["ban-deletes-first"]];

const names = Object.keys(map(() => false).requests);
const pairs = names.flatMap((a, i) => names.slice(i).map((b) => [a, b]));
// TLC also lets one DELETE lock its rows in another order than the next DELETE does. The flow checker
// leaves out that deadlock: two equal statements usually scan alike, so it is hard to reproduce.
const DELETE_ORDER = ["ban-deletes-first, ban + ban", "reset-without-user-lock, reset + ban",
  "reset-revokes-first + reset-without-user-lock, reset + ban"];

const jar = await findJar();
let compared = 0;
const differ = [];
const steps = (faults, pair) => JSON.stringify(pair.map((name) => map((f) => faults.includes(f)).requests[name].steps));
// A pair that a mistake does not touch is the design again.
const runs = DESIGNS.flatMap((faults) => pairs
  .filter((pair) => !faults.length || steps(faults, pair) !== steps([], pair)).map((pair) => ({ faults, pair })));
await inParallel(runs, async ({ faults, pair }) => {
  const flows = explore(parseMap(map((f) => faults.includes(f))), pair);
  const model = await tlc(jar, { faults, kinds: pair, invariants: INVARIANTS, constraint: "AlreadyVerified" });
  if (!model.clean && !model.violated) throw new Error(model.out.slice(-1500));
  compared++;
  const ours = flows.problems.map((p) => p.rule);
  if (Boolean(model.violated) !== ours.length > 0) differ.push(`${faults.join(" + ") || "the design"}, ${pair.join(" + ")}: model ${model.violated ?? "holds"}, flow checker ${ours.join(", ") || "holds"}`);
});
const expected = (line) => DELETE_ORDER.some((name) => line === `${name}: model NoDeadlock, flow checker holds`);
const surprises = differ.filter((line) => !expected(line));
console.log(`${compared} pairs compared; ${differ.length - surprises.length} differ as described, ${surprises.length} otherwise`);
for (const line of surprises.sort()) console.log(`  ${line}`);
process.exitCode = surprises.length || differ.length !== DELETE_ORDER.length ? 1 : 0;
