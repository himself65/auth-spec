#!/usr/bin/env node
// Try every order in which the requests of a flow map can overlap, and print the ones that go wrong.
//   node check-flows.mjs auth-flows.json              every pair of requests
//   node check-flows.mjs auth-flows.json --requests 3 also every three; slower
//   node check-flows.mjs auth-flows.json --json       for a program to read
// Exit code: 0 nothing found, 1 something found, 2 the map is wrong or a search was cut short.
// The map is described in references/flow-map.md. No dependencies; Node 18 or later.
import fs from "node:fs";
import { pathToFileURL } from "node:url";

const MAX_STATES = 400_000;
const DISPLAY = { "for update": "U", "for no key update": "NKU", "for share": "S", "for key share": "KS" };

/** One step, such as "check password for share @ src/login.ts:40". */
const GRAMMAR = [
  [/^(begin|commit)$/, (m) => ({ op: m[1] })],
  [/^lock user( for (?:no key )?update| for (?:key )?share)?$/, (m) => ({ op: "lock-user", mode: DISPLAY[(m[1] ?? " for update").trim()] })],
  [/^(check|disable|delete) user$/, (m) => ({ op: `${m[1]}-user` })],
  [/^(read|use|insert) (\w+)$/, (m) => ({ op: m[1], kind: m[2] })],
  [/^check (\w+)( for (?:no key )?update| for (?:key )?share)?$/, (m) => ({ op: "check", kind: m[1], mode: m[2] && DISPLAY[m[2].trim()] })],
  [/^delete one (\w+)$/, (m) => ({ op: "delete-one", kind: m[1] })],
  [/^delete (other )?(\w+)$/, (m) => ({ op: "delete", kind: m[2], other: Boolean(m[1]) })],
  [/^replace (\w+)( if unchanged)?$/, (m) => ({ op: "replace", kind: m[1], cas: Boolean(m[2]) })],
  [/^write back user( or insert)?$/, (m) => ({ op: "write-back", upsert: Boolean(m[1]) })],
];
const LOOKS = ["check-user", "read", "use"]; // the steps that can be the first to load the user row

const DIES = "the server dies or the request fails here";

export class MapError extends Error {}

export function parseMap(map) {
  const problems = [];
  const requests = {};
  const kinds = {};
  const kindOf = (name) => (kinds[name] ??= { name, single: false, once: false, kv: false, on: "", tied_to: "", ...map.kinds?.[name] });
  for (const [name, entry] of Object.entries(map.requests ?? {})) {
    let open = false;
    let loaded = false;
    const inserted = new Set();
    const known = new Set();
    const steps = (entry.steps ?? []).map((line) => {
      const [text, at = ""] = line.split(/\s+@\s+/);
      const rule = GRAMMAR.find(([pattern]) => pattern.test(text.trim()));
      if (!rule) return problems.push(`${name}: cannot read the step "${line}"`), { op: "begin" };
      const step = { ...rule[1](text.trim().match(rule[0])), text: text.trim(), at };
      if (step.kind) kindOf(step.kind);
      if (step.op === "replace") kinds[step.kind].single = true;
      if (step.op === "insert" || step.op === "replace") {
        if (inserted.has(step.kind)) problems.push(`${name}: writes ${step.kind} twice; split it into two requests`);
        inserted.add(step.kind);
      }
      if ((step.op === "check" || step.op === "delete-one") && !known.has(step.kind)) problems.push(`${name}: "${step.text}" comes before any "read ${step.kind}"`);
      if (step.op === "read" || step.op === "use") known.add(step.kind);
      if (step.op === "write-back" && !loaded) problems.push(`${name}: "${step.text}" comes before anything that reads the user row, such as "check user" or "read password"`);
      loaded ||= LOOKS.includes(step.op) && (!step.kind || kinds[step.kind].on === "user");
      if (step.op === "begin" ? open : step.op === "commit" && !open) problems.push(`${name}: "${step.op}" out of place`);
      if (step.op === "begin" || step.op === "commit") open = step.op === "begin";
      return step;
    });
    if (!steps.length) problems.push(`${name}: has no steps`);
    if (open) problems.push(`${name}: a transaction is never committed`);
    requests[name] = { name, steps, ends: entry.ends ?? [], closes: [], keeps: entry.keeps ?? [], leaves: Object.keys(entry.leaves ?? {}) };
  }
  if (!Object.keys(requests).length) problems.push("the map has no requests");
  // A kind that no step touches is fine once a request says what it does about it: nothing ends it, or it stays on purpose.
  const named = Object.values(requests).flatMap((r) => [...r.ends, ...r.leaves]);
  for (const name of Object.keys(map.kinds ?? {})) {
    if (named.includes(name)) kindOf(name);
    if (!kinds[name]) problems.push(`kinds: no step, "ends" or "leaves" mentions "${name}"`);
  }
  for (const { name, tied_to: other } of Object.values(kinds)) if (other && !kinds[other]?.single) problems.push(`${name}: tied to "${other}", which no request replaces`);
  for (const request of Object.values(requests)) {
    for (const kind of [...request.ends, ...request.keeps, ...request.leaves]) {
      if (!kinds[kind]) problems.push(`${request.name}: no step uses "${kind}"; check the spelling, or add it to "kinds"`);
    }
    for (const kind of request.keeps) if (kinds[kind] && !request.ends.includes(kind)) problems.push(`${request.name}: keeps "${kind}", so list it in "ends" as well`);
    // What a request ends is policy, so somebody has to say it for every kind.
    const revokes = request.ends.length || request.steps.some((s) => ["replace", "disable-user", "delete-user"].includes(s.op));
    const silent = Object.keys(kinds).filter((k) => ![...request.ends, ...request.leaves].includes(k));
    if (revokes && silent.length) problems.push(`${request.name}: say for each of ${silent.join(", ")} whether it belongs in "ends" or, with the reason, in "leaves": { ${silent.map((k) => `"${k}": "…"`).join(", ")} }`);
  }
  for (const kind of Object.values(kinds)) if (kind.kv && kind.single) problems.push(`${kind.name}: "replace" on a kv kind is not supported`);
  if (problems.length) throw new MapError(problems.join("\n"));
  const closes = [...new Set(Object.values(requests).flatMap((r) => (r.steps.some((s) => s.op === "disable-user") ? r.ends : [])))];
  for (const request of Object.values(requests)) request.closes = closes; // what may not exist while the account is off
  return { kinds, requests };
}

const conflicts = (a, b) =>
  a === "U" || b === "U" || (a === "NKU" && b !== "KS") || (b === "NKU" && a !== "KS");

/** Every way the named requests can overlap, breadth first, so the first trace of a problem is a shortest one. */
export function explore({ kinds, requests }, names, { crashes = true } = {}) {
  const programs = names.map((name) => requests[name]);
  const row = (id) => id.slice(0, id.indexOf("#"));
  // PostgreSQL locks the row, not its version: a replaced password is still the same row.
  const slot = (id) => (kinds[row(id)].on === "user" ? "user" : kinds[row(id)].single ? row(id) : id);
  const start = {
    db: Object.fromEntries(Object.keys(kinds).map((k) => [`${k}#0`, []])), // id -> what its existence rests on
    user: "on",
    ended: [], // "id>kind": a finished revocation was meant to end id, and every row of that kind resting on it
    spent: [], // one-time ids a successful request used
    banned: false, // a request that disabled or deleted the account has answered
    ties: {}, // id -> the row it carries a copy of, such as a session with the hash of the password; it works while that row is there
    off: [], // kinds that may no longer exist, since the account was disabled
    seen: Object.keys(kinds).map((k) => `${k}#0`),
    procs: names.map(() => ({ pc: 0, tx: false, ins: {}, del: [], user: null, locks: [], proofs: [], loaded: null, before: null, wrote: false, scan: null, end: null })),
    bad: [], // the problems in this very state; not part of its identity
  };

  for (const { name, tied_to: other } of Object.values(kinds)) if (other) start.ties[`${name}#0`] = `${other}#0`;

  const works = (s, rows, id) => !s.ties[id] || Boolean(rows[s.ties[id]]);
  const visible = (s, p) => {
    const rows = { ...s.db, ...p.ins };
    for (const id of p.del) delete rows[id];
    return rows;
  };
  const lock = (p, locks) => { for (const l of locks) if (!p.locks.some((h) => h[0] === l[0] && h[1] === l[1])) p.locks.push(l), p.locks.sort(); };
  const userSeen = (s, p) => p.user ?? s.user;
  const ofKind = (rows, kind) => Object.keys(rows).filter((id) => row(id) === kind);
  const blockers = (s, i, target, mode) =>
    s.procs.flatMap((q, j) => (j !== i && q.locks.some(([t, m]) => t === target && conflicts(m, mode)) ? [j] : []));

  function publish(s, p) {
    for (const [id, basis] of Object.entries(p.ins)) if (!p.del.includes(id)) s.db[id] = basis, s.seen.includes(id) || s.seen.push(id);
    for (const id of p.del) delete s.db[id];
    if (p.user) s.user = p.user;
    Object.assign(p, { ins: {}, del: [], user: null, locks: [], tx: false });
  }

  /** The request is over. A revocation counts once it answers, or once it dies having changed the password or the account. */
  function finish(s, i, how) {
    const p = s.procs[i];
    const program = programs[i];
    if (how !== "ok") Object.assign(p, { ins: {}, del: [], user: null, locks: [], tx: false });
    if (how === "ok") {
      for (const id of p.proofs.filter((id) => kinds[row(id)].once)) {
        if (s.spent.includes(id)) s.bad.push({ rule: "used-twice", what: id });
        else s.spent.push(id);
      }
    }
    const shuts = program.steps.some((step) => step.op === "disable-user" || step.op === "delete-user");
    if (shuts && how === "ok") s.banned = true;
    if (program.ends.length && (how === "ok" || p.wrote)) {
      const kept = p.proofs.filter((id) => program.keeps.includes(row(id)));
      const own = (id) => id.endsWith(`#${i + 1}`);
      const ended = p.before.filter((id) => program.ends.includes(row(id)) && !kept.includes(id) && !own(id));
      for (const id of Object.keys(s.db)) if (own(id) || kept.includes(id)) s.db[id] = s.db[id].filter((b) => !ended.includes(b) || s.ended.includes(`${b}>${row(id)}`)); // unless another request ended b first
      s.ended = [...new Set([...s.ended, ...ended.flatMap((id) => program.ends.map((kind) => `${id}>${kind}`))])].sort();
      if (shuts) s.off = [...new Set([...s.off, ...program.ends])].sort();
    }
    Object.assign(p, { end: how, proofs: [], before: null, scan: null });
  }

  function check(s) {
    if (s.banned && s.user === "on") s.bad.push({ rule: "ban-undone", what: "" });
    for (const [id, basis] of Object.entries(s.db)) {
      if (!works(s, s.db, id)) continue;
      const cause = basis.find((b) => s.ended.includes(`${b}>${row(id)}`));
      if (s.off.includes(row(id))) s.bad.push({ rule: "alive-after-disable", what: id });
      else if (s.ended.includes(`${id}>${row(id)}`)) s.bad.push({ rule: "survives", what: id });
      else if (cause) s.bad.push({ rule: "opened-late", what: id, cause });
    }
    const waits = s.procs.map((p, i) => (p.scan?.wait ? blockers(s, i, ...p.scan.wait) : []));
    const reaches = (from, to, path = []) => waits[from].some((j) => j === to || (!path.includes(j) && reaches(j, to, [...path, j])));
    if (waits.some((_, i) => reaches(i, i))) s.bad.push({ rule: "deadlock", what: "" });
  }

  /** The statement has its locks. Apply it, commit it when no transaction is open, go to the next. */
  function apply(s, i, step, { insert, restore = [], remove = [], user, proof } = {}) {
    const p = s.procs[i];
    // What an ORM keeps of the row it loaded, to write it back later.
    if (!p.loaded && programs[i].steps.some((t) => t.op === "write-back") && LOOKS.includes(step.op) && (!step.kind || kinds[step.kind].on === "user")) {
      p.loaded = Object.keys(visible(s, p)).filter((id) => kinds[row(id)].on === "user");
    }
    const kv = step.kind && kinds[step.kind].kv;
    const target = kv ? { ins: s.db, del: null } : p;
    if (insert) {
      const basis = [...p.proofs].sort();
      const other = kinds[step.kind].tied_to;
      const carried = other && (p.proofs.find((id) => row(id) === other) ?? ofKind(visible(s, p), other)[0]);
      if (carried) s.ties[insert] = carried;
      target.ins[insert] = basis;
      if (kv && !s.seen.includes(insert)) s.seen.push(insert);
    }
    for (const id of restore) p.del = p.del.filter((gone) => gone !== id), p.ins[id] = s.db[id] ?? [];
    for (const id of remove) kv ? delete s.db[id] : p.del.push(id);
    if (proof && !p.proofs.includes(proof)) p.proofs.push(proof);
    if (user) p.user = user;
    const decisive = ["replace", "disable-user", "delete-user"].includes(step.op);
    if (decisive) p.big = true;
    p.scan = null;
    if (step.op === "begin") p.tx = true;
    else if (step.op === "commit" || !p.tx) {
      p.wrote ||= Boolean(p.big);
      publish(s, p);
    }
    p.pc++;
    if (p.pc === programs[i].steps.length) finish(s, i, "ok");
  }

  function* next(s, i) {
    const p = s.procs[i];
    if (p.end) return;
    const step = programs[i].steps[p.pc];
    const fork = (change) => {
      const copy = structuredClone(s);
      copy.bad = [];
      if (!copy.procs[i].before) copy.procs[i].before = [...copy.seen];
      const note = change(copy, copy.procs[i]);
      check(copy);
      return [copy, note];
    };
    const refuse = (why) => fork((c) => (finish(c, i, "refused"), `${step.text}: ${why}, refused`));
    // Dying matters only when something is already committed; otherwise it is a plain rollback.
    if (crashes && p.wrote) yield fork((c) => (finish(c, i, "died"), DIES));

    const rows = visible(s, p);
    const user = userSeen(s, p);
    const proof = step.kind && p.proofs.find((id) => row(id) === step.kind);
    const done = (extra) => (c) => (apply(c, i, step, extra), step.text);

    switch (step.op) {
      case "begin": case "commit": return yield fork(done());
      case "check-user": return yield user === "on" ? fork(done()) : refuse("the account is off");
      case "read": {
        const found = ofKind(rows, step.kind).filter((id) => works(s, rows, id));
        if (!found.length) return yield refuse("not found");
        for (const id of found) yield fork((c) => (apply(c, i, step, { proof: id }), found.length > 1 ? `${step.text} (${label(id)})` : step.text));
        return;
      }
      case "check":
        if (!step.mode) return yield rows[proof] && works(s, rows, proof) ? fork(done()) : refuse("no longer there");
    }

    // The rest take row locks: find the rows in a snapshot, then lock them one at a time.
    const kv = step.kind && kinds[step.kind].kv;
    let scan = p.scan;
    if (!scan) {
      if (step.op === "use" && !proof) {
        const found = ofKind(rows, step.kind).filter((id) => works(s, rows, id));
        if (!found.length) return yield refuse("not found");
        for (const id of found) yield* lockStep(id);
        return;
      }
      scan = { todo: targets(proof), held: [], wait: null };
    }
    yield* locking(scan, proof);

    function targets(own) {
      switch (step.op) {
        case "lock-user": case "disable-user": case "write-back": return [["user", step.mode ?? "NKU"]];
        case "delete-user": return [["user", "U"]];
        case "insert": return kv ? [] : [["user", "KS"]];
        case "use": return kv ? [] : [[slot(own), "U"]];
        case "check": return kv ? [] : [[slot(own), step.mode]];
        case "replace": return [[slot(`${step.kind}#0`), "NKU"]];
        case "delete-one": return kv || !rows[own] ? [] : [[slot(own), "U"]];
        case "delete": return kv ? [] : [...new Set(ofKind(rows, step.kind).filter((id) => !(step.other && p.proofs.includes(id))).map(slot))].map((t) => [t, "U"]);
      }
    }
    function* lockStep(id) {
      yield* locking({ todo: targets(id), held: [], wait: null, pick: id }, id);
    }
    function* locking(scan, own) {
      const id = scan.pick ?? own;
      if (!scan.todo.length) return yield finishStatement(scan, id, []);
      for (const target of scan.wait ? [scan.wait] : scan.todo) {
        const blocked = blockers(s, i, ...target).length > 0;
        if (blocked) {
          if (!scan.wait) yield fork((c, q) => (q.scan = { ...scan, wait: target }, `${step.text}: waits`));
          continue;
        }
        const todo = scan.todo.filter((t) => t[0] !== target[0]);
        const held = [...scan.held, target[0]];
        if (!todo.length) yield finishStatement({ ...scan, held }, id, [target]);
        else yield fork((c, q) => (lock(q, [target]), (q.scan = { ...scan, todo, held, wait: null }), null));
      }
    }
    function finishStatement(scan, id, locks) {
      const now = kv ? s.db : rows;
      const mine = `${step.kind}#${i + 1}`;
      const act = (extra) => fork((c, q) => (lock(q, locks), apply(c, i, step, { proof: scan.pick, ...extra }), step.text));
      switch (step.op) {
        case "lock-user": return user === "gone" ? refuse("no such user") : act();
        case "disable-user": return user === "gone" ? refuse("no such user") : act({ user: "off" });
        case "delete-user": return act({ user: "gone", remove: Object.keys(now).filter((r) => !kinds[row(r)].kv) });
        case "insert": return user === "gone" && !kv ? refuse("no such user") : act({ insert: mine });
        case "use": return now[id] ? act({ remove: [id] }) : refuse("already gone");
        case "check": return now[id] && works(s, now, id) ? act() : refuse("no longer there");
        case "delete-one": return act({ remove: now[id] ? [id] : [] });
        case "replace":
          if (user === "gone") return refuse("no such user");
          if (step.cas && !now[id]) return refuse("it changed meanwhile");
          return act({ insert: mine, remove: ofKind(now, step.kind) });
        case "write-back": {
          if (user === "gone" && !step.upsert) return act(); // the UPDATE matches no row, and few look at that
          // Its own changes are in the object it saves. Everything else in it is as old as the read.
          const own = programs[i].steps.slice(0, p.pc).filter((t) => t.op === "replace").map((t) => t.kind);
          const restore = p.loaded.filter((r) => !own.includes(row(r)));
          const stale = Object.keys(now).filter((r) => kinds[row(r)].on === "user" && !own.includes(row(r)) && !restore.includes(r));
          return act({ user: "on", restore, remove: stale });
        }
        case "delete":
          // Rows that appeared after the statement began are not deleted.
          return act({ remove: kv ? ofKind(now, step.kind).filter((r) => !(step.other && p.proofs.includes(r)))
            : ofKind(now, step.kind).filter((r) => scan.held.includes(slot(r)) && !(step.other && p.proofs.includes(r))) });
      }
    }
  }

  const label = (id) => {
    const n = Number(id.slice(id.indexOf("#") + 1));
    return n ? `the ${row(id)} from ${title(n - 1)}` : `the ${row(id)} there at the start`;
  };
  const title = (i) => (names.filter((n) => n === names[i]).length > 1 ? `${names[i]} (${names.slice(0, i + 1).filter((n) => n === names[i]).length})` : names[i]);

  const keyOf = (state) => JSON.stringify({ ...state, bad: null, seen: [...state.seen].sort() });
  const seen = new Map([[keyOf(start), null]]);
  let queue = [start];
  const found = new Map();
  const finished = new Set();
  let cut = false;
  while (queue.length && !cut) {
    const following = [];
    for (const state of queue) {
      const from = keyOf(state);
      state.procs.forEach((p, i) => p.end === "ok" && finished.add(i));
      for (let i = 0; i < names.length; i++) {
        for (const [after, note] of next(state, i)) {
          const key = keyOf(after);
          if (seen.has(key)) continue;
          seen.set(key, { from, line: note && { request: title(i), step: note, at: programs[i].steps[state.procs[i].pc].at } });
          following.push(after);
          for (const { rule, what, cause } of after.bad) {
            const id = `${rule} ${what && row(what)}`;
            // An order that needs no crash says more than a shorter one that does.
            const died = after.procs.some((q) => q.end === "died");
            if (found.has(id) && (died || !found.get(id).died)) continue;
            const trace = [];
            for (let k = key; seen.get(k); k = seen.get(k).from) if (seen.get(k).line) trace.unshift(seen.get(k).line);
            found.set(id, { requests: names, rule, kind: what && row(what), text: explain(rule, what, cause), died, trace });
          }
        }
      }
      if (seen.size > MAX_STATES) { cut = true; break; }
    }
    queue = following;
  }
  function explain(rule, what, cause) {
    if (rule === "survives") return `${label(what)} is still valid after a request that should have ended it`;
    if (rule === "opened-late") return `${label(what)} is valid, but it rests on ${label(cause)}, which has since been ended`;
    if (rule === "alive-after-disable") return `${label(what)} is valid although the account is off`;
    if (rule === "ban-undone") return "the account works again although a request that disabled or deleted it has answered";
    if (rule === "used-twice") return `two requests both succeeded with ${label(what)}`;
    return "the requests wait for each other; the database fails one of them";
  }
  return { problems: [...found.values()], states: seen.size, cut, neverOk: names.filter((_, i) => !finished.has(i)) };
}

/**
 * Trying orders covers a few requests at a time. For requests that follow one locking rule there is a proof for any
 * number of them (formal/Revocation.lean in the auth-spec repository). This applies that rule to the map and returns
 * the kinds the proof covers, and for every other kind the first step that breaks the rule.
 */
export function provenKinds({ kinds, requests }) {
  const all = Object.values(requests);
  const ended = [...new Set(all.flatMap((r) => r.ends))];
  const tied = (a, b) => all.some((r) => r.ends.includes(a) && r.ends.includes(b));
  const why = {};
  const drop = (names, reason) => { for (const k of names) if (ended.includes(k)) why[k] ??= reason; };
  drop(ended.filter((k) => kinds[k].tied_to), "refused on use, not deleted, and the proof is about deleting");
  drop(ended.filter((k) => kinds[k].kv), "kept outside the database, where the row lock does not reach");
  const covered = () => ended.filter((k) => !why[k]);
  for (let before = -1; before !== Object.keys(why).length;) {
    before = Object.keys(why).length;
    for (const request of all) {
      const broken = followsRule(request, covered(), tied, standIns({ requests }, covered()));
      if (broken) drop(broken.kinds, `${request.name}: ${broken.reason}`);
    }
  }
  return { kinds: covered(), why };
}

/**
 * Pairs [k, g]: some request stores a k under the lock on the g it rests on, without the lock on the user row, and that
 * is as good, because every request that ends all k ends all g too, and deletes every g before it deletes the k.
 */
export function standIns({ requests }, covered) {
  const all = Object.values(requests);
  const first = (request, kind) => request.steps.findIndex((s) => ["delete", "replace"].includes(s.op) && s.kind === kind);
  const pairs = all.filter((r) => !r.steps.some((s) => s.op === "lock-user")).flatMap((r) =>
    r.steps.flatMap(({ op, kind: k }, i) => (op !== "insert" && op !== "replace" ? []
      : r.steps.slice(0, i).filter(locksRow).map(({ kind: g }) => [k, g]))));
  return pairs.filter(([k, g], i) => covered.includes(k) && covered.includes(g) && i === pairs.findIndex((p) => p[0] === k && p[1] === g)
    && all.every((r) => !r.ends.includes(k) || (r.ends.includes(g) && !r.keeps.includes(g) && first(r, g) < first(r, k))));
}

/** The step finds a row and keeps others from deleting it. "for key share" does not, when a row is ended by an UPDATE. */
const locksRow = ({ op, mode }) => op === "use" || (op === "check" && Boolean(mode) && mode !== "KS");

/**
 * The rule, step by step. Returns the first step that breaks it for one of the `covered` kinds. It may be stricter than
 * the proof, never laxer. "delete one" plays no part: whatever it does, it opens nothing and does not end a whole kind.
 * `pairs` are the stand-ins for the lock on the user row, see above.
 */
export function followsRule(request, covered, tied, pairs = []) {
  const ends = request.ends.filter((k) => covered.includes(k));
  const disables = request.steps.some((s) => s.op === "disable-user");
  const seen = new Set(); // read so far
  // held: for each kind of which it holds the row it rests on, the kinds it has looked at again since.
  let lock = null, open = false, sure, held, made, deleted, active, disabled, done = false;
  const reset = () => { lock = null; sure = new Set(); held = new Map(); made = new Set(); deleted = new Set(); active = disabled = false; };
  const standsIn = (kind) => pairs.filter(([k]) => k === kind).map(([, g]) => g);
  const broken = (kinds, reason) => ({ kinds, reason });
  reset();
  if (disables && ends.some((k) => request.keeps.includes(k))) return broken(ends, "disables the account but keeps something open");
  for (const step of request.steps) {
    const { op, kind } = step;
    if (done) return broken(ends, `"${step.text}" comes after the transaction that ends access`);
    if (op === "write-back") return broken(covered, `"${step.text}" also saves what it did not mean to change`);
    if (op === "delete-user") return broken(covered, "the proof does not know \"delete user\"");
    if (op === "read" && seen.has(kind)) return broken(covered, `reads ${kind} twice, and "check ${kind}" does not say which of the two it looks at`);
    // Dying after this step, the request has changed the password without ending the rest.
    if (op === "replace" && !open && ends.length) return broken(ends, `"${step.text}" commits before the transaction that ends access`);
    if (op === "begin") open = true;
    if (op === "lock-user" && open) {
      if (step.mode === "KS") return broken(covered, "\"for key share\" keeps nobody out");
      lock = step.mode !== "S" || lock === "alone" ? "alone" : "shared";
    }
    if (op === "check-user") active = Boolean(lock);
    if (op === "disable-user") {
      if (lock !== "alone") return broken(covered, "disables the account without locking the user row first");
      active = false;
      disabled = true;
    }
    if (open && locksRow(step) && (op === "use" || seen.has(kind)) && !made.has(kind) && !held.has(kind)) held.set(kind, new Set());
    if (op === "check" || op === "use" || (op === "read" && !seen.has(kind)) || step.cas) {
      if (lock) sure.add(kind);
      for (const looked of held.values()) looked.add(kind);
    }
    if (op === "read" || op === "use") seen.add(kind);
    if (lock === "alone" && (op === "replace" || (op === "delete" && (!step.other || request.keeps.includes(kind))))
      && standsIn(kind).every((g) => deleted.has(g) && !request.keeps.includes(g))) deleted.add(kind);
    if ((op === "insert" || op === "replace") && covered.includes(kind)) {
      const basis = [...seen].filter((b) => tied(b, kind));
      const lost = basis.find((b) => !covered.includes(b));
      if (lost) return broken([kind], `"${step.text}" rests on ${lost}, which is not covered`);
      if (disables && ends.includes(kind)) return broken([kind], `"${step.text}" in the request that disables the account`);
      const rows = standsIn(kind).filter((g) => held.has(g));
      if (!rows.some((g) => basis.every((b) => held.get(g).has(b)))) {
        const unsure = basis.find((b) => !(lock ? sure : held.get(rows[0]))?.has(b));
        if (!lock && !rows.length) return broken([kind], `"${step.text}" without holding the lock on the user row${held.size
          ? `, and not every request that ends ${kind} ends every ${[...held.keys()][0]} first` : ""}`);
        if (unsure) return broken([kind], `"${step.text}" without looking at the ${unsure} again under the lock`);
        if (request.closes.includes(kind) && !active) return broken([kind], `"${step.text}" without "check user" under the lock`);
      }
    }
    if (op === "insert" || op === "replace") made.add(kind);
    if (op === "commit") {
      if (ends.length && lock !== "alone") return broken(ends, "ends access without locking the user row first");
      const left = ends.filter((k) => !deleted.has(k));
      if (left.length) return broken(left, `does not delete every ${left[0]} under the lock`);
      if (disables && ends.length && !disabled) return broken(ends, "disables the account in another transaction");
      done = ends.length > 0;
      open = false;
      reset();
    }
  }
  return ends.length && !done ? broken(ends, "ends access outside a transaction") : null;
}

export function checkMap(map, { requests = 2 } = {}) {
  const parsed = parseMap(map);
  const names = Object.keys(parsed.requests);
  const problems = [];
  const cut = [];
  let states = 0;
  const stuck = [];
  // What a smaller group shows only with a crash is still news when a larger one shows it without.
  const known = (names, p) => problems.some((q) => (p.died || !q.died) && q.rule === p.rule && q.kind === p.kind && q.requests.every((n) => names.includes(n)) && q.requests.length < names.length);
  const combos = (n, from = 0) => (n === 0 ? [[]] : names.slice(from).flatMap((name, k) => combos(n - 1, from + k).map((rest) => [name, ...rest])));
  for (let n = 1; n <= requests; n++) {
    for (const combo of combos(n)) {
      const result = explore(parsed, combo);
      states += result.states;
      if (result.cut) cut.push(combo);
      // A request that cannot succeed by itself was copied wrong, and would hide every race it takes part in.
      if (n === 1 && result.neverOk.length) stuck.push(`${combo[0]}: never succeeds, even alone; check its steps against the code`);
      problems.push(...result.problems.filter((p) => !known(combo, p)));
    }
    if (stuck.length) throw new MapError(stuck.join("\n"));
  }
  // A pair may have shown without a crash what one request alone shows only with one.
  const kept = problems.filter((p) => !p.died || !problems.some((q) => !q.died && q.rule === p.rule && q.kind === p.kind && p.requests.every((n) => q.requests.includes(n))));
  for (const p of kept) {
    const [only] = p.requests.map((n) => parsed.requests[n]);
    p.forgotten = p.rule === "survives" && !p.died && p.requests.length === 1 && !only.steps.some((s) => s.kind === p.kind && ["delete", "replace", "use", "delete-one"].includes(s.op));
  }
  const order = (p) => (p.forgotten ? 0 : p.died ? 2 : 1);
  return { problems: kept.sort((a, b) => order(a) - order(b)), states, cut, proven: provenKinds(parsed) };
}

function print({ problems, states, cut, proven }, requests) {
  // One line for each request that forgets something, and one entry for each missing transaction, not one per kind.
  const diesIn = (p) => p.trace.find((t) => t.step === DIES).request.replace(/ \(\d+\)$/, "");
  const groups = new Map();
  for (const p of problems) {
    const key = p.forgotten ? `forgets ${p.requests[0]}` : p.died ? `dies ${diesIn(p)}` : `order ${groups.size}`;
    groups.set(key, [...(groups.get(key) ?? []), p]);
  }
  [...groups.values()].forEach((group, i) => {
    const [p] = group;
    const kinds = [...new Set(group.map((q) => q.kind).filter(Boolean))].join(", ");
    if (p.forgotten) return console.log(`\n${i + 1}. ${p.requests[0]}, on its own\n   No step of it ends: ${kinds}.`);
    const where = p.requests.length === 1 ? `${p.requests[0]}, on its own` : p.requests.join(" + ");
    console.log(`\n${i + 1}. ${p.died ? `${diesIn(p)}, only if it dies between two commits` : where}\n   ${p.text[0].toUpperCase()}${p.text.slice(1)}.`);
    if (group.length > 1) console.log(`   The same gap leaves: ${kinds}. The shortest order for ${where}:`);
    const wide = Math.max(...p.trace.map((t) => t.request.length));
    for (const t of p.trace) console.log(`     ${t.request.padEnd(wide)}  ${t.step}${t.at ? `   ${t.at}` : ""}`);
  });
  console.log(`\n${problems.length ? `${groups.size} candidate problem(s)` : "Nothing found"} in ${states} states.`);
  if (problems.some((p) => p.requests.length === 1)) console.log("Start with the requests that go wrong on their own: correct them in a copy of the map, run it again, and see what is left.");
  if (problems.length) console.log("These are about the map. Reproduce each one against the running code before you report it.");
  if (!problems.length) {
    if (proven.kinds.length) console.log(`Proven for any number of requests at once: no ${proven.kinds.join(", ")} outlives what should end it.`);
    for (const [kind, reason] of Object.entries(proven.why)) console.log(`Tried with up to ${requests} at once, not proven: ${kind}. ${reason}`);
  }
  for (const combo of cut) console.log(`Cut short, not fully checked: ${combo.join(" + ")}`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(fs.realpathSync(process.argv[1])).href) {
  const args = process.argv.slice(2);
  const file = args.find((a, i) => !a.startsWith("--") && args[i - 1] !== "--requests");
  const requests = args.includes("--requests") ? Number(args[args.indexOf("--requests") + 1]) : 2;
  try {
    if (!file || !(requests >= 1 && requests <= 4)) throw new MapError("usage: check-flows.mjs <map.json> [--requests 2] [--json]");
    const result = checkMap(JSON.parse(fs.readFileSync(file, "utf8")), { requests });
    if (args.includes("--json")) console.log(JSON.stringify(result, null, 2));
    else print(result, requests);
    process.exitCode = result.cut.length ? 2 : result.problems.length ? 1 : 0;
  } catch (error) {
    if (!(error instanceof MapError || error instanceof SyntaxError || error.code === "ENOENT")) throw error;
    console.error(error.message);
    process.exitCode = 2;
  }
}
