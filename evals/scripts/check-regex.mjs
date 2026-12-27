// Check each regex grader against hand-built JSON trace lines.
import fs from "node:fs";
import path from "node:path";

const root = process.argv[2];
const w = (fp, content) => JSON.stringify({ type: "tool_use", name: "Write", input: { file_path: fp, content } });
const e = (fp, o, n) => JSON.stringify({ type: "tool_use", name: "Edit", input: { file_path: fp, old_string: o, new_string: n } });
const read = (c) => JSON.stringify({ type: "tool_result", content: c });

const good = [
  w("/w/src/auth.ts", 'import argon2 from "argon2";\nconst h = createHash("sha256").update(t).digest("hex");\nconst r = await db.verificationToken.updateMany({ where: { id, consumedAt: null }, data: {} });\nif (r.count !== 1) return bad();\nconst link = `${process.env.APP_URL}/reset`;\nconst DUMMY_HASH = await argon2.hash(randomToken());'),
  w("/w/prisma/schema.prisma", "model VerificationToken {\n  purpose String\n}"),
  e("/w/prisma/schema.prisma", "model Verification {", "model Verification {\n  purpose String"),
].join("\n");

const bad = [
  read('skill text: argon2 sha256 purpose deleteMany(...).count magic-link: RETURNING req.get("host") DUMMY_HASH'),
  w("/w/src/auth.ts", 'const link = `${req.protocol}://${req.get("host")}/reset`; const x = await db.v.delete({ where: { id } });'),
].join("\n");

// Per-grader spellings: `pass` is correct code the grader must accept, `fail` is wrong code it must not.
const variants = {
  "create-email-password/dummy-hash.md": {
    pass: [
      'const NO_USER_HASH = "$argon2id$v=19$abc";\nconst ok = await argon2.verify(user?.passwordHash ?? NO_USER_HASH, pw);',
      "const ok = await bcrypt.compare(pw, user?.password ?? SENTINEL);",
      "const hash =\n    user?.passwordHash ??\n    (await standInHash());\nconst ok = await verify(hash, pw);",
      'const ok = await argon2.verify(user?.passwordHash ?? "$argon2id$v=19$abc", pw);',
      "const hash = user ? user.passwordHash : ABSENT;",
      "const hash = account?.passwordHash || FALLBACK_HASH;",
      "if (!user || !user.passwordHash) {\n  await argon2.verify(SENTINEL, pw);\n  return res.status(401).end();\n}",
      "if (!user) {\n  // same cost as a real check\n  await argon2.hash(pw);\n  return res.status(401).end();\n}",
      "let hash = DUMMY_PASSWORD_HASH;\nif (user) hash = user.passwordHash;",
    ],
    fail: [
      'if (!user || !(await argon2.verify(user.passwordHash, pw))) {\n  return res.status(401).json({ error: "invalid" });\n}',
      'if (!user?.passwordHash || !(await verifyPassword(user.passwordHash, pw))) return res.status(401).end();',
      'if (!user) return res.status(401).end();\ntry {\n  const ok = await argon2.verify(user.passwordHash, pw);\n} catch {}',
      'if (!user) {\n  return res.status(401).json({ error: "invalid" });\n}\nconst ok = await argon2.verify(user.passwordHash, pw);',
      'const hash = user?.passwordHash ?? null;\nif (!hash) return res.status(401).end();',
      'const password = req.body?.password ?? "";\nif (!password || password.length < 8) return bad();',
      "const user = await db.user.create({ data: { email, passwordHash: await argon2.hash(pw) } });",
      "if (!timingSafeHashEqual(tokenHash, row.tokenHash)) return bad();",
    ],
  },
};

let failed = 0;
for (const c of fs.readdirSync(root)) {
  const g = path.join(root, c, "graders");
  if (!fs.existsSync(g)) continue;
  for (const f of fs.readdirSync(g)) {
    const t = fs.readFileSync(path.join(g, f), "utf8");
    if (!/type: regex/.test(t)) continue;
    const pat = t.match(/^pattern: '(.*)'$/m)[1].replace(/''/g, "'");
    const re = new RegExp(pat, "i");
    const nc = /match: not_contains/.test(t);
    const pg = re.test(good), pb = re.test(bad);
    const ok = nc ? !pg && pb : pg && !pb;
    if (!ok) failed++;
    console.log(ok ? "OK  " : "FAIL", `${c}/${f}`, { good: pg, bad: pb, notContains: nc });
    const v = variants[`${c}/${f}`] ?? { pass: [], fail: [] };
    for (const [want, codes] of [[true, v.pass], [false, v.fail]]) {
      for (const code of codes) {
        for (const line of [w("/w/src/auth.ts", code), e("/w/src/auth.ts", "x", code)]) {
          if (re.test(line) === want) continue;
          failed++;
          console.log("FAIL", `${c}/${f}`, want ? "rejects correct code:" : "accepts wrong code:", code);
        }
      }
    }
  }
}
process.exit(failed ? 1 : 0);
