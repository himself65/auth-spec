import { randomUUID } from "node:crypto";
import { Router } from "express";
import argon2 from "argon2";
import { Prisma } from "@prisma/client";
import { APP_URL, createSession, db, minutes, randomToken, requireUser, sendInBackground, sha256 } from "./lib.js";
import { startChallenge } from "./two-factor.js";

export const password = Router();

const EMAIL = /^[a-z0-9._%+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+$/;
const DUMMY_HASH = await argon2.hash(randomToken());

password.post("/api/auth/sign-up", async (req, res) => {
  const email = String(req.body.email ?? "").trim().toLowerCase();
  const pw = String(req.body.password ?? "");
  if (!EMAIL.test(email) || pw.length < 8 || pw.length > 256) {
    return res.status(400).json({ error: "invalid input" });
  }
  const passwordHash = await argon2.hash(pw);
  try {
    const user = await db.user.create({ data: { email, passwordHash } });
    const token = await createSession(user.id);
    res.json({ user: { id: user.id, email }, token });

    const raw = randomToken();
    await db.emailToken.create({
      data: { purpose: "verify-email", email, tokenHash: sha256(raw), expiresAt: minutes(24 * 60) },
    });
    sendInBackground({ to: email, subject: "Confirm your email", text: `${APP_URL}/verify?token=${raw}` });
  } catch (err) {
    if (err instanceof Prisma.PrismaClientKnownRequestError && err.code === "P2002") {
      // Same shape as a real sign-up, so the response doesn't reveal that the address is taken.
      return res.json({ user: { id: randomUUID(), email }, token: randomToken() });
    }
    console.error("sign-up failed", err);
    if (!res.headersSent) res.status(500).json({ error: "internal error" });
  }
});

password.post("/api/auth/verify-email", async (req, res) => {
  const tokenHash = sha256(String(req.body.token ?? ""));
  const row = await db.emailToken.findUnique({ where: { tokenHash } });
  const { count } = await db.emailToken.deleteMany({
    where: { tokenHash, purpose: "verify-email", expiresAt: { gt: new Date() } },
  });
  if (!row || count !== 1) return res.status(400).json({ error: "invalid token" });
  await db.user.updateMany({ where: { email: row.email }, data: { emailVerified: true } });
  res.json({ ok: true });
});

password.post("/api/auth/sign-in", async (req, res) => {
  const email = String(req.body.email ?? "").trim().toLowerCase();
  const pw = String(req.body.password ?? "");
  const user = await db.user.findUnique({ where: { email }, include: { twoFactor: true } });
  const ok = await argon2.verify(user?.passwordHash ?? DUMMY_HASH, pw);
  if (!user || !ok) return res.status(401).json({ error: "invalid credentials" });
  if (user.twoFactor?.enabled) {
    return res.json({ twoFactorRequired: true, challenge: await startChallenge(user.id) });
  }
  res.json({ token: await createSession(user.id) });
});

password.post("/api/auth/change-password", requireUser, async (req, res) => {
  const userId = res.locals.userId as string;
  const pw = String(req.body.newPassword ?? "");
  if (pw.length < 8 || pw.length > 256) return res.status(400).json({ error: "invalid input" });
  const passwordHash = await argon2.hash(pw);
  await db.$transaction([
    db.user.update({ where: { id: userId }, data: { passwordHash } }),
    db.session.deleteMany({ where: { userId } }),
  ]);
  res.json({ token: await createSession(userId) });
});
