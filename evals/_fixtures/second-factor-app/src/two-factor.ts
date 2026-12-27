import { Router } from "express";
import { authenticator } from "otplib";
import { createSession, db, minutes, randomToken, requireUser, sha256 } from "./lib.js";

export const twoFactor = Router();

const MAX_ATTEMPTS = 5;

export async function startChallenge(userId: string): Promise<string> {
  const raw = randomToken();
  await db.twoFactorChallenge.create({
    data: { tokenHash: sha256(raw), userId, expiresAt: minutes(5) },
  });
  return raw;
}

twoFactor.post("/api/auth/two-factor/enable", requireUser, async (_req, res) => {
  const userId = res.locals.userId as string;
  const existing = await db.twoFactor.findUnique({ where: { userId } });
  if (existing?.enabled) return res.status(409).json({ error: "already enabled" });
  const secret = authenticator.generateSecret(20);
  await db.twoFactor.upsert({ where: { userId }, create: { userId, secret }, update: { secret } });
  res.json({ secret });
});

twoFactor.post("/api/auth/two-factor/confirm", requireUser, async (req, res) => {
  const userId = res.locals.userId as string;
  const tf = await db.twoFactor.findUnique({ where: { userId } });
  if (!tf || tf.enabled || !authenticator.check(String(req.body.code ?? ""), tf.secret)) {
    return res.status(400).json({ error: "invalid code" });
  }
  await db.twoFactor.update({ where: { userId }, data: { enabled: true } });
  res.json({ ok: true });
});

// Second step of sign-in. A challenge allows five wrong codes, then it is dead.
twoFactor.post("/api/auth/two-factor/challenge", async (req, res) => {
  const tokenHash = sha256(String(req.body.challenge ?? ""));
  const code = String(req.body.code ?? "");
  const challenge = await db.twoFactorChallenge.findUnique({
    where: { tokenHash },
    include: { user: { include: { twoFactor: true } } },
  });
  if (!challenge || challenge.expiresAt < new Date() || challenge.attempts >= MAX_ATTEMPTS) {
    return res.status(401).json({ error: "sign in again" });
  }
  const tf = challenge.user.twoFactor;
  if (!tf?.enabled || !authenticator.check(code, tf.secret)) {
    await db.twoFactorChallenge.update({
      where: { id: challenge.id },
      data: { attempts: challenge.attempts + 1 },
    });
    return res.status(401).json({ error: "invalid code" });
  }
  const { count } = await db.twoFactorChallenge.deleteMany({ where: { id: challenge.id } });
  if (count !== 1) return res.status(401).json({ error: "sign in again" });
  res.json({ token: await createSession(challenge.userId) });
});
