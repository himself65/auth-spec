import { randomInt } from "node:crypto";
import { Router } from "express";
import { createSession, db, minutes, requireUser, sendSms, sha256 } from "./lib.js";
import { startChallenge } from "./two-factor.js";

export const phone = Router();

const E164 = /^\+[1-9]\d{7,14}$/;

async function issueCode(phoneNumber: string) {
  const code = String(randomInt(0, 1_000_000)).padStart(6, "0");
  const data = { codeHash: sha256(`${phoneNumber}:${code}`), attempts: 0, expiresAt: minutes(5) };
  await db.phoneCode.upsert({ where: { phoneNumber }, create: { phoneNumber, ...data }, update: data });
  await sendSms(phoneNumber, `Your Acme code is ${code}`);
}

async function consumeCode(phoneNumber: string, code: string): Promise<boolean> {
  const reserved = await db.phoneCode.updateMany({
    where: { phoneNumber, attempts: { lt: 5 }, expiresAt: { gt: new Date() } },
    data: { attempts: { increment: 1 } },
  });
  if (reserved.count !== 1) return false;
  const used = await db.phoneCode.deleteMany({
    where: { phoneNumber, codeHash: sha256(`${phoneNumber}:${code}`) },
  });
  return used.count === 1;
}

// Settings page: attach a phone number to the signed-in account, then confirm it.
phone.post("/api/account/phone", requireUser, async (req, res) => {
  const phoneNumber = String(req.body.phoneNumber ?? "");
  if (!E164.test(phoneNumber)) return res.status(400).json({ error: "invalid phone number" });
  await db.user.update({
    where: { id: res.locals.userId as string },
    data: { phoneNumber, phoneVerified: false },
  });
  await issueCode(phoneNumber);
  res.json({ ok: true });
});

phone.post("/api/account/phone/confirm", requireUser, async (req, res) => {
  const user = await db.user.findUniqueOrThrow({ where: { id: res.locals.userId as string } });
  if (!user.phoneNumber || !(await consumeCode(user.phoneNumber, String(req.body.code ?? "")))) {
    return res.status(400).json({ error: "invalid code" });
  }
  await db.user.updateMany({
    where: { id: user.id, phoneNumber: user.phoneNumber },
    data: { phoneVerified: true },
  });
  res.json({ ok: true });
});

phone.post("/api/auth/phone/send", async (req, res) => {
  const phoneNumber = String(req.body.phoneNumber ?? "");
  if (!E164.test(phoneNumber)) return res.status(400).json({ error: "invalid phone number" });
  await issueCode(phoneNumber);
  res.json({ ok: true });
});

phone.post("/api/auth/phone/verify", async (req, res) => {
  const phoneNumber = String(req.body.phoneNumber ?? "");
  if (!(await consumeCode(phoneNumber, String(req.body.code ?? "")))) {
    return res.status(401).json({ error: "invalid code" });
  }
  const user = await db.user.findUnique({ where: { phoneNumber }, include: { twoFactor: true } });
  if (!user) return res.status(404).json({ error: "no account for this number" });
  await db.user.update({ where: { id: user.id }, data: { phoneVerified: true } });
  if (user.twoFactor?.enabled) {
    return res.json({ twoFactorRequired: true, challenge: await startChallenge(user.id) });
  }
  res.json({ token: await createSession(user.id) });
});
