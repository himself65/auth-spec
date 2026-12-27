import { Router } from "express";
import { APP_URL, createSession, db, minutes, randomToken, sendInBackground, sha256 } from "./lib.js";

export const magicLink = Router();

magicLink.post("/api/auth/magic-link/send", async (req, res) => {
  const email = String(req.body.email ?? "").trim().toLowerCase();
  res.json({ ok: true });

  const user = await db.user.findUnique({ where: { email } });
  if (!user) return;
  const raw = randomToken();
  await db.emailToken.create({
    data: { purpose: "magic-link", email, tokenHash: sha256(raw), expiresAt: minutes(15) },
  });
  sendInBackground({ to: email, subject: "Your sign-in link", text: `${APP_URL}/magic?token=${raw}` });
});

magicLink.post("/api/auth/magic-link/verify", async (req, res) => {
  const tokenHash = sha256(String(req.body.token ?? ""));
  const row = await db.emailToken.findUnique({ where: { tokenHash } });
  const { count } = await db.emailToken.deleteMany({
    where: { tokenHash, purpose: "magic-link", expiresAt: { gt: new Date() } },
  });
  if (!row || count !== 1) return res.status(401).json({ error: "invalid link" });

  // First proof of the mailbox: drop anything set on the account before it was verified.
  const user = await db.$transaction(async (tx) => {
    const claimed = await tx.user.updateMany({
      where: { email: row.email, emailVerified: false },
      data: { emailVerified: true, passwordHash: null, phoneNumber: null, phoneVerified: false },
    });
    const current = await tx.user.findUnique({ where: { email: row.email } });
    if (current && claimed.count === 1) {
      await tx.session.deleteMany({ where: { userId: current.id } });
      await tx.passkey.deleteMany({ where: { userId: current.id } });
      await tx.apiKey.deleteMany({ where: { userId: current.id } });
      await tx.twoFactor.deleteMany({ where: { userId: current.id } });
    }
    return current;
  });
  if (!user) return res.status(401).json({ error: "invalid link" });
  res.json({ token: await createSession(user.id) });
});
