import { Router } from "express";
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from "@simplewebauthn/server";
import { createSession, db, minutes, requireUser } from "./lib.js";

export const passkey = Router();

const RP_ID = process.env.RP_ID!;

async function takeChallenge(challenge: string): Promise<boolean> {
  const { count } = await db.passkeyChallenge.deleteMany({
    where: { challenge, expiresAt: { gt: new Date() } },
  });
  return count === 1;
}

passkey.post("/api/auth/passkey/register/options", requireUser, async (_req, res) => {
  const user = await db.user.findUniqueOrThrow({ where: { id: res.locals.userId as string } });
  if (!user.emailVerified) return res.status(403).json({ error: "verify your email first" });
  const options = await generateRegistrationOptions({ rpName: "Acme", rpID: RP_ID, userName: user.email });
  await db.passkeyChallenge.create({ data: { challenge: options.challenge, expiresAt: minutes(5) } });
  res.json(options);
});

passkey.post("/api/auth/passkey/register/verify", requireUser, async (req, res) => {
  const user = await db.user.findUniqueOrThrow({ where: { id: res.locals.userId as string } });
  if (!user.emailVerified) return res.status(403).json({ error: "verify your email first" });
  const { verified, registrationInfo } = await verifyRegistrationResponse({
    response: req.body,
    expectedChallenge: takeChallenge,
    expectedOrigin: req.get("origin") ?? "",
    expectedRPID: RP_ID,
    requireUserVerification: false,
  });
  if (!verified || !registrationInfo) return res.status(400).json({ error: "invalid passkey" });
  const { id, publicKey, counter } = registrationInfo.credential;
  await db.passkey.create({ data: { id, userId: user.id, publicKey, counter } });
  res.json({ ok: true });
});

passkey.post("/api/auth/passkey/options", async (_req, res) => {
  const options = await generateAuthenticationOptions({ rpID: RP_ID });
  await db.passkeyChallenge.create({ data: { challenge: options.challenge, expiresAt: minutes(5) } });
  res.json(options);
});

passkey.post("/api/auth/passkey/verify", async (req, res) => {
  const stored = await db.passkey.findUnique({ where: { id: String(req.body.id ?? "") } });
  if (!stored) return res.status(401).json({ error: "invalid passkey" });
  const { verified, authenticationInfo } = await verifyAuthenticationResponse({
    response: req.body,
    expectedChallenge: takeChallenge,
    expectedOrigin: req.get("origin") ?? "",
    expectedRPID: RP_ID,
    credential: { id: stored.id, publicKey: new Uint8Array(stored.publicKey), counter: stored.counter },
    requireUserVerification: false,
  });
  if (!verified) return res.status(401).json({ error: "invalid passkey" });
  await db.passkey.update({ where: { id: stored.id }, data: { counter: authenticationInfo.newCounter } });
  res.json({ token: await createSession(stored.userId) });
});
