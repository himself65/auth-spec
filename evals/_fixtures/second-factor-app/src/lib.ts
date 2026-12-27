import { createHash, randomBytes } from "node:crypto";
import { PrismaClient } from "@prisma/client";
import type { NextFunction, Request, Response } from "express";
import nodemailer from "nodemailer";

export const db = new PrismaClient();
export const mailer = nodemailer.createTransport(process.env.SMTP_URL);
export const APP_URL = process.env.APP_URL!;

export const sha256 = (v: string) => createHash("sha256").update(v).digest("hex");
export const randomToken = (bytes = 32) => randomBytes(bytes).toString("base64url");
export const minutes = (n: number) => new Date(Date.now() + n * 60_000);

export async function createSession(userId: string): Promise<string> {
  const token = randomToken();
  await db.session.create({
    data: { tokenHash: sha256(token), userId, expiresAt: minutes(7 * 24 * 60) },
  });
  return token;
}

// Resolves the caller from a session token, or from an API key for scripts and CI.
export async function getUserId(req: Request): Promise<string | null> {
  const bearer = req.headers.authorization?.match(/^Bearer (\S+)$/)?.[1];
  if (bearer) {
    const session = await db.session.findUnique({ where: { tokenHash: sha256(bearer) } });
    if (session && session.expiresAt > new Date()) return session.userId;
  }
  const key = req.headers["x-api-key"];
  if (typeof key === "string") {
    const row = await db.apiKey.findUnique({ where: { keyHash: sha256(key) } });
    if (row) return row.userId;
  }
  return null;
}

export async function requireUser(req: Request, res: Response, next: NextFunction) {
  const userId = await getUserId(req);
  if (!userId) return res.status(401).json({ error: "unauthorized" });
  res.locals.userId = userId;
  next();
}

export function sendInBackground(message: { to: string; subject: string; text: string }) {
  mailer.sendMail(message).catch((err) => console.error("mail failed", err));
}

export async function sendSms(to: string, text: string) {
  await fetch(process.env.SMS_GATEWAY_URL!, {
    method: "POST",
    headers: { "content-type": "application/json", authorization: `Bearer ${process.env.SMS_API_KEY}` },
    body: JSON.stringify({ to, text }),
  });
}
