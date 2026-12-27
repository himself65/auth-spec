import { Router } from "express";
import { db, randomToken, requireUser, sha256 } from "./lib.js";

export const apiKeys = Router();

apiKeys.get("/api/keys", requireUser, async (_req, res) => {
  const keys = await db.apiKey.findMany({
    where: { userId: res.locals.userId as string },
    select: { id: true, name: true, createdAt: true },
  });
  res.json({ keys });
});

apiKeys.post("/api/keys", requireUser, async (req, res) => {
  const raw = `acme_${randomToken()}`;
  const key = await db.apiKey.create({
    data: {
      userId: res.locals.userId as string,
      name: String(req.body.name ?? "").slice(0, 64),
      keyHash: sha256(raw),
    },
  });
  res.status(201).json({ id: key.id, key: raw });
});

apiKeys.delete("/api/keys/:id", requireUser, async (req, res) => {
  const { count } = await db.apiKey.deleteMany({
    where: { id: String(req.params.id), userId: res.locals.userId as string },
  });
  res.status(count === 1 ? 200 : 404).json({ ok: count === 1 });
});
