import express from "express";
import { hashPassword, newToken, pool, sha256, transaction, verifyPassword } from "./db.js";
import { sendLink } from "./mail.js";
import { requireUser, startSession } from "./sessions.js";

const app = express();
app.use(express.json());

app.post("/sign-in", async (req, res) => {
  const { rows } = await pool.query("select id, password_hash, disabled from users where email = $1", [String(req.body.email)]);
  const user = rows[0];
  const correct = await verifyPassword(String(req.body.password), user?.password_hash);
  if (!correct || user.disabled) return res.status(401).json({ error: "invalid_credentials" });
  await startSession(res, user.id);
  res.json({ ok: true });
});

// "Remember this device": signs in without the password for 60 days.
app.post("/devices", requireUser, async (req, res) => {
  const token = newToken();
  await transaction(async (tx) => {
    await tx.query("select 1 from users where id = $1 for update", [req.user.id]);
    const { rowCount } = await tx.query("select 1 from sessions where id = $1", [req.user.session_id]);
    if (rowCount) await tx.query("insert into remembered_devices (user_id, token_hash) values ($1, $2)", [req.user.id, sha256(token)]);
  });
  res.json({ device: token });
});

app.post("/sign-in/device", async (req, res) => {
  const { rows } = await pool.query(
    `select d.id, d.user_id from remembered_devices d join users u on u.id = d.user_id
      where d.token_hash = $1 and d.expires_at > now() and not u.disabled`,
    [sha256(String(req.body.device))],
  );
  if (!rows[0]) return res.status(401).json({ error: "unknown_device" });
  const started = await transaction(async (tx) => {
    await tx.query("select 1 from users where id = $1 for update", [rows[0].user_id]);
    const { rowCount } = await tx.query("select 1 from remembered_devices where id = $1", [rows[0].id]);
    if (rowCount) await startSession(res, rows[0].user_id, tx);
    return rowCount > 0;
  });
  if (!started) return res.status(401).json({ error: "unknown_device" });
  res.json({ ok: true });
});

app.post("/links", async (req, res) => {
  const purpose = req.body.purpose === "reset" ? "reset" : "sign-in";
  const { rows } = await pool.query("select id from users where email = $1 and not disabled", [String(req.body.email)]);
  const token = newToken();
  if (rows[0]) {
    await pool.query("insert into email_links (user_id, purpose, token_hash) values ($1, $2, $3)", [rows[0].id, purpose, sha256(token)]);
    sendLink(String(req.body.email), purpose, token);
  }
  res.json({ ok: true });
});

// A sign-in link works once.
app.post("/sign-in/link", async (req, res) => {
  const { rows } = await pool.query(
    "select id, user_id from email_links where token_hash = $1 and purpose = 'sign-in' and used_at is null and expires_at > now()",
    [sha256(String(req.body.token))],
  );
  if (!rows[0]) return res.status(401).json({ error: "invalid_link" });
  await transaction(async (tx) => {
    await tx.query("select 1 from users where id = $1 for update", [rows[0].user_id]);
    await tx.query("update email_links set used_at = now() where id = $1", [rows[0].id]);
    await startSession(res, rows[0].user_id, tx);
  });
  res.json({ ok: true });
});

app.post("/reset", async (req, res) => {
  const passwordHash = await hashPassword(String(req.body.password));
  const done = await transaction(async (tx) => {
    const { rows } = await tx.query(
      `update email_links set used_at = now()
        where token_hash = $1 and purpose = 'reset' and used_at is null and expires_at > now() returning user_id`,
      [sha256(String(req.body.token))],
    );
    if (!rows[0]) return false;
    await tx.query("update users set password_hash = $2 where id = $1", [rows[0].user_id, passwordHash]);
    await tx.query("delete from sessions where user_id = $1", [rows[0].user_id]);
    await tx.query("delete from email_links where user_id = $1", [rows[0].user_id]);
    return true;
  });
  if (!done) return res.status(400).json({ error: "invalid_link" });
  res.json({ ok: true });
});

app.post("/admin/disable", async (req, res) => {
  if (req.headers["x-admin-key"] !== process.env.ADMIN_KEY || !process.env.ADMIN_KEY) return res.status(403).end();
  await transaction(async (tx) => {
    await tx.query("update users set disabled = true where id = $1", [req.body.userId]);
    await tx.query("delete from sessions where user_id = $1", [req.body.userId]);
  });
  res.json({ ok: true });
});

app.get("/me", requireUser, (req, res) => res.json({ id: req.user.id, email: req.user.email }));

app.listen(Number(process.env.PORT ?? 3000), "127.0.0.1");
