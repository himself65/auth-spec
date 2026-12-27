import { newToken, pool, sha256 } from "./db.js";

const COOKIE = "__Host-session";

export async function startSession(res, userId, db = pool) {
  const token = newToken();
  await db.query("insert into sessions (user_id, token_hash) values ($1, $2)", [userId, sha256(token)]);
  res.cookie(COOKIE, token, { httpOnly: true, secure: true, sameSite: "lax", path: "/" });
}

/** The signed-in user, read from the database on every request. */
export async function requireUser(req, res, next) {
  const token = req.headers.cookie?.match(/(?:^|; )__Host-session=([^;]+)/)?.[1];
  const { rows } = await pool.query(
    `select u.id, u.email, u.password_hash, s.id as session_id
       from sessions s join users u on u.id = s.user_id
      where s.token_hash = $1 and s.expires_at > now() and not u.disabled`,
    [sha256(token ?? "")],
  );
  if (!rows[0]) return res.status(401).json({ error: "signed_out" });
  req.user = rows[0];
  next();
}
