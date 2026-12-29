// A small app where an account opens by itself: through an invitation, or with a free trial.
// before.mjs with its bugs fixed: every way to open an account goes through open().
import { createHash, randomBytes, randomInt } from "node:crypto";

const newToken = () => randomBytes(32).toString("base64url");
const sha256 = (text) => createHash("sha256").update(text).digest("hex");
const normalize = (email) => email.normalize("NFKC").trim().toLowerCase();

/** `db` has query(sql, values). `mail(to, code)` sends a code. Each route gets the body and the caller's token. */
export function createRoutes(db, mail) {
  const one = async (sql, values) => (await db.query(sql, values)).rows[0];

  const caller = (token) => one(
    "select u.* from users u join sessions s on s.user_id = u.id where s.token_hash = $1", [sha256(token)]);

  /**
   * The only place that opens an account. Suspended is a word about the person, so it holds for every account at
   * the address, in any letter case. "suspended_at is null" is checked again after a wait for the row, so a
   * suspension of this account at the same moment is not undone.
   */
  const open = (user) => one(
    `update users set access = 'member' where id = $1 and suspended_at is null
       and not exists (select 1 from users u where lower(u.email) = lower(users.email) and u.suspended_at is not null)
     returning id`, [user.id]);

  return {
    "/send-code": async ({ email }) => {
      const code = String(randomInt(1_000_000)).padStart(6, "0");
      await db.query(
        "insert into codes (email, code) values ($1, $2) on conflict (email) do update set code = excluded.code",
        [normalize(email), code]);
      mail(normalize(email), code);
      return { status: 200 };
    },

    // The code proves the address. The first sign-in makes the account.
    "/sign-in": async ({ email, code }) => {
      const address = normalize(email);
      if (!(await one("delete from codes where email = $1 and code = $2 returning email", [address, code]))) return { status: 401 };
      const user = (await one("select * from users where email = $1", [address]))
        ?? (await one("insert into users (email) values ($1) returning *", [address]));
      if (await one("select 1 from invitations where email = $1", [address]) && (await open(user))) {
        await db.query("delete from invitations where email = $1", [address]);
      }
      const token = newToken();
      await db.query("insert into sessions (token_hash, user_id) values ($1, $2)", [sha256(token), user.id]);
      return { status: 200, token };
    },

    "/start-trial": async (_, token) => {
      const user = await caller(token);
      if (!user) return { status: 401 };
      return { status: (await open(user)) ? 200 : 403 };
    },

    "/read": async (_, token) => {
      const user = await caller(token);
      if (!user) return { status: 401 };
      return user.access === "member" ? { status: 200 } : { status: 403 };
    },

    // The three below are for staff. How the app knows them is left out here.
    "/staff/invite": async ({ email }) => {
      await db.query("insert into invitations (email) values ($1) on conflict do nothing", [normalize(email)]);
      return { status: 200 };
    },

    "/staff/suspend": async ({ id }) => {
      const user = await one("update users set access = 'none', suspended_at = now() where id = $1 returning id", [id]);
      return { status: user ? 200 : 404 };
    },

    "/staff/lift": async ({ id }) => {
      const user = await one("update users set access = 'member', suspended_at = null where id = $1 returning id", [id]);
      return { status: user ? 200 : 404 };
    },
  };
}
