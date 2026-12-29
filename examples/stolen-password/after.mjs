// The login system of before.mjs with its four bugs fixed. `npm run diff` shows the changes.
import { createHash, randomBytes, randomInt, scrypt as scryptCallback, timingSafeEqual } from "node:crypto";
import { promisify } from "node:util";

const scrypt = promisify(scryptCallback);
const cost = { N: 2 ** 16, maxmem: 2 ** 27 };
const newToken = () => randomBytes(32).toString("base64url");
const sha256 = (text) => createHash("sha256").update(text).digest("hex");

async function hashPassword(password) {
  const salt = randomBytes(16);
  return `${salt.toString("hex")}:${(await scrypt(password, salt, 32, cost)).toString("hex")}`;
}

async function isPassword(password, stored) {
  const [salt, hash] = stored.split(":").map((part) => Buffer.from(part, "hex"));
  return timingSafeEqual(await scrypt(password, salt, 32, cost), hash);
}

/** `pool` is a pg.Pool. `mail(to, token)` sends a link. Each route gets the body and the caller's token. */
export function createRoutes(pool, mail) {
  const one = async (db, sql, values) => (await db.query(sql, values)).rows[0];

  async function transaction(run) {
    const tx = await pool.connect();
    try {
      await tx.query("begin");
      const answer = await run(tx);
      await tx.query("commit");
      return answer;
    } catch (error) {
      await tx.query("rollback");
      throw error;
    } finally {
      tx.release();
    }
  }

  const caller = (token) => one(pool,
    `select u.* from users u join sessions s on s.user_id = u.id where s.token_hash = $1
     union all
     select u.* from users u join api_keys k on k.user_id = u.id where k.key_hash = $1`, [sha256(token)]);

  /** Lock the user. Whatever opens the account and whatever ends access waits here for the other. */
  const lock = (tx, id) => one(tx, "select * from users where id = $1 for no key update", [id]);

  /** Lock the caller's user, then look for the session: a reset may have ended it while this request waited. */
  async function lockCaller(tx, token) {
    const found = await one(tx, "select user_id from sessions where token_hash = $1", [sha256(token)]);
    if (!found) return null;
    const user = await lock(tx, found.user_id);
    return (await one(tx, "select 1 from sessions where token_hash = $1", [sha256(token)])) ? user : null;
  }

  return {
    "/sign-up": async ({ email, password }) => {
      await pool.query("insert into users (email, password_hash) values ($1, $2)", [email, await hashPassword(password)]);
      return { status: 200 };
    },

    "/sign-in": async ({ email, password }) => {
      const user = await one(pool, "select * from users where email = $1", [email]);
      if (!user || !(await isPassword(password, user.password_hash))) return { status: 401 };
      return transaction(async (tx) => {
        // Checking the password took a while. Is it still the password?
        if ((await lock(tx, user.id)).password_hash !== user.password_hash) return { status: 401 };
        const token = newToken();
        await tx.query("insert into sessions (token_hash, user_id) values ($1, $2)", [sha256(token), user.id]);
        return { status: 200, token };
      });
    },

    "/me": async (_, token) => {
      const user = await caller(token);
      return user ? { status: 200, email: user.email } : { status: 401 };
    },

    "/api-keys": async (_, token) => transaction(async (tx) => {
      const user = await lockCaller(tx, token);
      if (!user) return { status: 401 };
      const key = newToken();
      await tx.query("insert into api_keys (key_hash, user_id) values ($1, $2)", [sha256(key), user.id]);
      return { status: 200, token: key };
    }),

    "/change-email": async ({ newEmail }, token) => {
      const link = newToken();
      const stored = await transaction(async (tx) => {
        const user = await lockCaller(tx, token);
        if (user) await tx.query("insert into links (token_hash, user_id, new_email) values ($1, $2, $3)", [sha256(link), user.id, newEmail]);
        return Boolean(user);
      });
      if (!stored) return { status: 401 };
      mail(newEmail, link);
      return { status: 200 };
    },

    "/confirm-email": async ({ link }) => transaction(async (tx) => {
      const found = await one(tx, "select user_id from links where token_hash = $1", [sha256(link)]);
      if (!found) return { status: 401 };
      await lock(tx, found.user_id);
      const used = await one(tx, "delete from links where token_hash = $1 and new_email is not null returning *", [sha256(link)]);
      if (!used) return { status: 401 };
      await tx.query("update users set email = $2 where id = $1", [used.user_id, used.new_email]);
      return { status: 200 };
    }),

    "/forgot-password": async ({ email }) => {
      const user = await one(pool, "select * from users where email = $1", [email]);
      if (user) {
        const link = newToken();
        await pool.query("insert into links (token_hash, user_id) values ($1, $2)", [sha256(link), user.id]);
        mail(email, link);
      }
      return { status: 200 };
    },

    "/reset-password": async ({ link, password }) => {
      const passwordHash = await hashPassword(password);
      return transaction(async (tx) => {
        const found = await one(tx, "select user_id from links where token_hash = $1", [sha256(link)]);
        if (!found) return { status: 401 };
        await lock(tx, found.user_id);
        const used = await one(tx, "delete from links where token_hash = $1 and new_email is null returning *", [sha256(link)]);
        if (!used) return { status: 401 };
        await tx.query("update users set password_hash = $2 where id = $1", [used.user_id, passwordHash]);
        await tx.query("delete from sessions where user_id = $1", [used.user_id]);
        await tx.query("delete from api_keys where user_id = $1", [used.user_id]);
        await tx.query("delete from links where user_id = $1", [used.user_id]);
        return { status: 200 };
      });
    },

    "/code": async () => {
      const id = newToken();
      await pool.query("insert into codes (id, code) values ($1, $2)", [id, String(randomInt(1_000_000)).padStart(6, "0")]);
      return { status: 200, id };
    },

    "/code/check": async ({ id, guess }) => {
      // Count the try before looking at the guess, in one statement.
      const code = await one(pool, "update codes set tries = tries + 1 where id = $1 and tries < 5 returning code", [id]);
      if (!code) return { status: 429 };
      return { status: code.code === guess ? 200 : 401 };
    },
  };
}
