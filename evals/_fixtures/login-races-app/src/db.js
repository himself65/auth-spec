import { createHash, randomBytes, scrypt as scryptCallback, timingSafeEqual } from "node:crypto";
import { promisify } from "node:util";
import pg from "pg";

export const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 10 });

export async function transaction(run) {
  const client = await pool.connect();
  try {
    await client.query("begin");
    const result = await run(client);
    await client.query("commit");
    return result;
  } catch (error) {
    await client.query("rollback");
    throw error;
  } finally {
    client.release();
  }
}

const scrypt = promisify(scryptCallback);
export const sha256 = (text) => createHash("sha256").update(text).digest("hex");
export const newToken = () => randomBytes(32).toString("base64url");

export async function hashPassword(password) {
  const salt = randomBytes(16);
  return `${salt.toString("hex")}:${(await scrypt(password, salt, 32, { N: 2 ** 17, maxmem: 2 ** 28 })).toString("hex")}`;
}

const UNKNOWN = await hashPassword(newToken());
export async function verifyPassword(password, stored = UNKNOWN) {
  const [salt, hash] = stored.split(":").map((part) => Buffer.from(part, "hex"));
  return timingSafeEqual(await scrypt(password, salt, 32, { N: 2 ** 17, maxmem: 2 ** 28 }), hash) && stored !== UNKNOWN;
}
