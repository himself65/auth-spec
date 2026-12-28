// Reference: Next.js App Router + Drizzle ORM + PostgreSQL
// This shows the complete auth implementation pattern for Next.js.

// --- schema.ts ---
import { pgTable, text, boolean, timestamp, unique } from "drizzle-orm/pg-core";

// Every timestamp has `withTimezone: true`, so it stores an instant. Without it `defaultNow()`
// writes local time in whatever time zone the database session has, while this code writes UTC.
// Converting an existing column needs an explicit `USING col AT TIME ZONE 'UTC'`.

export const users = pgTable("users", {
  id: text("id").primaryKey(),
  // Named, because sign-up checks that this is the constraint a failed insert hit
  email: text("email").unique("users_email_unique").notNull(),
  name: text("name"),
  image: text("image"),
  emailVerified: boolean("email_verified").default(false).notNull(),
  createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
});

export const sessions = pgTable("sessions", {
  id: text("id").primaryKey(),
  userId: text("user_id")
    .references(() => users.id)
    .notNull(),
  // SHA-256 of the raw token, which is never stored
  tokenHash: text("token_hash").unique().notNull(),
  expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
  ipAddress: text("ip_address"),
  userAgent: text("user_agent"),
  // When the user last proved who they are. Rotating a session copies it unchanged;
  // "recently signed in" checks read this column, never createdAt. When adding it to a live
  // table, backfill it from createdAt, or every old session counts as just signed in.
  authenticatedAt: timestamp("authenticated_at", { withTimezone: true })
    .defaultNow()
    .notNull(),
  createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
});

export const accounts = pgTable("accounts", {
  id: text("id").primaryKey(),
  userId: text("user_id")
    .references(() => users.id)
    .notNull(),
  providerId: text("provider_id").notNull(),
  accountId: text("account_id").notNull(),
  passwordHash: text("password_hash"),
  createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
}, (table) => [unique().on(table.providerId, table.accountId)]);

// One table serves both the verify-email and password-reset flows; `purpose`
// keeps them apart and is matched again at redemption, so a reset link cannot be
// redeemed as an email confirmation. Only the hash is stored — the raw token
// exists solely inside the emailed link. `email` records what the token proves,
// so a later address change cannot inherit the proof.
export const verificationTokens = pgTable("verification_tokens", {
  id: text("id").primaryKey(),
  userId: text("user_id")
    .references(() => users.id)
    .notNull(),
  purpose: text("purpose").notNull(),
  email: text("email").notNull(),
  tokenHash: text("token_hash").unique().notNull(),
  expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
  consumedAt: timestamp("consumed_at", { withTimezone: true }),
  createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
});

// --- lib/email.ts ---
// Canonicalize before validating (CWE-180): NFKC first, so a homoglyph such as a
// fullwidth ＠ (U+FF20) is folded before the single-@ check runs, and the string we
// validate is the exact string we store and mail — a mailer that normalizes on its
// own must never see something different from what we checked. Non-ASCII is then
// rejected outright: this reference does not support internationalized addresses.
export function normalizeEmail(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  return raw.normalize("NFKC").trim().toLowerCase();
}

// Strict lowercase RFC 5322 dot-atom on both sides — no quotes, comments, angle
// brackets, commas, spaces, or non-ASCII — so no mail library can re-parse the string
// we validated into a different recipient. Exactly one "@", ≤ 254 chars. Uppercase is
// rejected on purpose: the validator then fails closed on anything that skipped
// normalizeEmail. IP-literal domains (`user@[127.0.0.1]`) are not accepted.
const EMAIL_SHAPE =
  /^[a-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[a-z0-9!#$%&'*+/=?^_`{|}~-]+)*@[a-z0-9-]+(?:\.[a-z0-9-]+)*$/;

export function isValidEmail(email: string): boolean {
  return email.length <= 254 && EMAIL_SHAPE.test(email);
}

// --- lib/password.ts ---
// bcrypt reads only 72 bytes and bcryptjs drops the rest silently, so the upper bound is in
// bytes: two long passwords that share a prefix must not open the same account.
export function isValidPassword(password: unknown): password is string {
  return (
    typeof password === "string" && password.length >= 8 && Buffer.byteLength(password, "utf8") <= 72
  );
}

// --- lib/errors.ts ---
interface DriverError {
  code: string;
  constraint?: string; // node-postgres
  constraint_name?: string; // postgres.js
}

// Drizzle wraps the driver's error, and the wrapper's message is the SQL plus its bound
// parameters. So follow `cause` to the error that carries a code, and never read a message:
// matching "unique" there misses a real duplicate and fires on a user who is named "unique".
function driverError(err: unknown): DriverError | null {
  for (let e = err as any, i = 0; e && i < 5; e = e.cause, i++) {
    if (typeof e.code === "string") return e;
  }
  return null;
}

// 23505 is PostgreSQL's unique_violation
export function isUniqueViolation(err: unknown, constraint: string): boolean {
  const driver = driverError(err);
  return (
    driver?.code === "23505" &&
    (driver.constraint ?? driver.constraint_name) === constraint
  );
}

// Name and code only: those bound parameters are password hashes and email addresses.
export function logError(where: string, err: unknown): void {
  const name = err instanceof Error ? err.name : "unknown error";
  console.error(`[auth] ${where} failed: ${name} ${driverError(err)?.code ?? ""}`);
}

// --- lib/http.ts ---
import { NextResponse } from "next/server";
import { logError } from "@/lib/errors";

class InvalidBodyError extends Error {}

// Every route runs inside this. A store failure is logged and answered as a JSON 500: never as
// raw error text the client cannot parse, and never as a success for a write that did not happen.
export function handle(route: (request: Request) => Promise<Response>) {
  return async (request: Request): Promise<Response> => {
    let res: Response;
    try {
      res = await route(request);
    } catch (err) {
      if (err instanceof InvalidBodyError) {
        res = NextResponse.json({ error: "Invalid request body" }, { status: 400 });
      } else {
        logError(`${request.method} ${new URL(request.url).pathname}`, err);
        res = NextResponse.json({ error: "Internal server error" }, { status: 500 });
      }
    }
    // Set here once, so that errors carry it too. These responses hold tokens and profiles, and a
    // cached GET /session keeps saying "signed in" after the session has ended.
    res.headers.set("Cache-Control", "no-store");
    return res;
  };
}

// A body that is not a JSON object is a 400 from handle(), before the route looks at an address,
// so it is the same for known and unknown accounts. Body types declare every field `unknown`,
// because the client decides what it sends: the compiler then insists on a type check before a
// value reaches bcrypt, a hash or a query.
export async function readBody<T extends object>(request: Request): Promise<Partial<T>> {
  const body: unknown = await request.json().catch(() => null);
  if (typeof body !== "object" || body === null) throw new InvalidBodyError();
  return body;
}

// The one header your proxy overwrites on every request (cf-connecting-ip, x-real-ip, or your
// platform's equivalent). Never x-forwarded-for's first entry: a proxy that appends to that
// header leaves it exactly as the client sent it. A route handler has no socket to fall back
// on, so unset means null, not a guess.
const CLIENT_IP_HEADER = process.env.CLIENT_IP_HEADER;

export interface ClientInfo {
  ipAddress: string | null;
  userAgent: string | null;
}

export function clientInfo(request: Request): ClientInfo {
  return {
    ipAddress: CLIENT_IP_HEADER ? request.headers.get(CLIENT_IP_HEADER) : null,
    userAgent: request.headers.get("user-agent"),
  };
}

// --- lib/mail.ts ---
import { after } from "next/server";
import { logError } from "@/lib/errors";

// Public origin the emailed links point at — read it from the environment in a
// real app; a constant here keeps this reference free of a config layer.
const APP_ORIGIN = "https://app.example.com";

interface Mail {
  to: string;
  subject: string;
  text: string;
}

// This reference ships no mail transport: put your provider's SDK here (Resend,
// SES, Postmark, …). The raw token travels in the mail and nowhere else — never
// log it, never return it in a response.
const sendMail = null as ((mail: Mail) => Promise<void>) | null;

export function warnIfNoMailTransport(): void {
  if (!sendMail) {
    console.warn("[auth] No mail transport: nobody can confirm an address, so nobody can sign in.");
  }
}

// Work that only one branch does (mail goes out only when the address has an account) must
// change neither the latency nor the status of the response. `after` (Next.js 15.1+) runs it once
// the response is sent, on serverless too, where a bare unawaited promise may be frozen mid-flight.
export function inBackground(label: string, work: () => Promise<unknown>): void {
  after(async () => {
    try {
      await work();
    } catch (err) {
      logError(label, err);
    }
  });
}

export async function sendVerifyEmailLink(to: string, token: string): Promise<void> {
  await sendMail?.({
    to,
    subject: "Confirm your email address",
    // The link activates the password chosen at sign-up, whoever chose it, so say so
    text: `Someone created an account with this address and a password. If that was you, confirm it: ${APP_ORIGIN}/verify-email?token=${token}\nIf it was not you, do not open the link.`,
  });
}

export async function sendPasswordResetLink(to: string, token: string): Promise<void> {
  await sendMail?.({
    to,
    subject: "Reset your password",
    text: `Choose a new password: ${APP_ORIGIN}/reset-password?token=${token}`,
  });
}

export async function sendFinishSignUpLink(to: string, token: string): Promise<void> {
  await sendMail?.({
    to,
    subject: "Choose a password to finish signing up",
    text: `Choose a password to finish signing up: ${APP_ORIGIN}/reset-password?token=${token}\nIf you did not sign up, ignore this mail.`,
  });
}

// The other half of the opaque sign-up. The response cannot say "already registered", so the
// mailbox does; without this a returning owner waits for a link that never comes.
export async function sendAlreadyRegisteredNotice(to: string): Promise<void> {
  await sendMail?.({
    to,
    subject: "You already have an account",
    text: `Someone tried to sign up with this address, which already has an account.\nSign in: ${APP_ORIGIN}/sign-in\nForgot your password: ${APP_ORIGIN}/forgot-password`,
  });
}

export async function sendPasswordChangedNotice(to: string): Promise<void> {
  await sendMail?.({
    to,
    subject: "Your password was reset",
    text: `Your password was reset and every device was signed out.\nIf this was not you, reset it again: ${APP_ORIGIN}/forgot-password`,
  });
}

// --- instrumentation.ts ---
// Next.js calls register() once when the server starts
import { warnIfNoMailTransport } from "@/lib/mail";

export function register(): void {
  warnIfNoMailTransport();
}

// --- lib/token.ts ---
function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

// The raw value of a session or link token: 32 random bytes
export function newToken(): string {
  return toHex(crypto.getRandomValues(new Uint8Array(32)));
}

// Only this hash is ever written to the database, so a leaked copy holds nothing usable. A fast
// hash is enough because the token is random: there is nothing to guess.
export async function hashToken(token: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(token)
  );
  return toHex(new Uint8Array(digest));
}

// --- lib/verification.ts ---
import { and, eq, gt, isNull } from "drizzle-orm";
import { db } from "@/lib/db";
import { sendFinishSignUpLink } from "@/lib/mail";
import { users, verificationTokens } from "@/lib/schema";
import { inTransaction, lockUser, type Tx } from "@/lib/session";
import { hashToken, newToken } from "@/lib/token";

export type VerificationPurpose = "verify-email" | "password-reset";

const VERIFY_EMAIL_TTL_MS = 24 * 60 * 60 * 1000;
const PASSWORD_RESET_TTL_MS = 30 * 60 * 1000;

// Drops the user's outstanding tokens of this purpose, then mints one. Returns the raw
// token — the caller puts it in the link and nowhere else. It takes a transaction: without
// the lock, two overlapping requests each miss the other's token and leave two working
// links, and a request can deadlock with a reset.
export async function issueVerificationToken(
  tx: Tx,
  purpose: VerificationPurpose,
  userId: string,
  email: string
): Promise<string> {
  const token = newToken();
  const ttlMs =
    purpose === "verify-email" ? VERIFY_EMAIL_TTL_MS : PASSWORD_RESET_TTL_MS;

  await lockUser(tx, userId);
  await tx
    .delete(verificationTokens)
    .where(
      and(
        eq(verificationTokens.userId, userId),
        eq(verificationTokens.purpose, purpose)
      )
    );
  await tx.insert(verificationTokens).values({
    id: crypto.randomUUID(),
    userId,
    purpose,
    email,
    tokenHash: await hashToken(token),
    expiresAt: new Date(Date.now() + ttlMs),
  });

  return token;
}

// For an address that nobody has confirmed yet: retires its links and mails one to choose a
// password. Never another confirmation link, because whoever asks may not be the one whose password
// is on the row. A stranger may have signed up with this address before its owner did, and
// confirming would activate the stranger's password; the reset replaces it and strips the row.
// Returns false, and sends nothing, when there is no unconfirmed row.
export async function mailFinishSignUpLink(email: string): Promise<boolean> {
  const token = await inTransaction(async (tx) => {
    // Checked by the statement that takes the lock, so a confirmation that commits first wins
    const [user] = await tx
      .select({ id: users.id })
      .from(users)
      .where(and(eq(users.email, email), eq(users.emailVerified, false)))
      .for("no key update");
    if (!user) return null;

    await tx
      .delete(verificationTokens)
      .where(
        and(
          eq(verificationTokens.userId, user.id),
          eq(verificationTokens.purpose, "verify-email")
        )
      );
    return issueVerificationToken(tx, "password-reset", user.id, email);
  });
  if (!token) return false;

  await sendFinishSignUpLink(email, token);
  return true;
}

// Unknown, expired, already-consumed and wrong-`purpose` tokens are all the same
// answer, so callers can only return the one generic error.
function isLive(purpose: VerificationPurpose, tokenHash: string) {
  return and(
    eq(verificationTokens.tokenHash, tokenHash),
    eq(verificationTokens.purpose, purpose),
    isNull(verificationTokens.consumedAt),
    gt(verificationTokens.expiresAt, new Date())
  );
}

// Names the user to lock, and lets a route refuse a dead token before it pays for a
// password hash. It decides nothing else: consumeVerificationToken is what picks the
// one winner.
export async function findLiveTokenUserId(
  purpose: VerificationPurpose,
  tokenHash: string
): Promise<string | null> {
  const [row] = await db
    .select({ userId: verificationTokens.userId })
    .from(verificationTokens)
    .where(isLive(purpose, tokenHash));
  return row?.userId ?? null;
}

// Consumes the token with a single conditional write gated on `consumed_at IS
// NULL` — never find-then-update, or two concurrent requests both redeem it.
// The row that comes back is the proof: whose it is, and which address it was
// issued for.
export async function consumeVerificationToken(
  tx: Tx,
  purpose: VerificationPurpose,
  tokenHash: string
): Promise<{ userId: string; email: string } | null> {
  const consumed = await tx
    .update(verificationTokens)
    .set({ consumedAt: new Date() })
    .where(isLive(purpose, tokenHash))
    .returning({
      userId: verificationTokens.userId,
      email: verificationTokens.email,
    });

  return consumed.length === 1 ? consumed[0] : null;
}

// --- lib/session.ts ---
import { and, eq, isNull } from "drizzle-orm";
import { db } from "@/lib/db";
import { accounts, sessions, users, verificationTokens } from "@/lib/schema";
import { hashToken, newToken } from "@/lib/token";
import type { ClientInfo } from "@/lib/http";

const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;

export type Tx = Parameters<Parameters<typeof db.transaction>[0]>[0];

// Use this for every transaction. The level is pinned because the database's default may be
// stricter: at REPEATABLE READ a password reset that waited for a sign-in does not see the session
// it inserted, and leaves it alive. `db` must be built on a pg Pool. With a single Client all
// requests share one connection, and none of the row locks below keeps them apart.
export function inTransaction<T>(work: (tx: Tx) => Promise<T>): Promise<T> {
  return db.transaction(work, { isolationLevel: "read committed" });
}

// Every transaction that changes an existing user's credentials, tokens or sessions starts by
// locking the user row, here or with FOR SHARE in completeSignIn. One common first lock makes them
// take turns instead of deadlocking. NO KEY, because a plain FOR UPDATE also blocks the
// foreign-key check of every concurrent insert that points at this user.
export async function lockUser(tx: Tx, userId: string): Promise<void> {
  await tx
    .select({ id: users.id })
    .from(users)
    .where(eq(users.id, userId))
    .for("no key update");
}

// Ends what could let someone back in without the new password. Call it after lockUser and the
// credential write, in the same transaction. A password change (which keeps the calling session), a
// ban and any other credential strip call it too, once the build has them: with a list of their
// own, the row that one list forgot is the way back in. Each installed feature adds its rows above
// the sessions, in the order of "What a new password ends" in SKILL.md, which also says what a
// verified account keeps.
export async function revokeAccess(tx: Tx, userId: string): Promise<void> {
  await tx
    .delete(verificationTokens)
    .where(
      and(
        eq(verificationTokens.userId, userId),
        isNull(verificationTokens.consumedAt)
      )
    );
  await tx.delete(sessions).where(eq(sessions.userId, userId));
}

// How the caller proved who they are, with whatever names the row that proved it. A new sign-in
// feature adds its kind here ({ kind: "passkey", passkeyId }, { kind: "oauth", providerId,
// accountId }, ...) and calls completeSignIn; it never inserts a session itself.
export type SignInMethod = { kind: "password"; verifiedHash: string };

export interface SignedIn {
  user: { id: string; email: string; name: string | null };
  token: string;
}

// The raw insert. Not exported: only completeSignIn may call it. Returns the raw token, which
// exists nowhere else.
async function createSession(
  tx: Tx,
  userId: string,
  client: ClientInfo,
  authenticatedAt?: Date
): Promise<string> {
  const token = newToken();
  const now = Date.now();

  await tx.insert(sessions).values({
    id: crypto.randomUUID(),
    userId,
    tokenHash: await hashToken(token),
    expiresAt: new Date(now + SESSION_TTL_MS),
    authenticatedAt: authenticatedAt ?? new Date(now),
    ...client,
  });

  return token;
}

// The only way to get a session. The caller has already verified the proof (bcrypt is far too
// slow to run while holding locks), so everything that proof relied on is read again here,
// under a lock, in the transaction that inserts the session. Without that, a sign-in that read
// the old hash before a password reset committed would insert its session after the reset had
// deleted them all, and survive it. FOR SHARE makes the two take turns: either the reset waits
// and then deletes this session, or this waits and then sees the new hash and refuses.
//
// Runs in the caller's transaction. Whatever else opens the account, such as a trusted device or
// a handoff code, is inserted by the caller after this returns and before the commit; a sign-in
// by a mailed link or code consumes it in the same transaction, before this. The token goes to
// the client only after the commit.
//
// Pass `authenticatedAt` only when redeeming a handoff or device code, with the value of the
// session that issued or approved it. Redeeming proves nothing new: with the default, now, an old
// stolen session would turn itself into a fresh one that may enrol a passkey. A handoff code also
// keeps the expiry of the session that issued it: add a parameter for that with the feature.
//
// Returns null when the sign-in must be refused; the caller answers with its generic 401.
export async function completeSignIn(
  tx: Tx,
  userId: string,
  method: SignInMethod,
  client: ClientInfo,
  authenticatedAt?: Date
): Promise<SignedIn | null> {
  // Lock the user row before the credential row, the same order the reset takes them in
  const [user] = await tx
    .select()
    .from(users)
    .where(eq(users.id, userId))
    .for("share");

  // A build that can ban, disable or soft-delete users refuses them here. GET /session must
  // refuse them too, or a session that the ban failed to delete keeps working.
  if (!user) return null;

  // Every method looks again, under the lock, at the row that proved it, and refuses if it is gone
  // or belongs to someone else: a provider re-reads its Account FOR SHARE, a passkey does its
  // conditional counter update. Otherwise a sign-in through a linked account that the owner has
  // just removed still gets a session. A link or code consumed in this transaction needs nothing
  // more.
  if (method.kind === "password") {
    if (!user.emailVerified) return null;

    const [credential] = await tx
      .select({ passwordHash: accounts.passwordHash })
      .from(accounts)
      .where(
        and(eq(accounts.providerId, "credential"), eq(accounts.accountId, userId))
      )
      .for("share");
    if (credential?.passwordHash !== method.verifiedHash) return null;
  }

  // A build with two-factor auth returns a challenge here, for every method that does not
  // already satisfy it, and inserts nothing

  const token = await createSession(tx, user.id, client, authenticatedAt);
  return { user: { id: user.id, email: user.email, name: user.name }, token };
}

// --- app/api/auth/sign-up/route.ts ---
// `db`, `eq` and `and` are imported by the lib sections above; in a real project
// each file repeats the imports it uses.
import { users, accounts, sessions } from "@/lib/schema";
import { normalizeEmail, isValidEmail } from "@/lib/email";
import { isValidPassword } from "@/lib/password";
import { isUniqueViolation } from "@/lib/errors";
import { handle, readBody, clientInfo } from "@/lib/http";
import {
  inBackground,
  sendVerifyEmailLink,
  sendPasswordResetLink,
  sendAlreadyRegisteredNotice,
  sendPasswordChangedNotice,
} from "@/lib/mail";
import { hash } from "bcryptjs";
import { NextResponse } from "next/server";

type SignUpBody = { email: unknown; password: unknown; name: unknown };

// Both outcomes answer with exactly this. There is no user and no token in it: a made-up token
// would itself be the oracle, since one GET /session tells it from a real one. So sign-up
// cannot also sign the user in; they do that after confirming the address.
const checkEmail = () => NextResponse.json({ status: "check_email" });

// Rate limit it per address and per IP: like the two send routes below, it mails on demand.
export const POST = handle(async (request) => {
  const { email: rawEmail, password, name } = await readBody<SignUpBody>(request);
  // Canonicalize before validating, so lookups and the unique constraint see one
  // spelling per address
  const email = normalizeEmail(rawEmail);

  if (
    !email ||
    !isValidEmail(email) ||
    !isValidPassword(password)
  ) {
    return NextResponse.json(
      { error: "Invalid email or password (8 characters to 72 bytes)" },
      { status: 400 }
    );
  }

  // Always hash the password to prevent timing-based email enumeration
  const userId = crypto.randomUUID();
  const passwordHash = await hash(password, 12);

  let verifyToken: string;

  try {
    // One transaction: a user row stored without its credential would hold the address while
    // nobody can sign in to it, and every retry would look like a duplicate
    verifyToken = await inTransaction(async (tx) => {
      await tx.insert(users).values({
        id: userId,
        email,
        name: typeof name === "string" ? name : null,
      });
      await tx.insert(accounts).values({
        id: crypto.randomUUID(),
        userId,
        providerId: "credential",
        accountId: userId,
        passwordHash,
      });
      // Issue the confirmation token alongside the row it proves. Only this link
      // or a password reset sets emailVerified in this build, and a row that never
      // proves an identifier is reaped.
      return issueVerificationToken(tx, "verify-email", userId, email);
    });
  } catch (err: unknown) {
    // Only a taken email gets the duplicate reply. Anything else is a real failure, and calling
    // it a duplicate would turn an outage into "check your email" with no account behind it.
    if (!isUniqueViolation(err, "users_email_unique")) throw err;

    inBackground("duplicate sign-up mail", async () => {
      if (!(await mailFinishSignUpLink(email))) await sendAlreadyRegisteredNotice(email);
    });
    return checkEmail();
  }

  // Sent after the commit, so a mail failure cannot roll back the new account. It is
  // not fatal either: verify-email/send mails another way in.
  inBackground("verification mail", () => sendVerifyEmailLink(email, verifyToken));
  return checkEmail();
});

// --- app/api/auth/sign-in/route.ts ---
import { compare, hashSync } from "bcryptjs";
import { completeSignIn, inTransaction, lockUser, revokeAccess } from "@/lib/session";

type SignInBody = { email: unknown; password: unknown };

// Verified against when the address has no password, so an unknown address costs the same
// bcrypt run as a known one. Generated when the module loads, with the cost sign-up uses, so it
// is always well-formed: a malformed hash fails instantly and becomes the oracle it should close.
const DUMMY_PASSWORD_HASH = hashSync(crypto.randomUUID(), 12);

const invalidCredentials = () =>
  NextResponse.json({ error: "Invalid credentials" }, { status: 401 });

export const POST = handle(async (request) => {
  const { email: rawEmail, password } = await readBody<SignInBody>(request);
  // Canonicalize the email the same way sign-up does before the lookup
  const email = normalizeEmail(rawEmail);

  // Before the lookup, so a malformed body fails the same way for known and unknown addresses
  if (!email || typeof password !== "string") {
    return invalidCredentials();
  }

  const [user] = await db
    .select({
      id: users.id,
      emailVerified: users.emailVerified,
      passwordHash: accounts.passwordHash,
    })
    .from(users)
    .leftJoin(
      accounts,
      and(eq(accounts.providerId, "credential"), eq(accounts.accountId, users.id))
    )
    .where(eq(users.email, email))
    .limit(1);

  // Exactly one bcrypt run on every path. bcryptjs also cuts what it compares at 72 bytes, so
  // anything longer would match on its prefix; no stored password is longer.
  const valid =
    (await compare(password, user?.passwordHash ?? DUMMY_PASSWORD_HASH)) &&
    Buffer.byteLength(password, "utf8") <= 72;

  // An unconfirmed address gets the same 401 as a wrong password. "Confirm your email first"
  // would answer the question sign-up refused to, so the sign-in page shows everyone a
  // "did not get the link?" action (verify-email/send) instead.
  if (!user?.passwordHash || !valid || !user.emailVerified) {
    return invalidCredentials();
  }

  const method = { kind: "password", verifiedHash: user.passwordHash } as const;
  const signedIn = await inTransaction((tx) =>
    completeSignIn(tx, user.id, method, clientInfo(request))
  );

  return signedIn ? NextResponse.json(signedIn) : invalidCredentials();
});

// --- app/api/auth/session/route.ts ---
export const GET = handle(async (request) => {
  const token =
    request.headers.get("authorization")?.replace("Bearer ", "") ?? null;
  if (!token) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const session = await db
    .select()
    .from(sessions)
    .where(eq(sessions.tokenHash, await hashToken(token)))
    .limit(1);

  if (session.length === 0 || session[0].expiresAt < new Date()) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const [user] = await db
    .select()
    .from(users)
    .where(eq(users.id, session[0].userId))
    .limit(1);

  // The ban check from completeSignIn goes here as well
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  return NextResponse.json({
    user: { id: user.id, email: user.email, name: user.name },
    expiresAt: session[0].expiresAt,
  });
});

// --- app/api/auth/sign-out/route.ts ---
export const POST = handle(async (request) => {
  const token =
    request.headers.get("authorization")?.replace("Bearer ", "") ?? null;
  if (token) {
    // The delete decides the answer. No row is fine, the session is already gone; an
    // error becomes a 500 in handle(), because "signed out" must not be said of a live token.
    await db.delete(sessions).where(eq(sessions.tokenHash, await hashToken(token)));
  }
  return NextResponse.json({ success: true });
});

// --- app/api/auth/verify-email/send/route.ts ---
// Sign-up mails the only confirmation link; this route is for people whose link is
// lost or expired. Rate limit it per address and per IP (3 per hour is reasonable),
// because it sends mail on demand, in a bucket of its own: it mails nothing to a confirmed
// address, so sharing one with password-reset/request would let a stranger use up the
// owner's resets unnoticed.
type VerifyEmailSendBody = { email: unknown };

export const POST = handle(async (request) => {
  const { email: rawEmail } = await readBody<VerifyEmailSendBody>(request);
  // Canonicalize the email the same way sign-up does before the lookup
  const email = normalizeEmail(rawEmail);

  if (!email) {
    return NextResponse.json({ error: "Invalid email" }, { status: 400 });
  }

  inBackground("finish sign-up mail", () => mailFinishSignUpLink(email));

  // Same 200 whether or not the address has an account — this endpoint must not
  // reveal which addresses are registered.
  return NextResponse.json({ success: true });
});

// --- app/api/auth/verify-email/confirm/route.ts ---
type VerifyEmailConfirmBody = { token: unknown };

export const POST = handle(async (request) => {
  const { token } = await readBody<VerifyEmailConfirmBody>(request);

  if (typeof token !== "string" || !token) {
    return NextResponse.json(
      { error: "Invalid or expired token" },
      { status: 400 }
    );
  }

  const tokenHash = await hashToken(token);

  const userId = await findLiveTokenUserId("verify-email", tokenHash);
  if (!userId) {
    return NextResponse.json(
      { error: "Invalid or expired token" },
      { status: 400 }
    );
  }

  const verified = await inTransaction(async (tx) => {
    // Before the token, or a reset that holds this user and is deleting this token
    // deadlocks with us
    await lockUser(tx, userId);

    const proof = await consumeVerificationToken(tx, "verify-email", tokenHash);
    if (!proof) {
      return false;
    }

    // This write records a proof and authorizes nothing, so emailVerified stays
    // out of the guard — two honest confirmations of the same address must not
    // conflict. The address itself is bound: zero rows means the row was
    // re-addressed after the link went out, and the proof says nothing about
    // the address it holds now, so discard it. The token stays consumed either
    // way — the link is spent.
    const proved = await tx
      .update(users)
      .set({ emailVerified: true, updatedAt: new Date() })
      .where(and(eq(users.id, proof.userId), eq(users.email, proof.email)))
      .returning({ id: users.id });

    // No credential strip here: this link was mailed by the very sign-up that
    // set the password, so it confirms that password rather than adopting a
    // stranger's. A link that anyone may request for any address must strip a row
    // that was never confirmed.
    return proved.length === 1;
  });

  if (!verified) {
    return NextResponse.json(
      { error: "Invalid or expired token" },
      { status: 400 }
    );
  }

  return NextResponse.json({ success: true });
});

// --- app/api/auth/password-reset/request/route.ts ---
// Same contract as verify-email/send, for any registered address, including the rate limit.
type PasswordResetRequestBody = { email: unknown };

export const POST = handle(async (request) => {
  const { email: rawEmail } = await readBody<PasswordResetRequestBody>(request);
  const email = normalizeEmail(rawEmail);

  if (!email) {
    return NextResponse.json({ error: "Invalid email" }, { status: 400 });
  }

  const user = await db
    .select()
    .from(users)
    .where(eq(users.email, email))
    .limit(1);

  if (user.length > 0) {
    inBackground("password reset mail", async () => {
      const token = await inTransaction((tx) =>
        issueVerificationToken(tx, "password-reset", user[0].id, email)
      );
      await sendPasswordResetLink(email, token);
    });
  }

  return NextResponse.json({ success: true });
});

// --- app/api/auth/password-reset/confirm/route.ts ---
type PasswordResetConfirmBody = { token: unknown; password: unknown };

export const POST = handle(async (request) => {
  const { token, password } = await readBody<PasswordResetConfirmBody>(request);

  // Validate the new password before the token is touched — a rejected password
  // must not burn the link, and only failures after the consume are unrecoverable
  if (
    typeof token !== "string" ||
    !token ||
    !isValidPassword(password)
  ) {
    return NextResponse.json(
      { error: "Invalid token or password (8 characters to 72 bytes)" },
      { status: 400 }
    );
  }

  const tokenHash = await hashToken(token);
  const userId = await findLiveTokenUserId("password-reset", tokenHash);
  if (!userId) {
    return NextResponse.json(
      { error: "Invalid or expired token" },
      { status: 400 }
    );
  }

  // Before the consume as well (and run the breach check here, if the build has one):
  // everything fallible or slow belongs on this side of it
  const passwordHash = await hash(password, 12);

  // One transaction: an error leaves the old password, the old sessions and a usable
  // link, never a new password with the attacker's session still alive. A refused
  // proof returns instead of throwing, so the consume stands.
  const resetEmail = await inTransaction(async (tx) => {
    // First, whatever the user signs in with: completeSignIn locks this row for every
    // method, so a sign-in in progress either commits its session before the delete
    // below or starts after us
    await lockUser(tx, userId);

    const proof = await consumeVerificationToken(
      tx,
      "password-reset",
      tokenHash
    );
    if (!proof) {
      return null;
    }

    // A never-verified row has had no proof of mailbox control until now, so
    // everything it carries predates the proof and is unproven — a planted
    // password, a planted passkey, a planted OAuth link. emailVerified belongs
    // in *this* guard, alongside the address: winning the flip is what
    // authorizes the strip, and it serializes concurrent proofs to one stripper.
    const claimed = await tx
      .update(users)
      // Whoever planted the row may have written its name and image
      .set({ emailVerified: true, name: null, image: null, updatedAt: new Date() })
      .where(
        and(
          eq(users.id, proof.userId),
          eq(users.email, proof.email),
          eq(users.emailVerified, false)
        )
      )
      .returning({ id: users.id });

    let freshCredential = claimed.length === 1;

    if (claimed.length === 1) {
      await tx.delete(accounts).where(eq(accounts.userId, proof.userId));
    } else {
      // Nothing flipped for one of three reasons, and they are not the same
      // outcome: the row is gone, or it now holds a different address — the
      // proof is not about it, so change nothing — or it was already verified,
      // in which case its credentials belong to the owner who proved it and
      // the password is replaced in place. The same write without the flag
      // tells them apart.
      const current = await tx
        .update(users)
        .set({ emailVerified: true, updatedAt: new Date() })
        .where(and(eq(users.id, proof.userId), eq(users.email, proof.email)))
        .returning({ id: users.id });

      if (current.length === 0) {
        return null;
      }

      const updated = await tx
        .update(accounts)
        .set({ passwordHash, updatedAt: new Date() })
        .where(
          and(
            eq(accounts.providerId, "credential"),
            eq(accounts.accountId, proof.userId)
          )
        )
        .returning({ id: accounts.id });

      // A verified row that never held a credential (OAuth-only) gets one now.
      freshCredential = updated.length === 0;
    }

    if (freshCredential) {
      await tx.insert(accounts).values({
        id: crypto.randomUUID(),
        userId: proof.userId,
        providerId: "credential",
        accountId: proof.userId,
        passwordHash,
      });
    }

    // A reset is the remedy for a compromised account, so no session and no link of
    // the attacker's may survive it. Mint none — require a fresh sign-in.
    await revokeAccess(tx, proof.userId);

    return proof.email;
  });

  if (!resetEmail) {
    return NextResponse.json(
      { error: "Invalid or expired token" },
      { status: 400 }
    );
  }

  inBackground("password changed notice", () => sendPasswordChangedNotice(resetEmail));
  return NextResponse.json({ success: true });
});
