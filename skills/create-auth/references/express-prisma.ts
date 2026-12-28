// Reference: Express + Prisma + PostgreSQL
// This shows the complete auth implementation pattern for Express.
// Written for Prisma 7: install `prisma` and `@prisma/client` at the same 7.x version.

// --- prisma/schema.prisma ---
// Every DateTime is `timestamptz`: it stores an instant. Prisma's default on PostgreSQL is a
// zone-less `timestamp`, where `now()` lands in the database's own time zone while the client
// writes UTC. Converting an existing column needs an explicit
// `ALTER COLUMN ... TYPE timestamptz USING "col" AT TIME ZONE 'UTC'`.
//
// model User {
//   id            String    @id @default(uuid())
//   email         String    @unique
//   name          String?
//   image         String?
//   emailVerified Boolean   @default(false)
//   createdAt     DateTime  @default(now()) @db.Timestamptz(3)
//   updatedAt     DateTime  @updatedAt @db.Timestamptz(3)
//   accounts      Account[]
//   sessions      Session[]
//   verificationTokens VerificationToken[]
// }
//
// model Session {
//   id              String   @id @default(uuid())
//   userId          String
//   tokenHash       String   @unique // SHA-256 of the raw token, which is never stored
//   expiresAt       DateTime @db.Timestamptz(3)
//   ipAddress       String?
//   userAgent       String?
//   // When the user last proved who they are. Rotating a session copies it unchanged;
//   // "recently signed in" checks read this column, never createdAt. When adding it to a live
//   // table, backfill it from createdAt, or every old session counts as just signed in.
//   authenticatedAt DateTime @default(now()) @db.Timestamptz(3)
//   createdAt       DateTime @default(now()) @db.Timestamptz(3)
//   user            User     @relation(fields: [userId], references: [id])
// }
//
// model Account {
//   id           String   @id @default(uuid())
//   userId       String
//   providerId   String
//   accountId    String
//   passwordHash String?
//   createdAt    DateTime @default(now()) @db.Timestamptz(3)
//   updatedAt    DateTime @updatedAt @db.Timestamptz(3)
//   user         User     @relation(fields: [userId], references: [id])
//
//   @@unique([providerId, accountId])
// }
//
// model VerificationToken {
//   id         String    @id @default(uuid())
//   userId     String
//   purpose    String
//   email      String
//   tokenHash  String    @unique
//   expiresAt  DateTime  @db.Timestamptz(3)
//   consumedAt DateTime? @db.Timestamptz(3)
//   createdAt  DateTime  @default(now()) @db.Timestamptz(3)
//   user       User      @relation(fields: [userId], references: [id])
//
//   @@index([userId, purpose])
// }

// --- src/routes/auth.ts ---
import { json, Router, NextFunction, Request, Response } from "express";
import { Prisma, PrismaClient } from "@prisma/client";
import { PrismaPg } from "@prisma/adapter-pg";
import bcrypt from "bcryptjs";
import crypto from "node:crypto";

const prisma = new PrismaClient({
  adapter: new PrismaPg({
    connectionString: process.env.DATABASE_URL,
    // Keep this. The adapter sends dates as UTC text without an offset and ignores the offset
    // it reads back, so a session in any other time zone shifts every timestamptz it touches.
    options: "-c TimeZone=UTC",
  }),
  // Pinned, because the database's default may be stricter. At REPEATABLE READ a password reset
  // that waited for a sign-in does not see the session it inserted, and leaves it alive.
  transactionOptions: { isolationLevel: "ReadCommitted" },
});
const router = Router();

// Set once, before anything can answer, so that errors carry it too. These responses hold tokens
// and profiles, and a cached GET /session keeps saying "signed in" after the session has ended.
router.use((_req: Request, res: Response, next: NextFunction) => {
  res.set("Cache-Control", "no-store");
  next();
});

// Parse the body here, so that broken JSON gets this router's 400 before any route sees an
// address. Mount the router ahead of an app-wide express.json(): an error from that parser skips
// the router, and Express answers it with an HTML page and logs the body, password included.
router.use(json());
router.use((err: { status?: number }, _req: Request, res: Response, _next: NextFunction) => {
  res.status(err.status ?? 400).json({ error: "Invalid request body" });
});

const BCRYPT_COST = 12;
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;

// Verified against when the address has no password, so an unknown address costs the same
// bcrypt run as a known one. Generated at boot, so it is always a well-formed hash of the
// current cost: a malformed one fails instantly and becomes the oracle it should close.
const DUMMY_PASSWORD_HASH = bcrypt.hashSync(crypto.randomUUID(), BCRYPT_COST);

// One table serves both link flows; `purpose` keeps them apart so a reset link can
// never be redeemed as an email confirmation.
type TokenPurpose = "verify-email" | "password-reset";

const VERIFY_EMAIL_TTL_MS = 24 * 60 * 60 * 1000;
const PASSWORD_RESET_TTL_MS = 30 * 60 * 1000;
// Origin the emailed links point at — read it from your config/env in a real app
const APP_URL = "https://app.example.com";

// The one header your proxy overwrites on every request (cf-connecting-ip, x-real-ip, or
// your platform's equivalent). Leave it unset when nothing sits in front of the app.
const CLIENT_IP_HEADER = process.env.CLIENT_IP_HEADER;

// Request bodies. Every field is `unknown` because the client decides what it sends: the
// compiler then insists on a type check before a value reaches bcrypt, a hash or a query.
interface SignUpBody {
  email?: unknown;
  password?: unknown;
  name?: unknown;
}

interface SignInBody {
  email?: unknown;
  password?: unknown;
}

interface EmailBody {
  email?: unknown;
}

interface VerifyEmailConfirmBody {
  token?: unknown;
}

interface PasswordResetConfirmBody {
  token?: unknown;
  password?: unknown;
}

// Both /verify-email/send and /password-reset/request answer with exactly this,
// whether or not the address has an account — the shape is the enumeration defence.
interface SuccessResponse {
  success: true;
}

const OK: SuccessResponse = { success: true };

// Name and code only: an ORM's message can carry the values of the query it was running,
// which here means password hashes and email addresses.
function logError(where: string, err: unknown): void {
  const { name, code } = (err ?? {}) as { name?: string; code?: string };
  console.error(`[auth] ${where} failed: ${name ?? "unknown error"} ${code ?? ""}`);
}

// Every route runs inside this. A store failure is logged and answered as a JSON 500: never as
// raw error text the client cannot parse, and never as a success for a write that did not happen.
function handle(route: (req: Request, res: Response) => Promise<unknown>) {
  return async (req: Request, res: Response): Promise<void> => {
    try {
      await route(req, res);
    } catch (err) {
      logError(`${req.method} ${req.path}`, err);
      if (!res.headersSent) {
        res.status(500).json({ error: "Internal server error" });
      }
    }
  };
}

// Work that only one branch does (mail goes out only when the address has an account) must
// change neither the latency nor the status of the response, so it is not awaited and its
// errors are logged. Use a durable queue if a lost mail must be retried.
function inBackground(label: string, work: () => Promise<unknown>): void {
  work().catch((err) => logError(label, err));
}

// Never X-Forwarded-For's first entry: a proxy that appends to that header leaves it exactly
// as the client sent it.
function clientInfo(req: Request): ClientInfo {
  const ip = CLIENT_IP_HEADER ? req.get(CLIENT_IP_HEADER) : req.socket.remoteAddress;
  return { ipAddress: ip ?? null, userAgent: req.get("user-agent") ?? null };
}

// Read the error code, never the message: "unique" or "duplicate" in a message can come from
// something else entirely, user input included. P2002 is Prisma's unique-constraint code.
function isUniqueViolation(err: unknown): boolean {
  return err instanceof Prisma.PrismaClientKnownRequestError && err.code === "P2002";
}

// The code does not say which constraint, and where Prisma puts its name (`meta`) differs
// between versions and adapters, so sign-up asks the table about the one it cares about.
async function emailExists(email: string): Promise<boolean> {
  return (await prisma.user.count({ where: { email } })) > 0;
}

// Canonicalize before validating (CWE-180): NFKC first, so a homoglyph such as a
// fullwidth ＠ (U+FF20) is folded before the single-@ check runs, and the string we
// validate is the exact string we store and mail — a mailer that normalizes on its
// own must never see something different from what we checked. Non-ASCII is then
// rejected outright: this reference does not support internationalized addresses.
function normalizeEmail(raw: unknown): string | null {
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

function isValidEmail(email: string): boolean {
  return email.length <= 254 && EMAIL_SHAPE.test(email);
}

interface Mail {
  to: string;
  subject: string;
  text: string;
}

// This reference ships no mail transport. Point this at your provider (SES, Resend,
// Postmark, ...) before using any of this: the raw token is never persisted, so a link
// that is not delivered cannot be recovered from the database.
const sendMail = null as ((mail: Mail) => Promise<void>) | null;

if (!sendMail) {
  // Say so once at boot, and never print the link instead: a logged token is a live credential.
  console.warn("[auth] No mail transport: nobody can confirm an address, so nobody can sign in.");
}

async function sendVerifyEmailLink(to: string, token: string): Promise<void> {
  await sendMail?.({
    to,
    subject: "Confirm your email address",
    // The link activates the password chosen at sign-up, whoever chose it, so say so
    text: `Someone created an account with this address and a password. If that was you, confirm it: ${APP_URL}/verify-email?token=${token}\nIf it was not you, do not open the link.`,
  });
}

async function sendPasswordResetLink(to: string, token: string): Promise<void> {
  await sendMail?.({
    to,
    subject: "Reset your password",
    text: `Choose a new password: ${APP_URL}/reset-password?token=${token}`,
  });
}

async function sendFinishSignUpLink(to: string, token: string): Promise<void> {
  await sendMail?.({
    to,
    subject: "Choose a password to finish signing up",
    text: `Choose a password to finish signing up: ${APP_URL}/reset-password?token=${token}\nIf you did not sign up, ignore this mail.`,
  });
}

// The other half of the opaque sign-up. The response cannot say "already registered", so the
// mailbox does; without this a returning owner waits for a link that never comes.
async function sendAlreadyRegisteredNotice(to: string): Promise<void> {
  await sendMail?.({
    to,
    subject: "You already have an account",
    text: `Someone tried to sign up with this address, which already has an account.\nSign in: ${APP_URL}/sign-in\nForgot your password: ${APP_URL}/forgot-password`,
  });
}

async function sendPasswordChangedNotice(to: string): Promise<void> {
  await sendMail?.({
    to,
    subject: "Your password was reset",
    text: `Your password was reset and every device was signed out.\nIf this was not you, reset it again: ${APP_URL}/forgot-password`,
  });
}

// For session and link tokens alike, only this hash is stored, so a leaked database holds nothing
// usable. The raw token lives solely in the sign-in response or the emailed link. A fast hash is
// enough because every token is 32 random bytes: there is nothing to guess.
function hashToken(token: string): string {
  return crypto.createHash("sha256").update(token).digest("hex");
}

// Every transaction that changes an existing user's credentials, tokens or sessions starts by
// locking the user row, here or with FOR SHARE in completeSignIn. One common first lock makes them
// take turns instead of deadlocking. NO KEY, because a plain FOR UPDATE also blocks the
// foreign-key check of every concurrent insert that points at this user.
async function lockUser(tx: Prisma.TransactionClient, userId: string): Promise<void> {
  await tx.$queryRaw`SELECT "id" FROM "User" WHERE "id" = ${userId} FOR NO KEY UPDATE`;
}

// Ends what could let someone back in without the new password. Call it after lockUser and the
// credential write, in the same transaction. A password change (which keeps the calling session), a
// ban and any other credential strip call it too, once the build has them: with a list of their
// own, the row that one list forgot is the way back in. Each installed feature adds its rows above
// the sessions, in the order of "What a new password ends" in SKILL.md, which also says what a
// verified account keeps.
async function revokeAccess(tx: Prisma.TransactionClient, userId: string): Promise<void> {
  await tx.verificationToken.deleteMany({ where: { userId, consumedAt: null } });
  await tx.session.deleteMany({ where: { userId } });
}

// Issues a fresh link token and returns the raw value for the email. Outstanding tokens
// for the same user and purpose are dropped so only the newest link works. Call it in a
// transaction: without the lock, two overlapping requests each miss the other's token and leave
// two working links, and a request can deadlock with a reset.
async function issueVerificationToken(
  tx: Prisma.TransactionClient,
  userId: string,
  email: string,
  purpose: TokenPurpose,
  ttlMs: number,
): Promise<string> {
  const token = crypto.randomBytes(32).toString("base64url");

  await lockUser(tx, userId);
  await tx.verificationToken.deleteMany({ where: { userId, purpose } });
  await tx.verificationToken.create({
    data: {
      userId,
      purpose,
      email,
      tokenHash: hashToken(token),
      expiresAt: new Date(Date.now() + ttlMs),
    },
  });

  return token;
}

// For an address that nobody has confirmed yet: retires its links and mails one to choose a
// password. Never another confirmation link, because whoever asks may not be the one whose password
// is on the row. A stranger may have signed up with this address before its owner did, and
// confirming would activate the stranger's password; the reset replaces it and strips the row.
// Returns false, and sends nothing, when there is no unconfirmed row.
async function mailFinishSignUpLink(email: string): Promise<boolean> {
  const token = await prisma.$transaction(async (tx) => {
    // Checked by the statement that takes the lock, so a confirmation that commits first wins
    const [user] = await tx.$queryRaw<{ id: string }[]>`
      SELECT "id" FROM "User" WHERE "email" = ${email} AND NOT "emailVerified" FOR NO KEY UPDATE`;
    if (!user) return null;

    await tx.verificationToken.deleteMany({
      where: { userId: user.id, purpose: "verify-email" },
    });
    return issueVerificationToken(tx, user.id, email, "password-reset", PASSWORD_RESET_TTL_MS);
  });
  if (!token) return false;

  await sendFinishSignUpLink(email, token);
  return true;
}

// How the caller proved who they are, with whatever names the row that proved it. A new sign-in
// feature adds its kind here ({ kind: "passkey", passkeyId }, { kind: "oauth", providerId,
// accountId }, ...) and calls completeSignIn; it never inserts a session itself.
type SignInMethod = { kind: "password"; verifiedHash: string };

interface ClientInfo {
  ipAddress: string | null;
  userAgent: string | null;
}

interface SignedIn {
  user: { id: string; email: string; name: string | null };
  token: string;
}

// The raw insert. Only completeSignIn may call it. Returns the raw token, which exists nowhere
// else.
async function createSession(
  tx: Prisma.TransactionClient,
  userId: string,
  client: ClientInfo,
  authenticatedAt?: Date,
): Promise<string> {
  const token = crypto.randomBytes(32).toString("base64url");
  const now = Date.now();

  await tx.session.create({
    data: {
      userId,
      tokenHash: hashToken(token),
      expiresAt: new Date(now + SESSION_TTL_MS),
      authenticatedAt: authenticatedAt ?? new Date(now),
      ...client,
    },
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
async function completeSignIn(
  tx: Prisma.TransactionClient,
  userId: string,
  method: SignInMethod,
  client: ClientInfo,
  authenticatedAt?: Date,
): Promise<SignedIn | null> {
  // Lock the user row before the credential row, the same order the reset takes them in
  const [user] = await tx.$queryRaw<
    { id: string; email: string; name: string | null; emailVerified: boolean }[]
  >`SELECT "id", "email", "name", "emailVerified" FROM "User" WHERE "id" = ${userId} FOR SHARE`;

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

    const [credential] = await tx.$queryRaw<{ passwordHash: string | null }[]>`
      SELECT "passwordHash" FROM "Account"
      WHERE "providerId" = 'credential' AND "accountId" = ${userId} FOR SHARE`;
    if (credential?.passwordHash !== method.verifiedHash) return null;
  }

  // A build with two-factor auth returns a challenge here, for every method that does not
  // already satisfy it, and inserts nothing

  const token = await createSession(tx, user.id, client, authenticatedAt);
  return { user: { id: user.id, email: user.email, name: user.name }, token };
}

// Both outcomes of sign-up answer with exactly this. There is no user and no token in it: a
// made-up token would itself be the oracle, since one GET /session tells it from a real one.
// So sign-up cannot also sign the user in; they do that after confirming the address.
const CHECK_EMAIL = { status: "check_email" };

// bcrypt reads only 72 bytes and bcryptjs drops the rest silently, so the upper bound is in
// bytes: two long passwords that share a prefix must not open the same account.
function isValidPassword(password: unknown): password is string {
  return (
    typeof password === "string" && password.length >= 8 && Buffer.byteLength(password, "utf8") <= 72
  );
}

// Rate limit it per address and per IP: like the two send routes below, it mails on demand.
router.post("/sign-up", handle(async (req, res) => {
  const { email: rawEmail, password, name } = (req.body ?? {}) as SignUpBody;
  // Canonicalize before validating, so lookups and the unique constraint see one
  // spelling per address
  const email = normalizeEmail(rawEmail);

  if (!email || !isValidEmail(email) || !isValidPassword(password)) {
    return res.status(400).json({ error: "Invalid email or password (8 characters to 72 bytes)" });
  }

  // Always hash the password to prevent timing-based email enumeration
  const passwordHash = await bcrypt.hash(password, BCRYPT_COST);
  // Generate the user id up front so the credential account can reference it
  const userId = crypto.randomUUID();

  let verifyToken: string;
  try {
    // One transaction: a user row stored without its credential would hold the address while
    // nobody can sign in to it, and every retry would look like a duplicate
    verifyToken = await prisma.$transaction(async (tx) => {
      await tx.user.create({
        data: {
          id: userId,
          email,
          name: typeof name === "string" ? name : null,
          accounts: {
            create: { providerId: "credential", accountId: userId, passwordHash },
          },
        },
      });
      return issueVerificationToken(tx, userId, email, "verify-email", VERIFY_EMAIL_TTL_MS);
    });
  } catch (err: unknown) {
    // Only a taken email gets the duplicate reply. Anything else is a real failure, and calling
    // it a duplicate would turn an outage into "check your email" with no account behind it.
    if (!isUniqueViolation(err) || !(await emailExists(email))) throw err;

    inBackground("duplicate sign-up mail", async () => {
      if (!(await mailFinishSignUpLink(email))) await sendAlreadyRegisteredNotice(email);
    });
    return res.status(200).json(CHECK_EMAIL);
  }

  // Sent after the account is committed: a mail outage must not roll the sign-up back. A
  // failure here is not fatal: /verify-email/send mails another way in.
  inBackground("verification mail", () => sendVerifyEmailLink(email, verifyToken));
  return res.status(200).json(CHECK_EMAIL);
}));

router.post("/sign-in", handle(async (req, res) => {
  const { email: rawEmail, password } = (req.body ?? {}) as SignInBody;
  // Canonicalize the email the same way sign-up does before the lookup
  const email = normalizeEmail(rawEmail);

  // Before the lookup, so a malformed body fails the same way for known and unknown addresses
  if (!email || typeof password !== "string") {
    return res.status(401).json({ error: "Invalid credentials" });
  }

  const user = await prisma.user.findUnique({
    where: { email },
    include: { accounts: { where: { providerId: "credential" } } },
  });
  const passwordHash = user?.accounts[0]?.passwordHash;

  // Exactly one bcrypt run on every path. bcryptjs also cuts what it compares at 72 bytes, so
  // anything longer would match on its prefix; no stored password is longer.
  const valid =
    (await bcrypt.compare(password, passwordHash ?? DUMMY_PASSWORD_HASH)) &&
    Buffer.byteLength(password, "utf8") <= 72;

  // An unconfirmed address gets the same 401 as a wrong password. "Confirm your email first"
  // would answer the question sign-up refused to, so the sign-in page shows everyone a
  // "did not get the link?" action (/verify-email/send) instead.
  if (!user || !passwordHash || !valid || !user.emailVerified) {
    return res.status(401).json({ error: "Invalid credentials" });
  }

  const method = { kind: "password", verifiedHash: passwordHash } as const;
  const signedIn = await prisma.$transaction((tx) =>
    completeSignIn(tx, user.id, method, clientInfo(req)),
  );
  if (!signedIn) {
    return res.status(401).json({ error: "Invalid credentials" });
  }

  return res.json(signedIn);
}));

router.get("/session", handle(async (req, res) => {
  const token = req.headers.authorization?.replace("Bearer ", "");
  if (!token) {
    return res.status(401).json({ error: "Unauthorized" });
  }

  const session = await prisma.session.findUnique({
    where: { tokenHash: hashToken(token) },
    include: { user: { select: { id: true, email: true, name: true } } },
  });

  // The ban check from completeSignIn goes here as well
  if (!session || session.expiresAt < new Date()) {
    return res.status(401).json({ error: "Unauthorized" });
  }

  return res.json({ user: session.user, expiresAt: session.expiresAt });
}));

router.post("/sign-out", handle(async (req, res) => {
  const token = req.headers.authorization?.replace("Bearer ", "");
  if (token) {
    // The delete decides the answer. No row is fine, the session is already gone; an error
    // becomes a 500 in handle(), because "signed out" must not be said of a live token.
    await prisma.session.deleteMany({ where: { tokenHash: hashToken(token) } });
  }
  return res.json({ success: true });
}));

// Sign-up mails the only confirmation link; this route is for people whose link is lost or expired.
// Rate limit it per address and per IP (3/hour is reasonable), because it sends mail on demand,
// in a bucket of its own: it mails nothing to a confirmed address, so sharing one with
// /password-reset/request would let a stranger use up the owner's resets unnoticed.
router.post("/verify-email/send", handle(async (req, res) => {
  const { email: rawEmail } = (req.body ?? {}) as EmailBody;
  // Canonicalize the email the same way sign-up does before the lookup
  const email = normalizeEmail(rawEmail);

  if (!email) {
    return res.status(400).json({ error: "Email is required" });
  }

  inBackground("finish sign-up mail", () => mailFinishSignUpLink(email));

  // Always the same 200 — an unknown address must be indistinguishable from a known one
  return res.json(OK);
}));

router.post("/verify-email/confirm", handle(async (req, res) => {
  const { token } = (req.body ?? {}) as VerifyEmailConfirmBody;

  if (typeof token !== "string" || !token) {
    return res.status(400).json({ error: "Invalid or expired token" });
  }

  // Look up by the hash — the raw token only ever existed inside the emailed link
  const row = await prisma.verificationToken.findUnique({
    where: { tokenHash: hashToken(token) },
  });

  // Match the purpose, or a password-reset link is redeemable as an email confirmation
  if (!row || row.purpose !== "verify-email") {
    return res.status(400).json({ error: "Invalid or expired token" });
  }

  const verified = await prisma.$transaction(async (tx) => {
    // Before the token, or a reset that holds this user and is deleting this token deadlocks
    // with us
    await lockUser(tx, row.userId);

    // Consume with one conditional write and check the affected-row count. Find-then-update
    // lets two concurrent requests both redeem the same link.
    const consumed = await tx.verificationToken.updateMany({
      where: { id: row.id, consumedAt: null, expiresAt: { gt: new Date() } },
      data: { consumedAt: new Date() },
    });

    if (consumed.count !== 1) {
      return false;
    }

    // Bind the proof to the address it was issued for, and keep emailVerified itself out
    // of the guard — this write records a proof and authorizes nothing destructive. Zero
    // rows means the address changed after the link went out: discard the proof.
    const proved = await tx.user.updateMany({
      where: { id: row.userId, email: row.email },
      data: { emailVerified: true },
    });

    return proved.count === 1;
  });

  if (!verified) {
    return res.status(400).json({ error: "Invalid or expired token" });
  }

  // No credential strip here: this link was mailed by the very sign-up that set the
  // password, so it confirms that password instead of adopting a stranger's. A link that
  // anyone may request for any address must strip a row that was never confirmed.
  return res.json(OK);
}));

// Same contract as /verify-email/send, for any registered address. Rate limit it the same way.
router.post("/password-reset/request", handle(async (req, res) => {
  const { email: rawEmail } = (req.body ?? {}) as EmailBody;
  const email = normalizeEmail(rawEmail);

  if (!email) {
    return res.status(400).json({ error: "Email is required" });
  }

  const user = await prisma.user.findUnique({ where: { email }, select: { id: true } });
  if (user) {
    inBackground("password reset mail", async () => {
      const token = await prisma.$transaction((tx) =>
        issueVerificationToken(tx, user.id, email, "password-reset", PASSWORD_RESET_TTL_MS),
      );
      await sendPasswordResetLink(email, token);
    });
  }

  return res.json(OK);
}));

// Outcome of the reset transaction — a rolled-back throw would also lose the consume,
// so the branches report back instead of throwing
type ResetOutcome = "ok" | "invalid-token" | "user-changed";

router.post("/password-reset/confirm", handle(async (req, res) => {
  const { token, password } = (req.body ?? {}) as PasswordResetConfirmBody;

  // Validate the new password *before* touching the token — a rejected password must
  // not burn the link, or the user needs a whole new email to try again
  if (typeof token !== "string" || !token || !isValidPassword(password)) {
    return res.status(400).json({ error: "Invalid token or password (8 characters to 72 bytes)" });
  }

  const row = await prisma.verificationToken.findUnique({
    where: { tokenHash: hashToken(token) },
  });

  // Refuse a dead token before paying for a hash. This read decides nothing else: the
  // conditional write below is still what picks the one winner.
  if (
    !row ||
    row.purpose !== "password-reset" ||
    row.consumedAt !== null ||
    row.expiresAt <= new Date()
  ) {
    return res.status(400).json({ error: "Invalid or expired token" });
  }

  // Hash before the consume as well (and run the breach check here, if the build has one):
  // everything fallible or slow belongs on this side of it
  const passwordHash = await bcrypt.hash(password, BCRYPT_COST);

  // One transaction: an error leaves the old password, the old sessions and a usable link,
  // never a new password with the attacker's session still alive.
  const outcome: ResetOutcome = await prisma.$transaction(async (tx) => {
    // First, whatever the user signs in with: completeSignIn locks this row for every method, so a
    // sign-in in progress either commits its session before the delete below or starts after us
    await lockUser(tx, row.userId);

    const consumed = await tx.verificationToken.updateMany({
      where: { id: row.id, consumedAt: null, expiresAt: { gt: new Date() } },
      data: { consumedAt: new Date() },
    });

    if (consumed.count !== 1) {
      return "invalid-token";
    }

    // The verified flip is the gate here, so the flag belongs in the guard alongside the
    // proven address: winning it is what authorizes the strip, and an already-verified
    // row must never be stripped — its credentials belong to the owner who proved it.
    const claimed = await tx.user.updateMany({
      where: { id: row.userId, email: row.email, emailVerified: false },
      // Whoever planted the row may have written its name and image
      data: { emailVerified: true, name: null, image: null },
    });

    if (claimed.count === 1) {
      // This reset is the first proof of mailbox control the row has ever had, so
      // nothing it carries was proven by anyone — drop every credential Account and
      // write the new password into a fresh one.
      await tx.account.deleteMany({ where: { userId: row.userId } });
      await tx.account.create({
        data: {
          userId: row.userId,
          providerId: "credential",
          accountId: row.userId,
          passwordHash,
        },
      });
    } else {
      // Nothing flipped: already verified, gone, or re-addressed. The same write without the
      // flag tells them apart.
      const current = await tx.user.updateMany({
        where: { id: row.userId, email: row.email },
        data: { emailVerified: true },
      });

      // Row gone, or re-addressed while the link sat in the mailbox: the proof says
      // nothing about it. The consume stands so the stale link cannot be retried.
      if (current.count !== 1) {
        return "user-changed";
      }

      // Already verified — update the credential in place, keyed on the full
      // (providerId, accountId) tuple so no other provider's ID space can collide
      await tx.account.upsert({
        where: { providerId_accountId: { providerId: "credential", accountId: row.userId } },
        update: { passwordHash },
        create: {
          userId: row.userId,
          providerId: "credential",
          accountId: row.userId,
          passwordHash,
        },
      });
    }

    // A reset is the remedy for a compromised account, so no session and no link of the
    // attacker's may survive it. None is minted either — the user signs in again.
    await revokeAccess(tx, row.userId);

    return "ok";
  });

  if (outcome !== "ok") {
    return res.status(400).json({ error: "Invalid or expired token" });
  }

  inBackground("password changed notice", () => sendPasswordChangedNotice(row.email));

  return res.json(OK);
}));

export default router;
