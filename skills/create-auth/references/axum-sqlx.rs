// Reference: Rust + Axum + sqlx + PostgreSQL
// This shows the complete auth implementation pattern for Rust.

// --- Cargo.toml dependencies ---
// axum = "0.8"
// sqlx = { version = "0.8.4", features = ["runtime-tokio", "postgres", "uuid", "chrono"] }
// argon2 = "0.5"
// uuid = { version = "1", features = ["v4"] }
// chrono = { version = "0.4", features = ["serde"] }
// serde = { version = "1", features = ["derive"] }
// serde_json = "1"
// rand = "0.8"
// hex = "0.4"
// sha2 = "0.10"
// tokio = { version = "1", features = ["full"] }
// tracing = "0.1"   (main installs a subscriber, or every log line below goes nowhere)

use axum::{
    extract::{rejection::JsonRejection, ConnectInfo, FromRequest, Json, Request, State},
    http::{header::CACHE_CONTROL, HeaderMap, HeaderValue, StatusCode},
    middleware::map_response,
    response::{IntoResponse, Response},
    routing::{get, post},
    BoxError, Router,
};
use chrono::{DateTime, Duration, Utc};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool};
use std::{
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
};
use uuid::Uuid;

// --- models ---
//
// Every DateTime<Utc> is a timestamptz column; sqlx refuses to decode a zone-less TIMESTAMP
// into it. A session row also has authenticated_at timestamptz NOT NULL DEFAULT now(): when
// the user last proved who they are, and the only column a freshness check ("sudo mode") may
// read. Rotating a session copies it unchanged; if freshness came from created_at, any
// rotation would make a stolen old session fresh.
//
// A session row holds token_hash text NOT NULL UNIQUE, the SHA-256 of the raw token. The raw
// token exists only in the sign-in response, so a leaked database holds no usable session.

#[derive(sqlx::FromRow, Serialize, Clone)]
pub struct User {
    pub id: String,
    pub email: String,
    pub name: Option<String>,
    pub image: Option<String>,
    pub email_verified: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

// One table serves both flows; `purpose` keeps them apart and is matched at redemption, or
// a reset link is redeemable as an email confirmation. Only the SHA-256 of the token is
// stored — the raw value exists solely inside the emailed link. `email` records the address
// the token was issued for, so an address changed afterwards cannot inherit the proof.
#[derive(sqlx::FromRow)]
pub struct VerificationToken {
    pub id: String,
    pub user_id: String,
    pub purpose: String,
    pub email: String,
    pub token_hash: String,
    pub expires_at: DateTime<Utc>,
    pub consumed_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Serialize)]
pub struct UserResponse {
    pub id: String,
    pub email: String,
    pub name: Option<String>,
}

impl From<User> for UserResponse {
    fn from(u: User) -> Self {
        Self {
            id: u.id,
            email: u.email,
            name: u.name,
        }
    }
}

// --- request/response types ---

#[derive(Deserialize)]
pub struct SignUpRequest {
    pub email: String,
    pub password: String,
    pub name: Option<String>,
}

#[derive(Deserialize)]
pub struct SignInRequest {
    pub email: String,
    pub password: String,
}

// Both mail-sending routes take the address alone and answer identically whether or not it
// has an account, so there is nothing to distinguish their request shapes either.
#[derive(Deserialize)]
pub struct VerifyEmailSendRequest {
    pub email: String,
}

#[derive(Deserialize)]
pub struct VerifyEmailConfirmRequest {
    pub token: String,
}

#[derive(Deserialize)]
pub struct PasswordResetRequest {
    pub email: String,
}

#[derive(Deserialize)]
pub struct PasswordResetConfirmRequest {
    pub token: String,
    pub password: String,
}

#[derive(Serialize)]
pub struct AuthResponse {
    pub user: UserResponse,
    pub token: String,
}

#[derive(Serialize)]
pub struct SessionResponse {
    pub user: UserResponse,
    pub expires_at: DateTime<Utc>,
}

#[derive(Serialize)]
pub struct ErrorResponse {
    pub error: String,
}

#[derive(Serialize)]
pub struct SuccessResponse {
    pub success: bool,
}

// --- state ---

pub struct Mail {
    pub to: String,
    pub subject: String,
    pub text: String,
}

pub type MailFuture = Pin<Box<dyn Future<Output = Result<(), BoxError>> + Send>>;
pub type Mailer = Arc<dyn Fn(Mail) -> MailFuture + Send + Sync>;

// Filled in by main, once, at boot.
pub struct AuthConfig {
    // The public origin emailed links are built on (APP_BASE_URL). Never derive it from the
    // request's Host, which the caller controls.
    pub base_url: String,
    // The one header your proxy overwrites on every request (CLIENT_IP_HEADER, for example
    // "x-real-ip"). None means no proxy: use the socket address.
    pub client_ip_header: Option<String>,
    // Hands one message to the project's mail transport (SES, Postmark, an SMTP client).
    // Accounts cannot be confirmed, and so cannot sign in, until it is set.
    pub mailer: Option<Mailer>,
}

#[derive(Clone)]
pub struct AuthState {
    pool: PgPool,
    config: Arc<AuthConfig>,
    dummy_hash: Arc<str>,
}

impl AuthState {
    pub fn new(pool: PgPool, config: AuthConfig) -> Result<Self, argon2::password_hash::Error> {
        // Sign-in verifies against this when there is no stored hash. It is generated here
        // rather than pasted in as a constant, so it always parses and always has the cost of
        // the real ones.
        let dummy_hash = hash_password(&generate_token())?;
        if config.mailer.is_none() {
            tracing::warn!("auth: no mail transport configured; confirmation and reset links are not delivered, so new accounts cannot sign in");
        }
        Ok(Self { pool, config: Arc::new(config), dummy_hash: dummy_hash.into() })
    }

    async fn send_mail(&self, to: &str, subject: &str, text: String) -> Result<(), BoxError> {
        let Some(mailer) = &self.config.mailer else {
            return Err("no mail transport configured".into());
        };
        mailer(Mail { to: to.to_string(), subject: subject.to_string(), text }).await
    }

    // The emailed link is the only place a raw verification token ever goes. It must never be
    // logged: the database holds only a hash, so a log line would be a live credential.
    fn token_link(&self, path: &str, raw_token: &str) -> String {
        format!("{}/{path}?token={raw_token}", self.config.base_url.trim_end_matches('/'))
    }

    async fn send_verify_email_link(&self, email: &str, raw_token: &str) -> Result<(), BoxError> {
        let link = self.token_link("verify-email", raw_token);
        // The link activates the password chosen at sign-up, whoever chose it, so say so.
        let text = format!(
            "Someone created an account with this address and a password. If that was you, confirm it:\n{link}\nIf it was not you, do not open the link."
        );
        self.send_mail(email, "Confirm your email address", text).await
    }

    // Mails the owner of an unconfirmed address a link to choose a password, and returns false if
    // no unconfirmed account holds the address. It is a password-reset link, never a second
    // confirmation link: a stranger may have signed up with this address first, and a confirmation
    // would activate the stranger's password, while the reset replaces it. For the same reason the
    // first confirmation link stops working here.
    async fn send_finish_sign_up_link(&self, email: &str) -> Result<bool, BoxError> {
        let mut tx = self.pool.begin_with(BEGIN).await?;
        // The lock and the check are one statement: if a confirmation holds the row, this waits
        // for it and then finds no unconfirmed row.
        let row = sqlx::query_as::<_, (String,)>(
            "SELECT id FROM users WHERE email = $1 AND email_verified = false FOR NO KEY UPDATE"
        )
        .bind(email)
        .fetch_optional(&mut *tx).await?;
        let Some((user_id,)) = row else { return Ok(false) };

        sqlx::query("DELETE FROM verification_tokens WHERE user_id = $1 AND purpose = $2")
            .bind(&user_id).bind(PURPOSE_VERIFY_EMAIL)
            .execute(&mut *tx).await?;
        let raw_token = issue_verification_token(
            &mut tx, &user_id, email, PURPOSE_PASSWORD_RESET, Duration::minutes(PASSWORD_RESET_DURATION_MINUTES),
        ).await?;
        tx.commit().await?; // before the mail: no lock or connection is held while the provider is slow

        let link = self.token_link("reset-password", &raw_token);
        let text = format!(
            "Someone signed up with this address. If that was you, choose a password to finish signing up:\n{link}\nIf it was not you, ignore this mail."
        );
        self.send_mail(email, "Finish signing up", text).await?;
        Ok(true)
    }

    // The address to record on a session, or None when it is unknown. Behind a proxy that is
    // the single header the proxy overwrites, never the first entry of X-Forwarded-For: a
    // proxy that appends leaves that entry exactly as the client sent it.
    fn client_ip(&self, headers: &HeaderMap, addr: SocketAddr) -> Option<String> {
        let ip: IpAddr = match &self.config.client_ip_header {
            Some(name) => headers.get(name.as_str())?.to_str().ok()?.trim().parse().ok()?,
            None => addr.ip(),
        };
        Some(ip.to_string())
    }
}

// --- helpers ---

fn generate_token() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill(&mut bytes);
    hex::encode(bytes)
}

// argon2 takes any length; the cap only stops a huge body from buying a huge hash. The minimum
// counts characters, the cap bytes.
fn is_valid_password(password: &str) -> bool {
    password.chars().count() >= 8 && password.len() <= 1024
}

fn hash_password(password: &str) -> Result<String, argon2::password_hash::Error> {
    use argon2::{password_hash::SaltString, Argon2, PasswordHasher};
    let salt = SaltString::generate(&mut rand::thread_rng());
    let hash = Argon2::default().hash_password(password.as_bytes(), &salt)?;
    Ok(hash.to_string())
}

fn verify_password(password: &str, hash: &str) -> bool {
    use argon2::{Argon2, PasswordHash, PasswordVerifier};
    let Ok(parsed) = PasswordHash::new(hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

// The only form of a session or verification token that ever reaches the database. Lookups go
// by this hash.
fn hash_token(token: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(token.as_bytes()))
}

// Canonicalize before validating (CWE-180): trim, then lowercase, and the string that
// passes `is_valid_email` is the exact string we store and mail. std has no NFKC, so
// instead of folding homoglyphs such as a fullwidth ＠ (U+FF20) we reject every
// non-ASCII byte that survives trim + lowercase in `is_valid_email` — this reference
// does not support internationalized addresses.
fn normalize_email(raw: &str) -> String {
    raw.trim().to_lowercase()
}

// Strict lowercase RFC 5322 dot-atom on both sides — no quotes, comments, angle
// brackets, commas, spaces, or non-ASCII — so no mail library can re-parse the string
// we validated into a different recipient. Exactly one '@', ≤ 254 bytes. Uppercase is
// rejected on purpose: the validator then fails closed on anything that skipped
// `normalize_email`. IP-literal domains (`user@[127.0.0.1]`) are not accepted.
fn is_valid_email(email: &str) -> bool {
    if email.len() > 254 {
        return false;
    }
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    is_dot_atom(local, is_atext) && is_dot_atom(domain, is_label_byte)
}

// Non-empty runs of bytes accepted by `ok`, joined by single dots.
fn is_dot_atom(s: &str, ok: fn(u8) -> bool) -> bool {
    !s.is_empty() && s.split('.').all(|part| !part.is_empty() && part.bytes().all(ok))
}

fn is_atext(c: u8) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit() || b"!#$%&'*+/=?^_`{|}~-".contains(&c)
}

fn is_label_byte(c: u8) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-'
}

const SESSION_DURATION_DAYS: i64 = 7;

const PURPOSE_VERIFY_EMAIL: &str = "verify-email";
const PURPOSE_PASSWORD_RESET: &str = "password-reset";
const VERIFY_EMAIL_DURATION_HOURS: i64 = 24;
const PASSWORD_RESET_DURATION_MINUTES: i64 = 30;

// Starts every transaction in this file. The level is pinned because the database's default may
// be stricter: at REPEATABLE READ a password reset that waited for a sign-in does not see the
// session it inserted, and leaves it alive.
const BEGIN: &str = "BEGIN ISOLATION LEVEL READ COMMITTED";

// Drops the user's outstanding tokens for this purpose and issues one fresh 32-byte token.
// Only its SHA-256 is stored; the raw value is returned to the caller, goes straight into the
// emailed link, and is never written down. Call it in a transaction: it locks the user row
// first. Without that, two overlapping requests each miss the other's token and leave two
// working links, and a request can deadlock with a reset.
async fn issue_verification_token(
    conn: &mut PgConnection,
    user_id: &str,
    email: &str,
    purpose: &str,
    ttl: Duration,
) -> Result<String, sqlx::Error> {
    sqlx::query("SELECT id FROM users WHERE id = $1 FOR NO KEY UPDATE")
        .bind(user_id)
        .execute(&mut *conn).await?;
    sqlx::query("DELETE FROM verification_tokens WHERE user_id = $1 AND purpose = $2")
        .bind(user_id).bind(purpose)
        .execute(&mut *conn).await?;

    let raw_token = generate_token();
    let now = Utc::now();
    sqlx::query(
        "INSERT INTO verification_tokens (id, user_id, purpose, email, token_hash, expires_at, consumed_at, created_at) VALUES ($1, $2, $3, $4, $5, $6, NULL, $7)"
    )
    .bind(Uuid::new_v4().to_string()).bind(user_id).bind(purpose).bind(email)
    .bind(hash_token(&raw_token)).bind(now + ttl).bind(now)
    .execute(&mut *conn).await?;

    Ok(raw_token)
}

// Locks the user row a verification token belongs to; false means the token is unknown. Call it
// first in any transaction that spends a token: every transaction here locks the user row before
// that user's other rows. If a confirmation took its token first, a reset that holds the user and
// deletes that token would deadlock with it. NO KEY: a plain FOR UPDATE also blocks the
// foreign-key check of every insert that references the user.
async fn lock_token_owner(conn: &mut PgConnection, token_hash: &str) -> Result<bool, sqlx::Error> {
    let user = sqlx::query(
        "SELECT id FROM users WHERE id = (SELECT user_id FROM verification_tokens WHERE token_hash = $1) FOR NO KEY UPDATE"
    )
    .bind(token_hash)
    .fetch_optional(conn).await?;
    Ok(user.is_some())
}

// Runs work that only happens for some addresses. Doing it before the response would reveal
// which ones: by latency while the mail provider is slow, by status code while it is down. So
// the response never waits for it and never learns how it went; failures are logged. A
// spawned task dies with the process: use a durable queue if a mail lost during a deploy
// matters.
fn in_background(task: &'static str, work: impl Future<Output = Result<(), BoxError>> + Send + 'static) {
    tokio::spawn(async move {
        match tokio::time::timeout(std::time::Duration::from_secs(30), work).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => tracing::error!(task, %err, "auth: background task failed"),
            Err(_) => tracing::error!(task, "auth: background task timed out"),
        }
    });
}

// The name PostgreSQL gives a UNIQUE constraint on users.email. If the migration names it
// differently, change it here, or duplicates turn into 500s.
const USERS_EMAIL_KEY: &str = "users_email_key";

// Reads the driver's error kind and constraint name, never the message. Only the email
// constraint earns the duplicate-email reply; an outage or any other violation must not be
// reported to the user as a sign-up that worked.
fn is_duplicate_email(err: &sqlx::Error) -> bool {
    err.as_database_error()
        .is_some_and(|db| db.is_unique_violation() && db.constraint() == Some(USERS_EMAIL_KEY))
}

fn error_json(status: StatusCode, msg: &str) -> impl IntoResponse {
    (status, Json(ErrorResponse { error: msg.to_string() }))
}

// Logs the cause and answers a generic 500. A sqlx server error prints its message, not the
// bound parameters; a wrapper that prints those would put tokens and addresses in the log.
fn server_error(op: &str, err: impl std::fmt::Display) -> Response {
    tracing::error!(%err, "auth: {op}");
    error_json(StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response()
}

// `Json`, except that a malformed body, a missing field or a wrong type is a 400 in the same JSON
// shape as every other error. Axum's own rejection is plain text that quotes the parser.
struct JsonBody<T>(T);

impl<S, T> FromRequest<S> for JsonBody<T>
where
    S: Send + Sync,
    Json<T>: FromRequest<S, Rejection = JsonRejection>,
{
    type Rejection = Response;

    async fn from_request(req: Request, state: &S) -> Result<Self, Response> {
        match Json::from_request(req, state).await {
            Ok(Json(body)) => Ok(Self(body)),
            Err(_) => Err(error_json(StatusCode::BAD_REQUEST, "invalid request body").into_response()),
        }
    }
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get("authorization")?
        .to_str()
        .ok()
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|s| s.to_string())
}

fn extract_user_agent(headers: &HeaderMap) -> Option<String> {
    headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
}

// --- router ---

// Serve the app with `into_make_service_with_connect_info::<SocketAddr>()`. Sign-in extracts
// `ConnectInfo`, and under a plain `axum::serve(listener, app)` every sign-in is a 500.
pub fn auth_router(state: AuthState) -> Router {
    Router::new()
        .route("/sign-up", post(sign_up))
        .route("/sign-in", post(sign_in))
        .route("/session", get(get_session))
        .route("/sign-out", post(sign_out))
        .route("/verify-email/send", post(verify_email_send))
        .route("/verify-email/confirm", post(verify_email_confirm))
        .route("/password-reset/request", post(password_reset_request))
        .route("/password-reset/confirm", post(password_reset_confirm))
        .layer(map_response(no_store))
        .with_state(state)
}

// Covers every auth response, errors and rejected bodies included, so no handler can forget it.
// Without it the browser disk-caches GET /session and keeps replaying "signed in" with a stale
// profile after the session has expired server-side.
async fn no_store(mut res: Response) -> Response {
    res.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

// --- the one way in ---

// How the caller proved who the user is. Add a variant per sign-in method.
enum SignInMethod<'a> {
    // Carries the stored hash the password was just checked against.
    Password { verified_hash: &'a str },
}

// The only way a session comes to exist: every sign-in method proves who the user is, then
// calls this. A check written into one handler instead is skipped by the next method somebody
// adds. None means refused — the user is gone, or the credential changed while it was being
// verified — and is answered like a wrong password.
//
// `authenticated_at` is the current time, except for a handoff or device code: that proves nothing
// new, so it passes the value of the session that issued or approved the code, or an old stolen
// session would make itself a fresh one. A handoff code also keeps the expiry of the session that
// issued it: add a parameter for that with the feature.
//
// It runs in the caller's transaction. Whatever else opens the account, such as a trusted device
// or a handoff code, is inserted by the caller after this returns and before the commit; a
// sign-in by a mailed link or code consumes it in the same transaction, before this. The token
// goes to the client only after the commit.
async fn complete_sign_in(
    conn: &mut PgConnection,
    user_id: &str,
    method: SignInMethod<'_>,
    authenticated_at: DateTime<Utc>,
    ip_address: Option<String>,
    user_agent: Option<String>,
) -> Result<Option<(User, String)>, sqlx::Error> {
    // FOR SHARE: a ban or deletion that commits first is seen here, and one that comes later
    // waits for this transaction and then finds the new session to delete.
    let user = sqlx::query_as::<_, User>(
        "SELECT id, email, name, image, email_verified, created_at, updated_at FROM users WHERE id = $1 FOR SHARE"
    )
    .bind(user_id)
    .fetch_optional(&mut *conn).await?;
    let Some(user) = user else { return Ok(None) };
    // This core build has no ban flag. If you add one, refuse a banned user here, and in
    // get_session too: it must answer 401 for a session the ban failed to delete.

    // Every method looks at the row that proved the sign-in again here, under the lock, and
    // refuses if it is gone or belongs to someone else. This build has only passwords: a provider
    // sign-in re-reads its accounts row FOR SHARE, a passkey does its conditional counter update,
    // and each variant carries what names the row. A link or code consumed in this transaction
    // needs nothing more.
    match method {
        // The hash was read before a slow verification, and a password reset may have
        // committed since; its DELETE FROM sessions cannot remove a session that does not
        // exist yet. So require the same hash again, under a lock. The reset locks the user row
        // first, as we did: either it committed before us and its new hash is visible here, or
        // it waits for us and then deletes the session we are about to insert.
        SignInMethod::Password { verified_hash } => {
            let current = sqlx::query_as::<_, (Option<String>,)>(
                "SELECT password_hash FROM accounts WHERE user_id = $1 AND provider_id = 'credential' FOR SHARE"
            )
            .bind(&user.id)
            .fetch_optional(&mut *conn).await?;
            if !matches!(current, Some((Some(hash),)) if hash == verified_hash) {
                return Ok(None);
            }
        }
    }
    // Nor does it have 2FA; if the user has it on and `method` does not already satisfy it,
    // return a challenge here and insert no session.

    let token = create_session(conn, &user.id, authenticated_at, ip_address, user_agent).await?;
    Ok(Some((user, token)))
}

// Inserts the row and returns the raw token, of which the row holds only the hash. Only
// complete_sign_in may call it.
async fn create_session(
    conn: &mut PgConnection,
    user_id: &str,
    authenticated_at: DateTime<Utc>,
    ip_address: Option<String>,
    user_agent: Option<String>,
) -> Result<String, sqlx::Error> {
    let token = generate_token();
    let now = Utc::now();
    sqlx::query(
        "INSERT INTO sessions (id, user_id, token_hash, ip_address, user_agent, expires_at, authenticated_at, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"
    )
    .bind(Uuid::new_v4().to_string()).bind(user_id).bind(hash_token(&token))
    .bind(ip_address).bind(user_agent)
    .bind(now + Duration::days(SESSION_DURATION_DAYS)).bind(authenticated_at).bind(now)
    .execute(conn).await?;
    Ok(token)
}

// --- handlers ---

// Answers a new and an already registered address with the same bytes. It creates no session:
// a token returned for a taken address would have to be fake, and one GET /session tells a
// fake token from a real one. The user signs in after confirming. Rate limit it: both branches
// send mail.
async fn sign_up(State(state): State<AuthState>, JsonBody(req): JsonBody<SignUpRequest>) -> Response {
    // Canonicalize email before validation and storage
    let email = normalize_email(&req.email);
    if !is_valid_email(&email) || !is_valid_password(&req.password) {
        return error_json(StatusCode::BAD_REQUEST, "invalid email or password (8 characters to 1024 bytes)").into_response();
    }

    // Always hash password to prevent timing-based email enumeration
    let password_hash = match hash_password(&req.password) {
        Ok(h) => h,
        Err(err) => return server_error("sign-up: hash password", err),
    };

    match create_user(&state.pool, &email, req.name.as_deref(), &password_hash).await {
        Ok(raw_token) => in_background("sign-up confirmation mail", async move {
            state.send_verify_email_link(&email, &raw_token).await
        }),
        // Tell the mailbox, not the caller, or an owner who forgot about the account waits for
        // a link that never comes. If nobody has confirmed the account yet, the mail is the link
        // to finish signing up instead.
        Err(err) if is_duplicate_email(&err) => in_background("sign-up duplicate notice", async move {
            if state.send_finish_sign_up_link(&email).await? {
                return Ok(());
            }
            let text = "Someone tried to sign up with this address, but it already has an account. \
                        If it was you, sign in, or reset your password if that does not work. \
                        Otherwise ignore this mail.";
            state.send_mail(&email, "You already have an account", text.to_string()).await
        }),
        Err(err) => return server_error("sign-up: create user", err),
    }

    Json(serde_json::json!({"status": "check_email"})).into_response()
}

// Stores the user, its credential and its confirmation token in one transaction and returns
// the raw token. A user row that committed without its credential would hold the address: every
// retry is answered as a duplicate and nobody can sign in. Every result is checked, because
// after an ignored failure PostgreSQL turns COMMIT into a rollback and sqlx still returns Ok.
async fn create_user(
    pool: &PgPool,
    email: &str,
    name: Option<&str>,
    password_hash: &str,
) -> Result<String, sqlx::Error> {
    let user_id = Uuid::new_v4().to_string();
    let now = Utc::now();
    let mut tx = pool.begin_with(BEGIN).await?;

    sqlx::query(
        "INSERT INTO users (id, email, name, email_verified, created_at, updated_at) VALUES ($1, $2, $3, false, $4, $4)"
    )
    .bind(&user_id).bind(email).bind(name).bind(now)
    .execute(&mut *tx).await?;

    // account_id for the credential provider is the user's own id.
    // The accounts table is UNIQUE on (provider_id, account_id).
    sqlx::query(
        "INSERT INTO accounts (id, user_id, account_id, provider_id, password_hash, created_at, updated_at) VALUES ($1, $2, $2, 'credential', $3, $4, $4)"
    )
    .bind(Uuid::new_v4().to_string()).bind(&user_id).bind(password_hash).bind(now)
    .execute(&mut *tx).await?;

    // Nothing else in a password-only build ever sets email_verified, and a row that proves
    // no identifier gets reaped, so sign-up issues the confirmation link itself.
    let raw_token = issue_verification_token(
        &mut tx, &user_id, email, PURPOSE_VERIFY_EMAIL, Duration::hours(VERIFY_EMAIL_DURATION_HOURS),
    ).await?;

    tx.commit().await?;
    Ok(raw_token)
}

// `JsonBody` rejects a non-string or missing password before the handler runs, so a malformed
// body fails the same way for known and unknown addresses.
async fn sign_in(
    State(state): State<AuthState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    JsonBody(req): JsonBody<SignInRequest>,
) -> Response {
    let email = normalize_email(&req.email);
    let row = sqlx::query_as::<_, (String, bool, Option<String>)>(
        "SELECT u.id, u.email_verified, a.password_hash FROM users u JOIN accounts a ON a.user_id = u.id WHERE u.email = $1 AND a.provider_id = 'credential'"
    )
    .bind(&email)
    .fetch_optional(&state.pool)
    .await;
    let credential = match row {
        Ok(Some((user_id, email_verified, Some(hash)))) => Some((user_id, email_verified, hash)),
        Ok(_) => None,
        Err(err) => return server_error("sign-in: look up credential", err),
    };

    // Exactly one verification on every path. Returning early for an unknown address skips the
    // slow part, and the difference in response time lists the registered ones.
    let hash = credential.as_ref().map_or(&*state.dummy_hash, |(_, _, hash)| hash);
    let password_matches = verify_password(&req.password, hash);

    // An unconfirmed address gets the same 401 as a wrong password: "confirm your email first"
    // would answer the question sign-up refuses to. The sign-in page shows everyone a "did not get
    // the link?" action instead, which calls /verify-email/send.
    let (user_id, verified_hash) = match credential {
        Some((user_id, true, hash)) if password_matches => (user_id, hash),
        _ => return error_json(StatusCode::UNAUTHORIZED, "invalid credentials").into_response(),
    };

    let method = SignInMethod::Password { verified_hash: &verified_hash };
    let ip_address = state.client_ip(&headers, addr);
    let signed_in = async {
        let mut tx = state.pool.begin_with(BEGIN).await?;
        let signed_in = complete_sign_in(&mut tx, &user_id, method, Utc::now(), ip_address, extract_user_agent(&headers)).await?;
        tx.commit().await?;
        Ok::<_, sqlx::Error>(signed_in)
    };
    match signed_in.await {
        Ok(Some((user, token))) => Json(AuthResponse { user: user.into(), token }).into_response(),
        Ok(None) => error_json(StatusCode::UNAUTHORIZED, "invalid credentials").into_response(),
        Err(err) => server_error("sign-in: complete", err),
    }
}

async fn get_session(State(state): State<AuthState>, headers: HeaderMap) -> Response {
    let Some(token) = extract_bearer_token(&headers) else {
        return error_json(StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    };

    let row = sqlx::query_as::<_, (String, String, Option<String>, DateTime<Utc>)>(
        "SELECT u.id, u.email, u.name, s.expires_at FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = $1"
    )
    .bind(hash_token(&token))
    .fetch_optional(&state.pool)
    .await;

    let (user_id, email, name, expires_at) = match row {
        Ok(Some(row)) => row,
        Ok(None) => return error_json(StatusCode::UNAUTHORIZED, "unauthorized").into_response(),
        // A store error is not "signed out": a client told 401 throws away a live token.
        Err(err) => return server_error("session: look up", err),
    };

    if expires_at < Utc::now() {
        return error_json(StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }

    Json(SessionResponse {
        user: UserResponse { id: user_id, email, name },
        expires_at,
    }).into_response()
}

async fn sign_out(State(state): State<AuthState>, headers: HeaderMap) -> Response {
    if let Some(token) = extract_bearer_token(&headers) {
        // Zero rows is success: the session is already gone. An error is not, because the
        // session is still live; say so and let the client keep its token and retry.
        if let Err(err) = sqlx::query("DELETE FROM sessions WHERE token_hash = $1")
            .bind(hash_token(&token))
            .execute(&state.pool)
            .await
        {
            return server_error("sign-out: delete session", err);
        }
    }
    Json(SuccessResponse { success: true }).into_response()
}

// For people whose confirmation link is lost or expired. Sign-up issues the only one; this route
// mails a link to choose a password instead (see send_finish_sign_up_link). Rate limit it per
// address and per IP (3 per hour is reasonable) — it sends mail on demand — in a bucket of its
// own: it mails nothing to a confirmed address, so sharing one with /password-reset/request would
// let a stranger use up the owner's resets unnoticed.
async fn verify_email_send(
    State(state): State<AuthState>,
    JsonBody(req): JsonBody<VerifyEmailSendRequest>,
) -> Response {
    let email = normalize_email(&req.email);

    // Always the same 200, sent without waiting for the lookup: a response that varied with
    // it, in content, status or time, would tell which addresses have an account.
    in_background("finish-sign-up link", async move {
        state.send_finish_sign_up_link(&email).await?;
        Ok(())
    });

    Json(SuccessResponse { success: true }).into_response()
}

async fn verify_email_confirm(
    State(state): State<AuthState>,
    JsonBody(req): JsonBody<VerifyEmailConfirmRequest>,
) -> Response {
    match confirm_email(&state.pool, &hash_token(&req.token)).await {
        Ok(true) => Json(SuccessResponse { success: true }).into_response(),
        Ok(false) => error_json(StatusCode::BAD_REQUEST, "invalid or expired token").into_response(),
        Err(err) => server_error("verify-email: confirm", err),
    }
}

// Spends the token and records the proof in one transaction: if the second write failed on its
// own, the link would be spent with the address still unconfirmed. False means refused.
async fn confirm_email(pool: &PgPool, token_hash: &str) -> Result<bool, sqlx::Error> {
    let mut tx = pool.begin_with(BEGIN).await?;
    if !lock_token_owner(&mut tx, token_hash).await? {
        return Ok(false);
    }

    // Look the token up by its hash, and match the purpose so a password-reset link cannot
    // be redeemed here. Consuming is one conditional write gated on consumed_at IS NULL:
    // find-then-update lets two concurrent requests both redeem the same link. A row comes
    // back only for the request that won the write.
    let consumed = sqlx::query_as::<_, (String, String)>(
        "UPDATE verification_tokens SET consumed_at = now() WHERE token_hash = $1 AND purpose = $2 AND consumed_at IS NULL AND expires_at > now() RETURNING user_id, email"
    )
    .bind(token_hash).bind(PURPOSE_VERIFY_EMAIL)
    .fetch_optional(&mut *tx).await?;
    let Some((user_id, email)) = consumed else { return Ok(false) };

    // Bind the address the token was issued for: the proof is about that address, not about
    // whatever the row says now. email_verified stays *out* of this guard — the write records
    // a proof and authorizes nothing, so two honest confirmations must not collide. Zero rows
    // means the address changed after the link went out: discard the proof, but still commit,
    // because a spent link is never revived.
    //
    // No credential strip here. This link was mailed by the very sign-up that set the
    // password, and by nothing else, so it confirms that password rather than adopting a
    // stranger's — unlike a magic link, which anyone may request for any address.
    let updated = sqlx::query("UPDATE users SET email_verified = true, updated_at = now() WHERE id = $1 AND email = $2")
        .bind(&user_id).bind(&email)
        .execute(&mut *tx).await?;

    tx.commit().await?;
    Ok(updated.rows_affected() == 1)
}

// Same contract as /verify-email/send: always 200, rate limit per address and per IP.
async fn password_reset_request(
    State(state): State<AuthState>,
    JsonBody(req): JsonBody<PasswordResetRequest>,
) -> Response {
    let email = normalize_email(&req.email);

    in_background("password-reset link", async move {
        let row = sqlx::query_as::<_, (String,)>("SELECT id FROM users WHERE email = $1")
            .bind(&email)
            .fetch_optional(&state.pool).await?;
        let Some((user_id,)) = row else { return Ok(()) };

        let mut tx = state.pool.begin_with(BEGIN).await?;
        let raw_token = issue_verification_token(
            &mut tx, &user_id, &email, PURPOSE_PASSWORD_RESET, Duration::minutes(PASSWORD_RESET_DURATION_MINUTES),
        ).await?;
        tx.commit().await?;
        let link = state.token_link("reset-password", &raw_token);
        state.send_mail(&email, "Reset your password", format!("Choose a new password:\n{link}")).await
    });

    Json(SuccessResponse { success: true }).into_response()
}

async fn password_reset_confirm(
    State(state): State<AuthState>,
    JsonBody(req): JsonBody<PasswordResetConfirmRequest>,
) -> Response {
    // Everything that can reject the new password happens *before* the token is consumed: a
    // too-short password must not burn the link.
    if !is_valid_password(&req.password) {
        return error_json(StatusCode::BAD_REQUEST, "invalid password (8 characters to 1024 bytes)").into_response();
    }

    // Look without consuming, so that a junk token does not cost an argon2 run. Answering early
    // is safe for a 256-bit random token; a short code would have to spend an attempt first.
    // The consume in reset_password still decides who wins.
    let token_hash = hash_token(&req.token);
    let usable = sqlx::query_as::<_, (bool,)>(
        "SELECT EXISTS (SELECT 1 FROM verification_tokens WHERE token_hash = $1 AND purpose = $2 AND consumed_at IS NULL AND expires_at > now())"
    )
    .bind(&token_hash).bind(PURPOSE_PASSWORD_RESET)
    .fetch_one(&state.pool)
    .await;
    match usable {
        Ok((true,)) => {}
        Ok((false,)) => return error_json(StatusCode::BAD_REQUEST, "invalid or expired token").into_response(),
        Err(err) => return server_error("password-reset: look up token", err),
    }

    // A breach check, if the project has one, goes here.
    let password_hash = match hash_password(&req.password) {
        Ok(h) => h,
        Err(err) => return server_error("password-reset: hash password", err),
    };

    let email = match reset_password(&state.pool, &token_hash, &password_hash).await {
        Ok(Some(email)) => email,
        Ok(None) => return error_json(StatusCode::BAD_REQUEST, "invalid or expired token").into_response(),
        Err(err) => return server_error("password-reset: write", err),
    };

    in_background("password-reset notice", async move {
        let text = "The password of your account was just reset and every device was signed out. \
                    If this was not you, reset it again now.";
        state.send_mail(&email, "Your password was reset", text.to_string()).await
    });

    Json(SuccessResponse { success: true }).into_response()
}

// Consumes the token, replaces the credential and ends every session in one transaction, and
// returns the address it was proven for. An error rolls all of it back: the old password, the
// old sessions and a link that still works, never a new password next to the attacker's live
// session. None means the proof was refused: the token is spent or expired, or it proves an
// address the row no longer holds.
async fn reset_password(
    pool: &PgPool,
    token_hash: &str,
    password_hash: &str,
) -> Result<Option<String>, sqlx::Error> {
    let mut tx = pool.begin_with(BEGIN).await?;

    // The user row first: complete_sign_in locks it for every method, so a sign-in in flight has
    // either stored its session, which is deleted below, or waits and then re-checks.
    if !lock_token_owner(&mut tx, token_hash).await? {
        return Ok(None);
    }

    // Same atomic consume as /verify-email/confirm, with the purpose pinned to this flow so
    // a confirmation link cannot be spent as a reset.
    let consumed = sqlx::query_as::<_, (String, String)>(
        "UPDATE verification_tokens SET consumed_at = now() WHERE token_hash = $1 AND purpose = $2 AND consumed_at IS NULL AND expires_at > now() RETURNING user_id, email"
    )
    .bind(token_hash).bind(PURPOSE_PASSWORD_RESET)
    .fetch_optional(&mut *tx).await?;
    let Some((user_id, email)) = consumed else { return Ok(None) };

    // If the row was never verified, this reset is the first proof of mailbox control it has
    // ever had. email_verified *is* in this guard — winning the flip is what authorizes the
    // strip below, and a row that is already verified must never be stripped because its
    // credentials belong to the owner who proved it. The address is bound too, exactly as in
    // /verify-email/confirm.
    //
    // Whoever planted the row may have written its name and image, so both go too.
    let claimed = sqlx::query("UPDATE users SET email_verified = true, name = NULL, image = NULL, updated_at = now() WHERE id = $1 AND email = $2 AND email_verified = false")
        .bind(&user_id).bind(&email)
        .execute(&mut *tx).await?;

    if claimed.rows_affected() == 1 {
        // Everything this row carried predates the proof and is therefore unproven — the
        // password a planter may have set, a passkey, a linked account. Delete the rows
        // rather than blanking the hash; the new password goes into a fresh credential
        // account below. All in this transaction, so no caller ever sees a verified row still
        // holding credentials that predate the proof.
        sqlx::query("DELETE FROM accounts WHERE user_id = $1")
            .bind(&user_id)
            .execute(&mut *tx).await?;
    } else {
        // Nothing flipped, which is three different outcomes. Already verified: nothing
        // predates this proof, so keep the credentials and only replace the password. Row
        // gone, or re-addressed mid-flight: the proof says nothing about it, so change nothing
        // and answer with the same generic error.
        let row = sqlx::query_as::<_, (bool,)>("SELECT email_verified FROM users WHERE id = $1 AND email = $2")
            .bind(&user_id).bind(&email)
            .fetch_optional(&mut *tx).await?;

        if !matches!(row, Some((true,))) {
            // Commit before returning rather than dropping `tx`: the token was consumed
            // inside this transaction and a spent link is never revived, even though the
            // reset itself changes nothing.
            tx.commit().await?;
            return Ok(None);
        }
    }

    // The insert half covers the row stripped above and a verified row that carries no
    // credential account yet (an OAuth-only sign-up asking for a password); the proven mailbox
    // is what authorizes creating one. accounts is UNIQUE on (provider_id, account_id).
    sqlx::query(
        "INSERT INTO accounts (id, user_id, account_id, provider_id, password_hash, created_at, updated_at) VALUES ($1, $2, $2, 'credential', $3, $4, $4) ON CONFLICT (provider_id, account_id) DO UPDATE SET password_hash = EXCLUDED.password_hash, updated_at = EXCLUDED.updated_at"
    )
    .bind(Uuid::new_v4().to_string()).bind(&user_id).bind(password_hash).bind(Utc::now())
    .execute(&mut *tx).await?;

    // A reset is the remedy for a compromised account, so whatever leads back in without the new
    // password dies with it. No session is minted: the user signs in again.
    revoke_access(&mut tx, &user_id).await?;

    tx.commit().await?;
    Ok(Some(email))
}

// Ends everything that opens the account without its new password. Call it with the user row
// locked, after the credential is written. A password change (which keeps the calling session), a
// ban and any other credential strip must call it too, never a list of their own: the row one of
// them forgot is the way back in. Each feature you install adds its rows here, between the two
// deletes; "What a new password ends" in SKILL.md has the list and its order. Sessions go last.
async fn revoke_access(conn: &mut PgConnection, user_id: &str) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM verification_tokens WHERE user_id = $1 AND consumed_at IS NULL")
        .bind(user_id)
        .execute(&mut *conn).await?;
    sqlx::query("DELETE FROM sessions WHERE user_id = $1")
        .bind(user_id)
        .execute(conn).await?;
    Ok(())
}
