// Reference: Go + Chi router + PostgreSQL (database/sql + pgx)
// This shows the complete auth implementation pattern for Go.

package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"golang.org/x/crypto/bcrypt"
)

// --- models ---
//
// Every time.Time below is a timestamptz column. In a zone-less TIMESTAMP the driver
// stores local wall time, and every expiry is off by the server's UTC offset.

type User struct {
	ID            string    `json:"id"`
	Email         string    `json:"email"`
	Name          *string   `json:"name,omitempty"`
	Image         *string   `json:"image,omitempty"`
	EmailVerified bool      `json:"email_verified"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// AuthenticatedAt is when the user last proved who they are, and the only column a
// freshness check ("sudo mode") may read. Rotating a session copies it unchanged; if
// freshness came from CreatedAt, any rotation would make a stolen old session fresh.
//
// Session rows are unique on token_hash, the SHA-256 of the raw token. The raw token exists
// only in the sign-in response, so a leaked database holds no usable session.
type Session struct {
	ID              string    `json:"id"`
	UserID          string    `json:"user_id"`
	TokenHash       string    `json:"-"`
	ExpiresAt       time.Time `json:"expires_at"`
	IPAddress       *string   `json:"ip_address,omitempty"`
	UserAgent       *string   `json:"user_agent,omitempty"`
	AuthenticatedAt time.Time `json:"authenticated_at"`
	CreatedAt       time.Time `json:"created_at"`
}

// Account rows are unique on (provider_id, account_id).
type Account struct {
	ID           string    `json:"id"`
	UserID       string    `json:"user_id"`
	ProviderID   string    `json:"provider_id"`
	AccountID    string    `json:"account_id"`
	PasswordHash *string   `json:"-"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// VerificationToken rows are unique on token_hash. One table serves both flows;
// purpose keeps them apart and must be matched at redemption, or a reset link is
// redeemable as an email confirmation. Only the SHA-256 of the raw token is
// stored — the raw token exists solely inside the emailed link. Email records
// what the token proves, so a later address change cannot inherit the proof.
type VerificationToken struct {
	ID         string     `json:"id"`
	UserID     string     `json:"user_id"`
	Purpose    string     `json:"purpose"`
	Email      string     `json:"email"`
	TokenHash  string     `json:"-"`
	ExpiresAt  time.Time  `json:"expires_at"`
	ConsumedAt *time.Time `json:"consumed_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

const (
	purposeVerifyEmail   = "verify-email"
	purposePasswordReset = "password-reset"
)

// --- request/response types ---

type SignUpRequest struct {
	Email    string  `json:"email"`
	Password string  `json:"password"`
	Name     *string `json:"name,omitempty"`
}

type SignInRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type VerifyEmailSendRequest struct {
	Email string `json:"email"`
}

type VerifyEmailConfirmRequest struct {
	Token string `json:"token"`
}

type PasswordResetRequest struct {
	Email string `json:"email"`
}

type PasswordResetConfirmRequest struct {
	Token    string `json:"token"`
	Password string `json:"password"`
}

type AuthResponse struct {
	User  User   `json:"user"`
	Token string `json:"token"`
}

type SessionResponse struct {
	User      User      `json:"user"`
	ExpiresAt time.Time `json:"expires_at"`
}

// --- handler ---

// Config is filled in by main, once, at boot.
type Config struct {
	// BaseURL is the public origin emailed links are built on (APP_BASE_URL). Never
	// derive it from the request's Host, which the caller controls.
	BaseURL string
	// ClientIPHeader names the one header your proxy overwrites on every request
	// (CLIENT_IP_HEADER, e.g. "X-Real-IP"). Empty means no proxy: use the socket.
	ClientIPHeader string
	// SendMail hands one message to the project's mail transport. Accounts cannot be
	// confirmed, and so cannot sign in, until it is set.
	SendMail func(ctx context.Context, to, subject, text string) error
}

type AuthHandler struct {
	db        *sql.DB
	cfg       Config
	dummyHash []byte
}

func NewAuthHandler(db *sql.DB, cfg Config) (*AuthHandler, error) {
	// Sign-in verifies against this when there is no stored hash. It is generated here
	// rather than pasted in as a constant, so it always parses and always has the cost
	// of the real ones.
	dummyHash, err := bcrypt.GenerateFromPassword([]byte(generateToken()), bcryptCost)
	if err != nil {
		return nil, fmt.Errorf("dummy password hash: %w", err)
	}
	if cfg.SendMail == nil {
		slog.Warn("auth: no mail transport configured; confirmation and reset links are not delivered, so new accounts cannot sign in")
	}
	return &AuthHandler{db: db, cfg: cfg, dummyHash: dummyHash}, nil
}

func (h *AuthHandler) Routes() chi.Router {
	r := chi.NewRouter()
	r.Use(noStore)
	r.Post("/sign-up", h.SignUp)
	r.Post("/sign-in", h.SignIn)
	r.Get("/session", h.GetSession)
	r.Post("/sign-out", h.SignOut)
	r.Post("/verify-email/send", h.SendVerifyEmail)
	r.Post("/verify-email/confirm", h.ConfirmVerifyEmail)
	r.Post("/password-reset/request", h.RequestPasswordReset)
	r.Post("/password-reset/confirm", h.ConfirmPasswordReset)
	return r
}

// noStore covers every auth response, errors included, so no handler can forget it. Without
// it the browser disk-caches GET /session and keeps replaying "signed in" with a stale
// profile after the session has expired.
func noStore(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func generateToken() string {
	b := make([]byte, 32)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// hashToken produces the only form of a session or verification token that ever reaches
// the database. Lookups go by this hash; the raw token lives with the client or in the
// emailed link.
func hashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// normalizeEmail canonicalizes before validation (CWE-180): trim, then lowercase, and
// the string that passes isValidEmail is the exact string we store and mail. The stdlib
// has no NFKC, so instead of folding homoglyphs such as a fullwidth ＠ (U+FF20) we reject
// every non-ASCII byte that survives trim + lowercase in isValidEmail — this reference
// does not support internationalized addresses.
func normalizeEmail(raw string) string {
	return strings.ToLower(strings.TrimSpace(raw))
}

// isValidEmail accepts a strict lowercase RFC 5322 dot-atom on both sides — no quotes,
// comments, angle brackets, commas, spaces, or non-ASCII — so no mail library can
// re-parse the string we validated into a different recipient. Exactly one "@",
// ≤ 254 bytes. Uppercase is rejected on purpose: the validator then fails closed on
// anything that skipped normalizeEmail. IP-literal domains (`user@[127.0.0.1]`) are
// not accepted.
func isValidEmail(email string) bool {
	if len(email) > 254 {
		return false
	}
	at := strings.IndexByte(email, '@')
	if at < 0 {
		return false
	}
	return isDotAtom(email[:at], isAtext) && isDotAtom(email[at+1:], isLabelByte)
}

// isDotAtom: non-empty runs of bytes accepted by ok, joined by single dots.
func isDotAtom(s string, ok func(byte) bool) bool {
	if s == "" {
		return false
	}
	for _, part := range strings.Split(s, ".") {
		if part == "" {
			return false
		}
		for i := 0; i < len(part); i++ {
			if !ok(part[i]) {
				return false
			}
		}
	}
	return true
}

func isAtext(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || strings.IndexByte("!#$%&'*+/=?^_`{|}~-", c) >= 0
}

func isLabelByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
}

// isValidPassword: bcrypt reads 72 bytes and Go's GenerateFromPassword refuses more, so the
// upper bound is a 400 here instead of a 500 from the hash. The lower one counts characters.
func isValidPassword(password string) bool {
	return utf8.RuneCountInString(password) >= 8 && len(password) <= 72
}

// usersEmailKey is the name PostgreSQL gives a UNIQUE constraint on users.email. If the
// migration names it differently, change it here, or duplicates turn into 500s.
const usersEmailKey = "users_email_key"

// isDuplicateEmail reads the driver's SQLSTATE and constraint name, never the message.
// Only the email constraint earns the duplicate-email reply; an outage or any other
// violation must not be reported to the user as a sign-up that worked.
func isDuplicateEmail(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == usersEmailKey
}

func writeError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// serverError logs the cause and answers a generic 500. A pgx server error prints its
// message and SQLSTATE; a wrapper that prints the SQL with its bound parameters would put
// tokens and addresses in the log, so strip those if you add one.
func serverError(w http.ResponseWriter, op string, err error) {
	slog.Error("auth: "+op, "err", err)
	writeError(w, http.StatusInternalServerError, "internal error")
}

// issueVerificationToken drops the user's outstanding tokens for this purpose,
// stores a fresh one by hash, and returns the raw value for the emailed link.
// It locks the user row first: without that, two overlapping requests each miss the
// other's token and leave two working links, and a request can deadlock with a reset.
func issueVerificationToken(ctx context.Context, tx *sql.Tx, userID, purpose, email string, ttl time.Duration) (string, error) {
	if _, err := tx.ExecContext(ctx,
		"SELECT id FROM users WHERE id = $1 FOR NO KEY UPDATE", userID,
	); err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx,
		"DELETE FROM verification_tokens WHERE user_id = $1 AND purpose = $2",
		userID, purpose,
	); err != nil {
		return "", err
	}

	raw := generateToken()
	now := time.Now()
	if _, err := tx.ExecContext(ctx,
		"INSERT INTO verification_tokens (id, user_id, purpose, email, token_hash, expires_at, consumed_at, created_at) VALUES ($1, $2, $3, $4, $5, $6, NULL, $7)",
		uuid.New().String(), userID, purpose, email, hashToken(raw), now.Add(ttl), now,
	); err != nil {
		return "", err
	}
	return raw, nil
}

// readCommitted is for every transaction in this file. It is pinned because the database's
// default may be stricter: at REPEATABLE READ a password reset that waited for a sign-in does
// not see the session it inserted, and leaves it alive.
var readCommitted = &sql.TxOptions{Isolation: sql.LevelReadCommitted}

// reissueVerificationToken is issueVerificationToken in a transaction of its own. The mail
// must wait until this has returned, so that the link it carries is already committed.
func (h *AuthHandler) reissueVerificationToken(ctx context.Context, userID, purpose, email string, ttl time.Duration) (string, error) {
	tx, err := h.db.BeginTx(ctx, readCommitted)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()

	raw, err := issueVerificationToken(ctx, tx, userID, purpose, email, ttl)
	if err != nil {
		return "", err
	}
	return raw, tx.Commit()
}

// lockTokenOwner locks the user row a verification token belongs to, and returns
// sql.ErrNoRows for an unknown token. Call it first in any transaction that spends a token:
// every transaction here locks the user row before that user's other rows. If a confirmation
// took its token first, a reset that holds the user and deletes that token would deadlock
// with it. NO KEY: a plain FOR UPDATE also blocks the foreign-key check of every insert that
// references the user.
func lockTokenOwner(ctx context.Context, tx *sql.Tx, tokenHash string) error {
	var userID string
	return tx.QueryRowContext(ctx,
		`SELECT id FROM users
		 WHERE id = (SELECT user_id FROM verification_tokens WHERE token_hash = $1)
		 FOR NO KEY UPDATE`, tokenHash,
	).Scan(&userID)
}

// tokenLink builds the emailed link, the only place a raw verification token ever goes.
// Never log it.
func (h *AuthHandler) tokenLink(path, rawToken string) string {
	return strings.TrimRight(h.cfg.BaseURL, "/") + path + "?token=" + url.QueryEscape(rawToken)
}

func (h *AuthHandler) sendMail(ctx context.Context, to, subject, text string) error {
	if h.cfg.SendMail == nil {
		return errors.New("no mail transport configured")
	}
	return h.cfg.SendMail(ctx, to, subject, text)
}

func (h *AuthHandler) sendVerifyEmailLink(ctx context.Context, email, rawToken string) error {
	// The link activates the password chosen at sign-up, whoever chose it, so say so.
	return h.sendMail(ctx, email, "Confirm your email address",
		"Someone created an account with this address and a password. If that was you, confirm it:\n"+
			h.tokenLink("/verify-email", rawToken)+"\nIf it was not you, do not open the link.")
}

// sendFinishSignUpLink mails the owner of an unconfirmed address a link to choose a password,
// and reports false if no unconfirmed account holds the address. It is a password-reset link,
// never a second confirmation link: a stranger may have signed up with this address first, and
// a confirmation would activate the stranger's password, while the reset replaces it. For the
// same reason the first confirmation link stops working here.
func (h *AuthHandler) sendFinishSignUpLink(ctx context.Context, email string) (bool, error) {
	tx, err := h.db.BeginTx(ctx, readCommitted)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	// The lock and the check are one statement: if a confirmation holds the row, this waits
	// for it and then finds no unconfirmed row.
	var userID string
	err = tx.QueryRowContext(ctx,
		"SELECT id FROM users WHERE email = $1 AND email_verified = false FOR NO KEY UPDATE", email,
	).Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx,
		"DELETE FROM verification_tokens WHERE user_id = $1 AND purpose = $2", userID, purposeVerifyEmail,
	); err != nil {
		return false, err
	}
	raw, err := issueVerificationToken(ctx, tx, userID, purposePasswordReset, email, passwordResetTokenDuration)
	if err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, h.sendMail(ctx, email, "Finish signing up",
		"Someone signed up with this address. If that was you, choose a password to finish signing up:\n"+
			h.tokenLink("/reset-password", raw)+"\nIf it was not you, ignore this mail.")
}

// inBackground runs work that only happens for some addresses. Doing it before the
// response would reveal which ones: by latency while the mail provider is slow, by
// status code while it is down. So the response never waits for it and never learns how
// it went; failures are logged. It gets its own context because the request's is
// cancelled when the handler returns. A goroutine dies with the process: use a durable
// queue if a mail lost during a deploy matters.
func inBackground(task string, run func(ctx context.Context) error) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		defer func() {
			if p := recover(); p != nil {
				slog.Error("auth: background task panicked", "task", task, "panic", p)
			}
		}()
		if err := run(ctx); err != nil {
			slog.Error("auth: background task failed", "task", task, "err", err)
		}
	}()
}

// clientIP returns the address to record on a session, or nil when it is unknown. Behind
// a proxy that is the single header the proxy overwrites, never the first entry of
// X-Forwarded-For: a proxy that appends leaves that entry exactly as the client sent it.
func (h *AuthHandler) clientIP(r *http.Request) *string {
	raw := r.RemoteAddr
	if h.cfg.ClientIPHeader != "" {
		raw = strings.TrimSpace(r.Header.Get(h.cfg.ClientIPHeader))
	} else if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	if net.ParseIP(raw) == nil {
		return nil
	}
	return &raw
}

const bcryptCost = 12

const sessionDuration = 7 * 24 * time.Hour

const (
	verifyEmailTokenDuration   = 24 * time.Hour
	passwordResetTokenDuration = 30 * time.Minute
)

// createSession inserts the row and returns the raw token, of which the row holds only the
// hash. Only completeSignIn may call it.
func (h *AuthHandler) createSession(r *http.Request, tx *sql.Tx, userID string, authenticatedAt time.Time) (string, error) {
	token := generateToken()
	now := time.Now()
	// PostgreSQL rejects text that is not valid UTF-8, and the client chooses the User-Agent
	_, err := tx.ExecContext(r.Context(),
		"INSERT INTO sessions (id, user_id, token_hash, expires_at, ip_address, user_agent, authenticated_at, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
		uuid.New().String(), userID, hashToken(token), now.Add(sessionDuration), h.clientIP(r), strings.ToValidUTF8(r.UserAgent(), ""), authenticatedAt, now,
	)
	return token, err
}

const methodPassword = "password"

// errSignInRefused: the user is gone, or the credential changed while it was being
// verified. Answer it like a wrong password.
var errSignInRefused = errors.New("sign-in refused")

// completeSignIn is the only way a session comes to exist: every sign-in method proves
// who the user is, then calls this. A check written into one handler instead is skipped
// by the next method somebody adds. verifiedHash is the stored hash the password was just
// checked against; other methods pass "". authenticatedAt is the current time, except for a
// handoff or device code: that proves nothing new, so it passes the value of the session that
// issued or approved the code, or an old stolen session would make itself a fresh one.
// A handoff code also keeps the expiry of the session that issued it: add a parameter for
// that with the feature.
//
// It runs in the caller's transaction. Whatever else opens the account, such as a trusted
// device or a handoff code, is inserted by the caller after this returns and before the
// commit; a sign-in by a mailed link or code consumes it in the same transaction, before
// this. The token goes to the client only after the commit.
func (h *AuthHandler) completeSignIn(r *http.Request, tx *sql.Tx, userID, method, verifiedHash string, authenticatedAt time.Time) (User, string, error) {
	// FOR SHARE: a ban or deletion that commits first is seen here, and one that comes
	// later waits for this transaction and then finds the new session to delete.
	var user User
	err := tx.QueryRowContext(r.Context(),
		`SELECT id, email, name, image, email_verified, created_at, updated_at
		 FROM users WHERE id = $1 FOR SHARE`, userID,
	).Scan(&user.ID, &user.Email, &user.Name, &user.Image, &user.EmailVerified, &user.CreatedAt, &user.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, "", errSignInRefused
	}
	if err != nil {
		return User{}, "", err
	}
	// This core build has no ban flag. If you add one, refuse a banned user here, and in
	// GetSession too: it must answer 401 for a session the ban failed to delete.

	// Every method looks at the row that proved the sign-in again here, under the lock, and
	// refuses if it is gone or belongs to someone else. This build has only passwords: a
	// provider sign-in re-reads its accounts row FOR SHARE, a passkey does its conditional
	// counter update, and each needs an argument that names the row, as verifiedHash does here.
	// A link or code consumed in this transaction needs nothing more.
	if method == methodPassword {
		// The hash was read before a slow verification, and a password reset may have
		// committed since; its DELETE FROM sessions cannot remove a session that does not
		// exist yet. So require the same hash again, under a lock. The reset locks the user
		// row first, as we did: either it committed before us and its new hash is visible
		// here, or it waits for us and then deletes the session we are about to insert.
		var unchanged bool
		err := tx.QueryRowContext(r.Context(),
			`SELECT password_hash = $2 FROM accounts
			 WHERE user_id = $1 AND provider_id = 'credential' AND password_hash IS NOT NULL
			 FOR SHARE`, userID, verifiedHash,
		).Scan(&unchanged)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && !unchanged) {
			return User{}, "", errSignInRefused
		}
		if err != nil {
			return User{}, "", err
		}
	}
	// Nor does it have 2FA; if the user has it on and method does not already satisfy it,
	// return a challenge here and insert no session.

	token, err := h.createSession(r, tx, user.ID, authenticatedAt)
	if err != nil {
		return User{}, "", err
	}
	return user, token, nil
}

// SignUp answers a new and an already registered address with the same bytes. It creates
// no session: a token returned for a taken address would have to be fake, and one
// GET /session tells a fake token from a real one. The user signs in after confirming.
// Rate limit it: both branches send mail.
func (h *AuthHandler) SignUp(w http.ResponseWriter, r *http.Request) {
	var req SignUpRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	// Canonicalize email before validation and storage
	req.Email = normalizeEmail(req.Email)

	if !isValidEmail(req.Email) || !isValidPassword(req.Password) {
		writeError(w, http.StatusBadRequest, "invalid email or password (8 characters to 72 bytes)")
		return
	}

	// Always hash password to prevent timing-based email enumeration
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcryptCost)
	if err != nil {
		serverError(w, "sign-up: hash password", err)
		return
	}

	verifyToken, err := h.createUser(r.Context(), req, string(hash))
	switch {
	case err == nil:
		inBackground("sign-up confirmation mail", func(ctx context.Context) error {
			return h.sendVerifyEmailLink(ctx, req.Email, verifyToken)
		})
	case isDuplicateEmail(err):
		// Tell the mailbox, not the caller, or an owner who forgot about the account
		// waits for a link that never comes. If nobody has confirmed the account yet, the
		// mail is the link to finish signing up instead.
		inBackground("sign-up duplicate notice", func(ctx context.Context) error {
			if unconfirmed, err := h.sendFinishSignUpLink(ctx, req.Email); unconfirmed || err != nil {
				return err
			}
			return h.sendMail(ctx, req.Email, "You already have an account",
				"Someone tried to sign up with this address, but it already has an account. "+
					"If it was you, sign in, or reset your password if that does not work. "+
					"Otherwise ignore this mail.")
		})
	default:
		serverError(w, "sign-up: create user", err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"status":"check_email"}`))
}

// createUser stores the user, its credential and its confirmation token in one
// transaction and returns the raw token. A user row that committed without its credential
// would hold the address: every retry is answered as a duplicate and nobody can sign in.
func (h *AuthHandler) createUser(ctx context.Context, req SignUpRequest, passwordHash string) (string, error) {
	tx, err := h.db.BeginTx(ctx, readCommitted)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()

	userID := uuid.New().String()
	now := time.Now()
	if _, err := tx.ExecContext(ctx,
		"INSERT INTO users (id, email, name, email_verified, created_at, updated_at) VALUES ($1, $2, $3, false, $4, $4)",
		userID, req.Email, req.Name, now,
	); err != nil {
		return "", err
	}

	// For the credential provider, account_id is the new user's id ($2)
	if _, err := tx.ExecContext(ctx,
		"INSERT INTO accounts (id, user_id, provider_id, account_id, password_hash, created_at, updated_at) VALUES ($1, $2, 'credential', $2, $3, $4, $4)",
		uuid.New().String(), userID, passwordHash, now,
	); err != nil {
		return "", err
	}

	// Nothing else in a password-only build ever sets email_verified, and a row
	// that proves no identifier is reaped — so sign-up issues the link itself.
	verifyToken, err := issueVerificationToken(ctx, tx, userID, purposeVerifyEmail, req.Email, verifyEmailTokenDuration)
	if err != nil {
		return "", err
	}
	return verifyToken, tx.Commit()
}

func (h *AuthHandler) SignIn(w http.ResponseWriter, r *http.Request) {
	// Decoding into string fields rejects a non-string password here, and a missing one
	// decodes to "". Both fail before the lookup, so a malformed body gets the same answer
	// for known and unknown addresses.
	var req SignInRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Email == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	// Canonicalize email before lookup
	req.Email = normalizeEmail(req.Email)

	var userID string
	var emailVerified bool
	var storedHash sql.NullString
	err := h.db.QueryRowContext(r.Context(),
		`SELECT u.id, u.email_verified, a.password_hash
		 FROM users u JOIN accounts a ON a.user_id = u.id
		 WHERE u.email = $1 AND a.provider_id = 'credential'`, req.Email,
	).Scan(&userID, &emailVerified, &storedHash)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		serverError(w, "sign-in: look up credential", err)
		return
	}

	// Exactly one verification on every path. Returning early for an unknown address
	// answers in 2 ms instead of 250 and lists the registered ones.
	hash := h.dummyHash
	if storedHash.Valid {
		hash = []byte(storedHash.String)
	}
	// Unlike the hash function, the comparison accepts more than 72 bytes and ignores the
	// rest, so anything longer would match on its prefix; no stored password is longer.
	passwordMatches := bcrypt.CompareHashAndPassword(hash, []byte(req.Password)) == nil && len(req.Password) <= 72

	// An unconfirmed address gets the same 401 as a wrong password: "confirm your email
	// first" would answer the question sign-up refuses to. The sign-in page shows everyone a
	// "did not get the link?" action instead, which calls SendVerifyEmail.
	if !storedHash.Valid || !passwordMatches || !emailVerified {
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	tx, err := h.db.BeginTx(r.Context(), readCommitted)
	if err != nil {
		serverError(w, "sign-in: begin", err)
		return
	}
	defer tx.Rollback()
	user, token, err := h.completeSignIn(r, tx, userID, methodPassword, storedHash.String, time.Now())
	if errors.Is(err, errSignInRefused) {
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if err != nil {
		serverError(w, "sign-in: complete", err)
		return
	}
	if err := tx.Commit(); err != nil {
		serverError(w, "sign-in: commit", err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(AuthResponse{User: user, Token: token})
}

func (h *AuthHandler) GetSession(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if token == "" {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	var user User
	var expiresAt time.Time
	err := h.db.QueryRowContext(r.Context(),
		`SELECT u.id, u.email, u.name, u.image, u.email_verified, u.created_at, u.updated_at, s.expires_at
		 FROM sessions s JOIN users u ON u.id = s.user_id
		 WHERE s.token_hash = $1`, hashToken(token),
	).Scan(&user.ID, &user.Email, &user.Name, &user.Image, &user.EmailVerified, &user.CreatedAt, &user.UpdatedAt, &expiresAt)
	// A store error is not "signed out": a client told 401 throws away a live token.
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		serverError(w, "session: look up", err)
		return
	}
	if err != nil || expiresAt.Before(time.Now()) {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(SessionResponse{User: user, ExpiresAt: expiresAt})
}

func (h *AuthHandler) SignOut(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if token != "" {
		// Zero rows is success: the session is already gone. An error is not, because the
		// session is still live; say so and let the client keep its token and retry.
		if _, err := h.db.ExecContext(r.Context(), "DELETE FROM sessions WHERE token_hash = $1", hashToken(token)); err != nil {
			serverError(w, "sign-out: delete session", err)
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"success":true}`))
}

// SendVerifyEmail is for people whose confirmation link is lost or expired. Sign-up
// issues the only one; this route mails a link to choose a password instead (see
// sendFinishSignUpLink). Rate limit it per address and per IP (3 per hour is
// reasonable) — it sends mail on demand — in a bucket of its own: it mails nothing to a
// confirmed address, so sharing one with RequestPasswordReset would let a stranger use up
// the owner's resets unnoticed.
func (h *AuthHandler) SendVerifyEmail(w http.ResponseWriter, r *http.Request) {
	var req VerifyEmailSendRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	// Canonicalize email before lookup
	req.Email = normalizeEmail(req.Email)

	// Always the same 200, sent without waiting for the lookup: a response that varied
	// with it, in content, status or time, would tell which addresses have an account.
	inBackground("finish-sign-up link", func(ctx context.Context) error {
		_, err := h.sendFinishSignUpLink(ctx, req.Email)
		return err
	})

	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"success":true}`))
}

func (h *AuthHandler) ConfirmVerifyEmail(w http.ResponseWriter, r *http.Request) {
	var req VerifyEmailConfirmRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.Token == "" {
		writeError(w, http.StatusBadRequest, "invalid or expired token")
		return
	}

	// One transaction: if the second write failed on its own, or the client hung up between
	// the two, the link would be spent with the address still unconfirmed.
	tx, err := h.db.BeginTx(r.Context(), readCommitted)
	if err != nil {
		serverError(w, "verify-email: begin", err)
		return
	}
	defer tx.Rollback()

	// Consume atomically: one conditional write gated on consumed_at IS NULL,
	// never find-then-update. RETURNING hands back the row only to the request
	// that won the write. purpose is matched here so a password-reset link can
	// never be redeemed as an email confirmation.
	tokenHash := hashToken(req.Token)
	var userID, email string
	err = lockTokenOwner(r.Context(), tx, tokenHash)
	if err == nil {
		err = tx.QueryRowContext(r.Context(),
			`UPDATE verification_tokens SET consumed_at = now()
			 WHERE token_hash = $1 AND purpose = $2 AND consumed_at IS NULL AND expires_at > now()
			 RETURNING user_id, email`,
			tokenHash, purposeVerifyEmail,
		).Scan(&userID, &email)
	}
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusBadRequest, "invalid or expired token")
		return
	}
	if err != nil {
		serverError(w, "verify-email: consume token", err)
		return
	}

	// This write records a proof and authorizes nothing, so it names the address
	// the token was issued for and keeps email_verified itself out of the guard.
	// Zero rows means the address changed after the link was mailed: the proof is
	// about an address this row no longer holds, so discard it. The commit still
	// happens, because a spent link is never revived.
	//
	// No credential strip here, unlike a magic link: this link was mailed by the
	// very sign-up that set the password, and by nothing else, so it confirms that
	// password rather than adopting a stranger's.
	res, err := tx.ExecContext(r.Context(),
		"UPDATE users SET email_verified = true, updated_at = now() WHERE id = $1 AND email = $2",
		userID, email,
	)
	if err != nil {
		serverError(w, "verify-email: mark verified", err)
		return
	}
	n, err := res.RowsAffected()
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		serverError(w, "verify-email: commit", err)
		return
	}
	if n != 1 {
		writeError(w, http.StatusBadRequest, "invalid or expired token")
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"success":true}`))
}

// RequestPasswordReset mails a reset link. Same contract as SendVerifyEmail:
// always 200, and rate limited per address and per IP.
func (h *AuthHandler) RequestPasswordReset(w http.ResponseWriter, r *http.Request) {
	var req PasswordResetRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	// Canonicalize email before lookup
	req.Email = normalizeEmail(req.Email)

	inBackground("password-reset link", func(ctx context.Context) error {
		var userID string
		err := h.db.QueryRowContext(ctx,
			"SELECT id FROM users WHERE email = $1", req.Email,
		).Scan(&userID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		raw, err := h.reissueVerificationToken(ctx, userID, purposePasswordReset, req.Email, passwordResetTokenDuration)
		if err != nil {
			return err
		}
		return h.sendMail(ctx, req.Email, "Reset your password",
			"Choose a new password:\n"+h.tokenLink("/reset-password", raw))
	})

	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"success":true}`))
}

func (h *AuthHandler) ConfirmPasswordReset(w http.ResponseWriter, r *http.Request) {
	var req PasswordResetConfirmRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	// Everything that can reject the new password happens before the token is consumed —
	// a rejected password must not burn the link.
	if req.Token == "" || !isValidPassword(req.Password) {
		writeError(w, http.StatusBadRequest, "invalid token or password (8 characters to 72 bytes)")
		return
	}

	// Look without consuming, so that a junk token does not cost a bcrypt run. Answering
	// early is safe for a 256-bit random token; a short code would have to spend an
	// attempt first. The consume below still decides who wins.
	var usable bool
	err := h.db.QueryRowContext(r.Context(),
		`SELECT EXISTS (SELECT 1 FROM verification_tokens
		 WHERE token_hash = $1 AND purpose = $2 AND consumed_at IS NULL AND expires_at > now())`,
		hashToken(req.Token), purposePasswordReset,
	).Scan(&usable)
	if err != nil {
		serverError(w, "password-reset: look up token", err)
		return
	}
	if !usable {
		writeError(w, http.StatusBadRequest, "invalid or expired token")
		return
	}

	// A breach check, if the project has one, goes here.
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcryptCost)
	if err != nil {
		serverError(w, "password-reset: hash password", err)
		return
	}

	email, err := h.resetPassword(r.Context(), hashToken(req.Token), string(hash))
	if errors.Is(err, errProofRefused) {
		writeError(w, http.StatusBadRequest, "invalid or expired token")
		return
	}
	if err != nil {
		serverError(w, "password-reset: write", err)
		return
	}

	inBackground("password-reset notice", func(ctx context.Context) error {
		return h.sendMail(ctx, email, "Your password was reset",
			"The password of your account was just reset and every device was signed out. "+
				"If this was not you, reset it again now.")
	})

	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"success":true}`))
}

// errProofRefused: the token is unknown, spent or expired, or it proves an address the
// row no longer holds.
var errProofRefused = errors.New("reset token refused")

// resetPassword consumes the token, replaces the credential and ends every session in one
// transaction, and returns the address it was proven for. An error rolls all of it back:
// the old password, the old sessions and a link that still works, never a new password
// next to the attacker's live session.
func (h *AuthHandler) resetPassword(ctx context.Context, tokenHash, passwordHash string) (string, error) {
	tx, err := h.db.BeginTx(ctx, readCommitted)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()

	// The user row first: completeSignIn locks it for every method, so a sign-in in flight
	// has either stored its session, which is deleted below, or waits and then re-checks.
	//
	// Then consume atomically, with purpose matched so a confirm-your-email link cannot be
	// spent here.
	var userID, email string
	err = lockTokenOwner(ctx, tx, tokenHash)
	if err == nil {
		err = tx.QueryRowContext(ctx,
			`UPDATE verification_tokens SET consumed_at = now()
			 WHERE token_hash = $1 AND purpose = $2 AND consumed_at IS NULL AND expires_at > now()
			 RETURNING user_id, email`,
			tokenHash, purposePasswordReset,
		).Scan(&userID, &email)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return "", errProofRefused
	}
	if err != nil {
		return "", err
	}

	// Claim the row if it has never proven mailbox control. email_verified belongs
	// in *this* guard — winning the flip is what authorizes the strip below, and
	// it encodes the condition that an already-verified row must never be
	// stripped. The address is bound too, or a change racing the mail round trip
	// would inherit a proof never made about it.
	var claimedID string
	err = tx.QueryRowContext(ctx,
		// Whoever planted the row may have written its name and image
		"UPDATE users SET email_verified = true, name = NULL, image = NULL, updated_at = now() WHERE id = $1 AND email = $2 AND email_verified = false RETURNING id",
		userID, email,
	).Scan(&claimedID)
	switch {
	case err == nil:
		// This reset is the first proof of mailbox control the row has ever had,
		// so everything it carries predates that proof and is unproven — a planted
		// password, a planted passkey, a linked OAuth account. Delete the rows
		// rather than blanking the hash; the new password goes into a fresh
		// credential account below.
		if _, err := tx.ExecContext(ctx, "DELETE FROM accounts WHERE user_id = $1", userID); err != nil {
			return "", err
		}
	case errors.Is(err, sql.ErrNoRows):
		// Nothing flipped, and the three reasons are not the same outcome. Re-read
		// under the same guard minus the flag: if the row is gone or now holds a
		// different address, the proof says nothing about it — change nothing.
		var emailVerified bool
		err := tx.QueryRowContext(ctx,
			"SELECT email_verified FROM users WHERE id = $1 AND email = $2", userID, email,
		).Scan(&emailVerified)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return "", err
		}
		if !emailVerified {
			// Commit rather than falling through to the deferred rollback: the token
			// was consumed inside this transaction and a spent link is never revived,
			// even though the reset itself changes nothing.
			if err := tx.Commit(); err != nil {
				return "", err
			}
			return "", errProofRefused
		}
		// Already verified: its credentials belong to the owner who proved it, so
		// keep them and only replace the password.
	default:
		return "", err
	}

	// The insert half covers the row stripped above and a verified row that holds no
	// credential account (passkey-only, OAuth-only).
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO accounts (id, user_id, provider_id, account_id, password_hash, created_at, updated_at)
		 VALUES ($1, $2, 'credential', $2, $3, $4, $4)
		 ON CONFLICT (provider_id, account_id)
		 DO UPDATE SET password_hash = EXCLUDED.password_hash, updated_at = EXCLUDED.updated_at`,
		uuid.New().String(), userID, passwordHash, time.Now(),
	); err != nil {
		return "", err
	}

	// A reset is the remedy for a compromised account, so whatever leads back in without
	// the new password dies with it. No session is minted: require a fresh sign-in.
	if err := revokeAccess(ctx, tx, userID); err != nil {
		return "", err
	}

	return email, tx.Commit()
}

// revokeAccess ends everything that opens the account without its new password. Call it with
// the user row locked, after the credential is written. A password change (which keeps the
// calling session), a ban and any other credential strip must call it too, never a list of
// their own: the row one of them forgot is the way back in. Each feature you install adds its
// rows here, between the two deletes; "What a new password ends" in SKILL.md has the list and
// its order. Sessions go last.
func revokeAccess(ctx context.Context, tx *sql.Tx, userID string) error {
	if _, err := tx.ExecContext(ctx,
		"DELETE FROM verification_tokens WHERE user_id = $1 AND consumed_at IS NULL", userID,
	); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE user_id = $1", userID)
	return err
}
