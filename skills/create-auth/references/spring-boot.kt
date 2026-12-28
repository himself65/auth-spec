// Reference: Kotlin + Spring Boot + Spring Data JPA + PostgreSQL
// This shows the complete auth implementation pattern for Spring Boot.

// --- build.gradle.kts dependencies ---
// implementation("org.springframework.boot:spring-boot-starter-web")
// implementation("org.springframework.boot:spring-boot-starter-data-jpa")
// implementation("org.springframework.security:spring-security-crypto")
// implementation("com.fasterxml.jackson.module:jackson-module-kotlin")
//   (Spring Boot 4: "tools.jackson.module:jackson-module-kotlin")
// runtimeOnly("org.postgresql:postgresql")
// The kotlin("plugin.spring") plugin opens @RestController classes so the @Transactional
// handlers below can be proxied.

// --- application.properties ---
// Without this line a PostgreSQL error quotes the whole row ("Failing row contains ..."), and
// Hibernate logs it: password hashes, token hashes and addresses in the log.
// spring.datasource.hikari.data-source-properties.logServerErrorDetail=false
//
// Pinned, because the database's default may be stricter. At REPEATABLE READ a password reset
// that waited for a sign-in does not see the session it inserted, and leaves it alive.
// (Hikari's own transaction-isolation setting compares with that default only once, at startup.)
// spring.datasource.hikari.connection-init-sql=SET SESSION CHARACTERISTICS AS TRANSACTION ISOLATION LEVEL READ COMMITTED

package com.example.auth

import jakarta.persistence.*
import jakarta.servlet.Filter
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.hibernate.exception.ConstraintViolationException
import org.slf4j.LoggerFactory
import org.springframework.beans.factory.ObjectProvider
import org.springframework.beans.factory.annotation.Qualifier
import org.springframework.beans.factory.annotation.Value
import org.springframework.boot.web.servlet.FilterRegistrationBean
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.core.task.TaskExecutor
import org.springframework.dao.DataIntegrityViolationException
import org.springframework.data.jpa.repository.JpaRepository
import org.springframework.data.jpa.repository.Modifying
import org.springframework.data.jpa.repository.Query
import org.springframework.data.repository.query.Param
import org.springframework.http.HttpStatus
import org.springframework.http.ResponseEntity
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder
import org.springframework.transaction.annotation.Transactional
import org.springframework.transaction.support.TransactionTemplate
import org.springframework.web.bind.annotation.*
import org.springframework.web.server.ResponseStatusException
import java.security.MessageDigest
import java.security.SecureRandom
import java.text.Normalizer
import java.time.Duration
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.*

// --- entities ---
// Every Instant column is `timestamptz`, which is what Hibernate maps Instant to. Keep that in
// a hand-written migration: a zone-less TIMESTAMP is no longer an instant. The migration also
// makes every user_id a foreign key to users(id), which these plain columns do not declare.

@Entity
// Named, because sign-up has to tell this violation from every other one
@Table(name = "users", uniqueConstraints = [UniqueConstraint(name = "users_email_key", columnNames = ["email"])])
data class User(
    @Id val id: String = UUID.randomUUID().toString(),
    @Column(nullable = false) val email: String = "",
    val name: String? = null,
    val image: String? = null,
    @Column(name = "email_verified") val emailVerified: Boolean = false,
    @Column(name = "created_at") val createdAt: Instant = Instant.now(),
    @Column(name = "updated_at") var updatedAt: Instant = Instant.now(),
)

@Entity
@Table(name = "sessions")
data class Session(
    @Id val id: String = UUID.randomUUID().toString(),
    @Column(name = "user_id", nullable = false) val userId: String = "",
    // SHA-256 of the raw token, so a leaked database holds no usable session. The raw value
    // exists only in the sign-in response.
    @Column(name = "token_hash", unique = true, nullable = false) val tokenHash: String = "",
    @Column(name = "ip_address") val ipAddress: String? = null,
    @Column(name = "user_agent") val userAgent: String? = null,
    @Column(name = "expires_at", nullable = false) val expiresAt: Instant = Instant.now(),
    // When the user last proved who they are. "Recent sign-in" checks read this column, never
    // createdAt; code that rotates a session token copies it over unchanged.
    @Column(name = "authenticated_at", nullable = false) val authenticatedAt: Instant = Instant.now(),
    @Column(name = "created_at") val createdAt: Instant = Instant.now(),
)

@Entity
@Table(name = "accounts", uniqueConstraints = [UniqueConstraint(columnNames = ["provider_id", "account_id"])])
data class Account(
    @Id val id: String = UUID.randomUUID().toString(),
    @Column(name = "user_id", nullable = false) val userId: String = "",
    @Column(name = "account_id", nullable = false) val accountId: String = "",
    @Column(name = "provider_id", nullable = false) val providerId: String = "",
    @Column(name = "password_hash") val passwordHash: String? = null,
    @Column(name = "created_at") val createdAt: Instant = Instant.now(),
    @Column(name = "updated_at") var updatedAt: Instant = Instant.now(),
)

@Entity
@Table(name = "verification_tokens")
data class VerificationToken(
    @Id val id: String = UUID.randomUUID().toString(),
    @Column(name = "user_id", nullable = false) val userId: String = "",
    // "verify-email" or "password-reset" — matched at redemption, so a reset link
    // can never be spent as an email confirmation
    @Column(nullable = false) val purpose: String = "",
    // The address the token was issued for; a later address change cannot inherit its proof
    @Column(nullable = false) val email: String = "",
    // SHA-256 of the raw token — the raw value exists only inside the emailed link
    @Column(name = "token_hash", unique = true, nullable = false) val tokenHash: String = "",
    @Column(name = "expires_at", nullable = false) val expiresAt: Instant = Instant.now(),
    @Column(name = "consumed_at") val consumedAt: Instant? = null,
    @Column(name = "created_at") val createdAt: Instant = Instant.now(),
)

// --- repositories ---

// What the locking reads return. A projection, not the entity: with open-in-view (on by
// default) a request keeps one persistence context, and Hibernate answers a second read of an
// entity from it, so the re-read under the lock would show the old values.
interface LockedUser {
    val id: String
    val email: String
    val name: String?
}

interface PasswordCredential {
    val userId: String
    val emailVerified: Boolean
    val passwordHash: String?
}

interface UserRepository : JpaRepository<User, String> {
    fun findByEmail(email: String): User?

    @Query("""
        select u.id as userId, u.emailVerified as emailVerified, a.passwordHash as passwordHash
        from User u, Account a
        where a.userId = u.id and a.providerId = 'credential' and u.email = :email
    """)
    fun findPasswordCredential(@Param("email") email: String): PasswordCredential?

    // For minting a session; call inside a transaction
    @Query("select id, email, name from users where id = :id for share", nativeQuery = true)
    fun lockForShare(@Param("id") id: String): LockedUser?

    // For revoking sessions and issuing links; call inside a transaction, before any other lock. NO KEY: it stops
    // lockForShare, but not the foreign-key check of an insert that points at this user, which a
    // plain FOR UPDATE could deadlock with.
    @Query("select id, email, name from users where id = :id for no key update", nativeQuery = true)
    fun lockForUpdate(@Param("id") id: String): LockedUser?

    // The lock and the check are one statement: if a confirmation holds the row, this waits for
    // it and then finds no unconfirmed row
    @Query(
        "select id, email, name from users where email = :email and email_verified = false for no key update",
        nativeQuery = true,
    )
    fun lockUnconfirmedByEmail(@Param("email") email: String): LockedUser?

    // Records a proof and authorizes nothing, so the guard names the address the token
    // was issued for and deliberately leaves email_verified out: two honest confirmations
    // of the same unchanged address must not conflict.
    @Modifying
    @Transactional
    @Query("update User u set u.emailVerified = true, u.updatedAt = :now where u.id = :id and u.email = :email")
    fun markEmailVerified(@Param("id") id: String, @Param("email") email: String, @Param("now") now: Instant): Int

    // Winning this flip is what authorizes the credential strip, so email_verified *is*
    // in the guard: it serializes concurrent proofs to exactly one stripper, and a row
    // that is already verified — whose credentials belong to the owner who proved it —
    // never matches. Whoever planted the row may have written its name and image, so both go too.
    @Modifying
    @Transactional
    @Query("update User u set u.emailVerified = true, u.name = null, u.image = null, u.updatedAt = :now where u.id = :id and u.email = :email and u.emailVerified = false")
    fun claimUnverified(@Param("id") id: String, @Param("email") email: String, @Param("now") now: Instant): Int
}

// The deletes below are bulk queries on purpose. A derived deleteByX has no transaction of its
// own and throws without one; it also loads the rows first and then deletes them one by one, so
// of two simultaneous sign-outs the second fails because its row is gone.
interface SessionRepository : JpaRepository<Session, String> {
    fun findByTokenHash(tokenHash: String): Session?

    @Modifying
    @Transactional
    @Query("delete from Session s where s.tokenHash = :tokenHash")
    fun deleteByTokenHash(@Param("tokenHash") tokenHash: String): Int

    // flushAutomatically, here and on deleteUnspentByUserId: credential first, sessions last is the
    // order every transaction that revokes sessions keeps. Hibernate would otherwise write the
    // credential at commit, after these deletes.
    @Modifying(flushAutomatically = true)
    @Transactional
    @Query("delete from Session s where s.userId = :userId")
    fun deleteByUserId(@Param("userId") userId: String): Int
}

interface AccountRepository : JpaRepository<Account, String> {
    fun findByUserIdAndProviderId(userId: String, providerId: String): Account?

    // Call inside a transaction
    @Query(
        "select password_hash from accounts where user_id = :userId and provider_id = 'credential' for share",
        nativeQuery = true,
    )
    fun lockPasswordHash(@Param("userId") userId: String): String?

    @Modifying
    @Transactional
    @Query("delete from Account a where a.userId = :userId")
    fun deleteByUserId(@Param("userId") userId: String): Int
}

interface VerificationTokenRepository : JpaRepository<VerificationToken, String> {
    fun findByTokenHash(tokenHash: String): VerificationToken?

    @Modifying
    @Transactional
    @Query("delete from VerificationToken t where t.userId = :userId and t.purpose = :purpose")
    fun deleteByUserIdAndPurpose(@Param("userId") userId: String, @Param("purpose") purpose: String): Int

    @Modifying(flushAutomatically = true)
    @Transactional
    @Query("delete from VerificationToken t where t.userId = :userId and t.consumedAt is null")
    fun deleteUnspentByUserId(@Param("userId") userId: String): Int

    // Consumption is one conditional write, never find-then-update: the affected-row
    // count decides the winner, so a double-submitted link is spent exactly once.
    @Modifying
    @Transactional
    @Query("update VerificationToken t set t.consumedAt = :now where t.id = :id and t.consumedAt is null and t.expiresAt > :now")
    fun consume(@Param("id") id: String, @Param("now") now: Instant): Int
}

// --- DTOs ---
// Non-null String: a missing field, an object or a list is a 400 from Jackson before any lookup,
// alike for known and unknown accounts. (A number is read as its text.)

data class SignUpRequest(val email: String, val password: String, val name: String? = null)
data class SignInRequest(val email: String, val password: String)
data class UserResponse(val id: String, val email: String, val name: String?)
data class SignUpResponse(val status: String = "check_email")
data class AuthResponse(val user: UserResponse, val token: String)
data class SessionResponse(val user: UserResponse, val expiresAt: Instant)
data class VerifyEmailSendRequest(val email: String)
data class VerifyEmailConfirmRequest(val token: String)
data class PasswordResetRequest(val email: String)
data class PasswordResetConfirmRequest(val token: String, val password: String)
data class StatusResponse(val success: Boolean)

// --- mailer ---

// This reference ships no mail transport: provide one as a @Component (JavaMailSender, an HTTP
// provider client). Until you do, nothing is delivered, nobody can confirm an address, and so
// nobody can sign in. The text can hold a live token: keep it out of logs and metrics.
interface Mailer {
    fun send(to: String, subject: String, text: String)
}

// --- response headers ---

// The one place that sets no-store: auth replies hold tokens, and a cached GET /session would
// replay "signed in" after the session has expired. A filter, so that the header is on the
// response before anything can fail, and stays there when Spring writes the error body.
@Configuration
class AuthResponseHeaders {
    @Bean
    fun authNoStore() = FilterRegistrationBean(Filter { request, response, chain ->
        (response as HttpServletResponse).setHeader("Cache-Control", "no-store")
        chain.doFilter(request, response)
    }).apply { addUrlPatterns("/api/auth/*") }
}

// --- controller ---

@RestController
@RequestMapping("/api/auth")
class AuthController(
    private val userRepo: UserRepository,
    private val sessionRepo: SessionRepository,
    private val accountRepo: AccountRepository,
    private val tokenRepo: VerificationTokenRepository,
    private val tx: TransactionTemplate,
    // Spring Boot's own pool. Mail goes out through it, after the response.
    @Qualifier("applicationTaskExecutor") private val background: TaskExecutor,
    mailers: ObjectProvider<Mailer>,
    // Where the emailed links point; the browser routes these paths to the pages that
    // POST back to the confirm endpoints below
    @Value("\${app.base-url:http://localhost:8080}") private val baseUrl: String,
    // The one header your proxy overwrites on every request (cf-connecting-ip, x-real-ip, ...).
    // Empty means the socket address. Never the first X-Forwarded-For entry: a proxy that
    // appends leaves it exactly as the client sent it.
    @Value("\${app.client-ip-header:}") private val clientIpHeader: String,
) {
    private val log = LoggerFactory.getLogger(javaClass)
    private val mailer: Mailer? = mailers.ifAvailable
    private val encoder = BCryptPasswordEncoder(12)
    private val sessionDuration = 7L // days
    private val purposeVerifyEmail = "verify-email"
    private val purposePasswordReset = "password-reset"
    private val verifyEmailTokenTtl: Duration = Duration.ofHours(24)
    private val passwordResetTokenTtl: Duration = Duration.ofMinutes(30)
    private val random = SecureRandom()

    // Verified when there is no stored hash to check, so an unknown address costs the same as a
    // wrong password. Made at boot by the same encoder, so its cost cannot drift from real ones.
    private val dummyHash: String = encoder.encode(generateToken())!!

    init {
        if (mailer == null) log.warn("No Mailer bean configured: sign-ups cannot be confirmed")
    }

    private fun generateToken(): String {
        val bytes = ByteArray(32)
        random.nextBytes(bytes)
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    }

    private fun hashToken(token: String): String =
        MessageDigest.getInstance("SHA-256")
            .digest(token.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }

    // Canonicalize before validating (CWE-180): NFKC first, so a homoglyph such as a
    // fullwidth ＠ (U+FF20) is folded before the single-@ check runs, and the string we
    // validate is the exact string we store and mail — a mailer that normalizes on its
    // own must never see something different from what we checked. Non-ASCII that
    // survives is then rejected outright: this reference does not support
    // internationalized addresses.
    private fun normalizeEmail(raw: String): String =
        Normalizer.normalize(raw, Normalizer.Form.NFKC).trim().lowercase()

    // Strict lowercase RFC 5322 dot-atom on both sides — no quotes, comments, angle
    // brackets, commas, spaces, or non-ASCII — so no mail library can re-parse the
    // string we validated into a different recipient. Exactly one "@", ≤ 254 chars.
    // Uppercase is rejected on purpose: the validator then fails closed on anything
    // that skipped normalizeEmail. IP-literal domains (`user@[127.0.0.1]`) are not
    // accepted.
    private val emailShape = Regex(
        "[a-z0-9!#\$%&'*+/=?^_`{|}~-]+(?:\\.[a-z0-9!#\$%&'*+/=?^_`{|}~-]+)*@[a-z0-9-]+(?:\\.[a-z0-9-]+)*"
    )

    private fun isValidEmail(email: String): Boolean = email.length <= 254 && emailShape.matches(email)

    // bcrypt reads 72 bytes, and encode() throws on more
    private fun isValidPassword(password: String): Boolean =
        password.length >= 8 && password.toByteArray(Charsets.UTF_8).size <= 72

    private fun clientIp(request: HttpServletRequest): String? =
        if (clientIpHeader.isBlank()) request.remoteAddr else request.getHeader(clientIpHeader)

    // DataIntegrityViolationException alone proves nothing: it also covers NOT NULL and
    // too-long values. Read the SQLSTATE and the constraint below it, never the message.
    private fun isUniqueViolation(e: Throwable, constraint: String): Boolean =
        generateSequence(e) { it.cause }
            .filterIsInstance<ConstraintViolationException>()
            .any { it.sqlState == "23505" && it.constraintName == constraint }

    private fun invalidCredentials() = ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid credentials")

    private fun invalidToken() = ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid or expired token")

    // Returns the raw value next to the row: it is stored nowhere, only its SHA-256 is
    private fun newVerificationToken(
        userId: String, email: String, purpose: String, ttl: Duration,
    ): Pair<String, VerificationToken> {
        val raw = generateToken()
        return raw to VerificationToken(
            userId = userId,
            purpose = purpose,
            // The address the token proves control of, captured at issue time
            email = email,
            tokenHash = hashToken(raw),
            expiresAt = Instant.now().plus(ttl),
        )
    }

    // The link activates the password chosen at sign-up, whoever chose it, so say so
    private fun verifyEmailText(rawToken: String): String =
        "Someone created an account with this address and a password. If that was you, confirm it: " +
            "$baseUrl/verify-email?token=$rawToken\nIf it was not you, do not open the link."

    private fun passwordResetText(rawToken: String): String =
        "Choose a new password: $baseUrl/reset-password?token=$rawToken"

    private fun finishSignUpText(rawToken: String): String =
        "Someone signed up with this address. If that was you, choose a password to finish signing up: " +
            "$baseUrl/reset-password?token=$rawToken\nIf it was not you, ignore this mail."

    // Everything that happens for some addresses only goes through here: off the response path,
    // failures logged and never returned, so neither time nor status says which addresses have
    // an account.
    private fun inBackground(what: String, work: () -> Unit) = background.execute {
        try {
            work()
        } catch (e: Exception) {
            log.error("{} failed", what, e)
        }
    }

    // One outstanding reset link per user: issuing a new one retires the old. Call it in a
    // transaction, and mail the raw value it returns only after the commit. It locks the user row
    // first: without that, two overlapping requests each miss the other's token and leave two
    // working links, and a request can deadlock with a reset.
    private fun issueResetToken(userId: String, email: String): String {
        val (raw, token) = newVerificationToken(userId, email, purposePasswordReset, passwordResetTokenTtl)
        userRepo.lockForUpdate(userId)
        tokenRepo.deleteByUserIdAndPurpose(userId, purposePasswordReset)
        tokenRepo.save(token)
        return raw
    }

    // Mails the owner of an unconfirmed address a link to choose a password, and returns false if no
    // unconfirmed account holds the address. It is a password-reset link, never a second confirmation
    // link: a stranger may have signed up with this address first, and a confirmation would activate
    // the stranger's password, while the reset replaces it. For the same reason the first
    // confirmation link stops working here. Call it inside inBackground.
    private fun mailFinishSignUpLink(email: String): Boolean {
        val raw = tx.execute {
            userRepo.lockUnconfirmedByEmail(email)?.let { user ->
                tokenRepo.deleteByUserIdAndPurpose(user.id, purposeVerifyEmail)
                issueResetToken(user.id, email)
            }
        } ?: return false
        mailer?.send(email, "Finish signing up", finishSignUpText(raw))
        return true
    }

    // The only place a Session is minted; every sign-in method added later ends here too. Runs
    // in the caller's transaction, and the caller answers after the commit. Null means refused:
    // return the generic 401.
    // Leave authenticatedAt out, except for a handoff or device code: that proves nothing new, so it
    // passes the value of the session that issued or approved the code, or an old stolen session
    // would make itself a fresh one. A handoff code also keeps the expiry of the session that issued
    // it: add a parameter for that with the feature.
    private fun completeSignIn(
        userId: String,
        method: String,
        request: HttpServletRequest,
        verifiedHash: String? = null,
        authenticatedAt: Instant? = null,
    ): AuthResponse? {
        // Lock the user row, then the credential row. A password reset takes the user row first too:
        // either it commits first and we see its result, or it waits for our commit and deletes
        // the session we insert. Without the locks, a sign-in that read the old hash just before
        // the reset would insert its session just after, and survive it.
        // No ban flag in this build. When there is one, add it to LockedUser and refuse a banned
        // user here, for every method, and in GET /session too, so a session the ban failed to
        // delete dies on its next request.
        val user = userRepo.lockForShare(userId) ?: return null

        // Every method looks at the row that proved the sign-in again here, under the lock, and
        // refuses if it is gone or belongs to someone else. This build has only passwords: a
        // provider sign-in re-reads its accounts row FOR SHARE, a passkey does its conditional
        // counter update, and each needs an argument that names the row, as verifiedHash does here.
        // A link or code consumed in this transaction needs nothing more.
        if (verifiedHash != null && accountRepo.lockPasswordHash(userId) != verifiedHash) return null

        // No second factor in this build. When there is one, and `method` does not already
        // satisfy it, return a challenge here and mint nothing.

        val now = Instant.now()
        val token = generateToken()
        sessionRepo.save(Session(
            userId = user.id,
            tokenHash = hashToken(token),
            ipAddress = clientIp(request),
            userAgent = request.getHeader("User-Agent"),
            expiresAt = now.plus(sessionDuration, ChronoUnit.DAYS),
            authenticatedAt = authenticatedAt ?: now,
        ))
        return AuthResponse(user = UserResponse(user.id, user.email, user.name), token = token)
    }

    // Rate limit this per IP and per address: it sends mail on demand
    @PostMapping("/sign-up")
    fun signUp(@RequestBody req: SignUpRequest): SignUpResponse {
        // Canonicalize email before validation and storage
        val email = normalizeEmail(req.email)
        if (!isValidEmail(email) || !isValidPassword(req.password)) {
            throw ResponseStatusException(
                HttpStatus.BAD_REQUEST, "Invalid email or password (min 8 chars, max 72 bytes)",
            )
        }

        // Always hash password to prevent timing-based email enumeration
        val passwordHash = encoder.encode(req.password)

        val user = User(email = email, name = req.name)
        // Nothing else in a password-only build ever sets email_verified, and a row that proves
        // no identifier is reaped — so sign-up issues the link itself
        val (raw, verification) = newVerificationToken(user.id, email, purposeVerifyEmail, verifyEmailTokenTtl)

        try {
            // One transaction: a user row without its credential would take the address and
            // leave its owner unable to sign in
            tx.executeWithoutResult {
                userRepo.save(user)
                // account_id for the credential provider is the user's own id
                accountRepo.save(Account(
                    userId = user.id,
                    accountId = user.id,
                    providerId = "credential",
                    passwordHash = passwordHash,
                ))
                tokenRepo.save(verification)
            }
            inBackground("Mailing a $purposeVerifyEmail link") {
                mailer?.send(email, "Confirm your email", verifyEmailText(raw))
            }
        } catch (e: DataIntegrityViolationException) {
            // Caught outside the transaction, because the insert may only run at commit. Only a
            // taken email gets the reply below. Anything else is a real failure and must end as
            // a 500: an outage reported as "check your email" creates nothing.
            if (!isUniqueViolation(e, "users_email_key")) throw e
            // Tell the owner, or someone who forgot they have an account waits for a
            // confirmation link that never comes. If nobody has confirmed the account yet, the mail
            // is the link to finish signing up instead.
            inBackground("Mailing an existing-account notice") {
                if (!mailFinishSignUpLink(email)) mailer?.send(
                    email,
                    "You already have an account",
                    "Someone, perhaps you, tried to sign up with this address. It already has an account: " +
                        "sign in or reset your password at $baseUrl/sign-in. If this was not you, ignore this mail.",
                )
            }
        }

        // Same bytes on both branches, and no token, id or session on either. A fake token for a
        // taken address would give it away: one GET /session tells it from a real one. The user
        // signs in after confirming.
        return SignUpResponse()
    }

    @PostMapping("/sign-in")
    fun signIn(@RequestBody req: SignInRequest, request: HttpServletRequest): AuthResponse {
        val credential = userRepo.findPasswordCredential(normalizeEmail(req.email))
        val storedHash = credential?.passwordHash

        // Exactly one verification on every path, against the dummy when there is no hash. It is
        // slow, so it runs before the transaction and not inside it.
        // matches(), unlike encode(), accepts more than 72 bytes and ignores the rest, so anything
        // longer would match on its prefix; no stored password is longer.
        val matches = encoder.matches(req.password, storedHash ?: dummyHash) &&
            req.password.toByteArray(Charsets.UTF_8).size <= 72

        // One answer for every refusal. An unconfirmed address is refused like a wrong password,
        // before any further work: a distinct reply would tell whoever just signed up with it
        // whether that sign-up created the account. The sign-in page shows everyone a "did not get the
        // link?" action instead (POST /verify-email/send).
        if (credential == null || storedHash == null || !matches || !credential.emailVerified) {
            throw invalidCredentials()
        }

        return tx.execute { completeSignIn(credential.userId, "password", request, storedHash) }
            ?: throw invalidCredentials()
    }

    @GetMapping("/session")
    fun getSession(@RequestHeader("Authorization", required = false) auth: String?): SessionResponse {
        val token = auth?.removePrefix("Bearer ")?.trim()
        if (token.isNullOrBlank()) {
            throw ResponseStatusException(HttpStatus.UNAUTHORIZED, "Unauthorized")
        }

        val session = sessionRepo.findByTokenHash(hashToken(token))
            ?: throw ResponseStatusException(HttpStatus.UNAUTHORIZED, "Unauthorized")

        if (session.expiresAt.isBefore(Instant.now())) {
            throw ResponseStatusException(HttpStatus.UNAUTHORIZED, "Unauthorized")
        }

        // Deleted since. A banned user is refused here too, once there is a ban flag
        val user = userRepo.findById(session.userId).orElseThrow {
            ResponseStatusException(HttpStatus.UNAUTHORIZED, "Unauthorized")
        }

        return SessionResponse(
            user = UserResponse(user.id, user.email, user.name),
            expiresAt = session.expiresAt,
        )
    }

    @PostMapping("/sign-out")
    fun signOut(@RequestHeader("Authorization", required = false) auth: String?): StatusResponse {
        val token = auth?.removePrefix("Bearer ")?.trim()
        if (!token.isNullOrBlank()) {
            // Zero rows is fine, the session is already gone. A database error must stay a 500:
            // "signed out" about a session that still works is worse than an error.
            sessionRepo.deleteByTokenHash(hashToken(token))
        }
        return StatusResponse(true)
    }

    // For people whose confirmation link is lost or expired. Sign-up issues the only one; this mails a
    // link to choose a password instead (see mailFinishSignUpLink). Rate limit this per address and
    // per IP (3 per hour is reasonable) — it sends mail on demand — in a bucket of its own: it mails
    // nothing to a confirmed address, so sharing one with password-reset/request would let a stranger
    // use up the owner's resets unnoticed
    @PostMapping("/verify-email/send")
    fun sendVerifyEmail(@RequestBody req: VerifyEmailSendRequest): StatusResponse {
        val email = normalizeEmail(req.email)
        inBackground("Mailing a finish-sign-up link") { mailFinishSignUpLink(email) }

        // Same response whether or not the address has an account: this endpoint must
        // not reveal which addresses are registered
        return StatusResponse(true)
    }

    @PostMapping("/verify-email/confirm")
    // noRollbackFor: a thrown 4xx here must not roll the transaction back. The token is
    // consumed inside it, and a spent link is never revived — rolling back would hand an
    // attacker unlimited retries. Genuine 500-class failures still roll back.
    @Transactional(noRollbackFor = [ResponseStatusException::class])
    fun confirmVerifyEmail(@RequestBody req: VerifyEmailConfirmRequest): StatusResponse {
        // Look up by hash — the raw token was never stored — and require the purpose,
        // so a password-reset link cannot be redeemed as an email confirmation
        val token = tokenRepo.findByTokenHash(hashToken(req.token))
        if (token == null || token.purpose != purposeVerifyEmail) {
            throw invalidToken()
        }

        // User row first, then the token, as in a password reset. The other way round, a reset of
        // the same account deadlocks with this: each holds the row the other one needs next.
        userRepo.lockForUpdate(token.userId)

        // The read above is for data only; this write is the gate
        val now = Instant.now()
        if (tokenRepo.consume(token.id, now) != 1) {
            throw invalidToken()
        }

        // Bind the address the link was issued for, and keep the flag itself out of the
        // guard. Zero rows means the account was re-addressed after the link went out,
        // so the proof says nothing about the address it holds now — discard it
        if (userRepo.markEmailVerified(token.userId, token.email, now) != 1) {
            throw invalidToken()
        }

        // No credential strip here: this link was mailed by the very sign-up that set the password,
        // and by nothing else, so it confirms that password rather than adopting a stranger's
        return StatusResponse(true)
    }

    // Rate limit per address and per IP, as with verify-email/send
    @PostMapping("/password-reset/request")
    fun requestPasswordReset(@RequestBody req: PasswordResetRequest): StatusResponse {
        val email = normalizeEmail(req.email)
        inBackground("Mailing a $purposePasswordReset link") {
            val user = userRepo.findByEmail(email)
            if (user != null) {
                val raw = tx.execute { issueResetToken(user.id, email) }!!
                mailer?.send(email, "Reset your password", passwordResetText(raw))
            }
        }

        return StatusResponse(true)
    }

    @PostMapping("/password-reset/confirm")
    fun confirmPasswordReset(@RequestBody req: PasswordResetConfirmRequest): StatusResponse {
        // Everything that can reject comes before the consume: a rejected password must not
        // burn the link
        if (!isValidPassword(req.password)) {
            throw ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid password (min 8 chars, max 72 bytes)")
        }

        // Read only: turn a junk token away before paying for a hash. Safe because the token is
        // 256 random bits; a 6-digit code would have to reserve an attempt here instead.
        val token = tokenRepo.findByTokenHash(hashToken(req.token))
        if (token == null || token.purpose != purposePasswordReset ||
            token.consumedAt != null || !token.expiresAt.isAfter(Instant.now())
        ) {
            throw invalidToken()
        }

        // A breached-password check, if you add one, goes here
        val passwordHash = encoder.encode(req.password)

        // One transaction. An error rolls all of it back: old password, old sessions, link still
        // usable — never a new password with the attacker's session still alive. A refused proof
        // returns false instead of throwing, so its consume commits: a spent link is never revived.
        if (tx.execute { resetPassword(token, passwordHash) } != true) throw invalidToken()

        inBackground("Mailing a password-changed notice") {
            mailer?.send(
                token.email,
                "Your password was reset",
                "Your password was reset and every device was signed out. If this was not you, " +
                    "reset it again at $baseUrl/sign-in and secure this mailbox.",
            )
        }
        return StatusResponse(true)
    }

    private fun resetPassword(token: VerificationToken, passwordHash: String?): Boolean {
        // The user row comes first, because it is the one row completeSignIn locks for every method
        val user = userRepo.lockForUpdate(token.userId)

        // The read before was for data only; this write is the gate
        val now = Instant.now()
        if (tokenRepo.consume(token.id, now) != 1) return false

        // The user is gone, or now holds a different address and the proof says nothing about it
        if (user == null || user.email != token.email) return false

        if (userRepo.claimUnverified(token.userId, token.email, now) == 1) {
            // The row had never proved control of its address, so everything it carries is
            // unproven — a planted password, a planted passkey, a linked OAuth account.
            // Strip the credentials and write the new password into a fresh one
            accountRepo.deleteByUserId(token.userId)
            accountRepo.save(Account(
                userId = token.userId,
                accountId = token.userId,
                providerId = "credential",
                passwordHash = passwordHash,
            ))
        } else {
            // Already verified: its credentials belong to the owner who proved it, so update in
            // place
            val account = accountRepo.findByUserIdAndProviderId(user.id, "credential")
            if (account != null) {
                accountRepo.save(account.copy(passwordHash = passwordHash, updatedAt = now))
            } else {
                accountRepo.save(Account(
                    userId = user.id,
                    accountId = user.id,
                    providerId = "credential",
                    passwordHash = passwordHash,
                ))
            }
        }

        // A reset is the remedy for a compromised account, so whatever leads back in without the new
        // password dies with it. No session is minted: the user signs in again.
        revokeAccess(token.userId)
        return true
    }

    // Ends everything that opens the account without its new password. Call it in a transaction, with
    // the user row locked, after the credential is written. A password change (which keeps the calling
    // session), a ban and any other credential strip must call it too, never a list of their own: the
    // row one of them forgot is the way back in. Each feature you install adds its rows here, between
    // the two deletes; "What a new password ends" in SKILL.md has the list and its order. Sessions go
    // last.
    private fun revokeAccess(userId: String) {
        tokenRepo.deleteUnspentByUserId(userId)
        sessionRepo.deleteByUserId(userId)
    }
}
