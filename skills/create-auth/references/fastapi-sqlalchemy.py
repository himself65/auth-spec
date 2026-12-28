# Reference: FastAPI + SQLAlchemy + PostgreSQL
# This shows the complete auth implementation pattern for Python/FastAPI.
# Packages: fastapi, uvicorn, sqlalchemy[asyncio], asyncpg, bcrypt

# --- db.py ---
import os
from collections.abc import AsyncIterator

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

# hide_parameters: a SQLAlchemy error otherwise prints the bound values, which here are
# password and token hashes, into whatever log catches the traceback
# isolation_level: pinned, because the database's default may be stricter. At REPEATABLE READ a
# password reset that waited for a sign-in does not see the session it inserted, and leaves it
# alive
engine = create_async_engine(
    os.environ["DATABASE_URL"], hide_parameters=True, isolation_level="READ COMMITTED"
)
SessionLocal = async_sessionmaker(engine, expire_on_commit=False)


async def get_db() -> AsyncIterator[AsyncSession]:
    async with SessionLocal() as db:
        yield db


# What a log may say about a store error: its name and SQLSTATE. The driver's own message is not
# covered by hide_parameters and can quote the whole row ("Failing row contains ...").
def describe_error(exc: Exception) -> str:
    return f"{type(exc).__name__} {getattr(getattr(exc, 'orig', None), 'sqlstate', None)}"


# --- models.py ---
import uuid

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, String, UniqueConstraint, func
from sqlalchemy.orm import DeclarativeBase, relationship


class Base(DeclarativeBase):
    pass


# Every datetime column is timezone-aware. A plain DateTime is a zone-less TIMESTAMP: asyncpg
# refuses the aware values this code writes, psycopg hands back naive ones that cannot be
# compared with datetime.now(timezone.utc).
class User(Base):
    __tablename__ = "users"
    # Named, because sign-up has to tell this violation from every other one
    __table_args__ = (UniqueConstraint("email", name="users_email_key"),)

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    email = Column(String, nullable=False)
    name = Column(String, nullable=True)
    image = Column(String, nullable=True)
    email_verified = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )

    accounts = relationship("Account", back_populates="user")
    sessions = relationship("Session", back_populates="user")
    verification_tokens = relationship("VerificationToken", back_populates="user")


class Session(Base):
    __tablename__ = "sessions"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = Column(String, ForeignKey("users.id"), nullable=False)
    # SHA-256 of the raw token, so a leaked database holds no usable session. The raw value
    # exists only in the sign-in response.
    token_hash = Column(String, unique=True, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    ip_address = Column(String, nullable=True)
    user_agent = Column(String, nullable=True)
    # When the user last proved who they are. "Recent sign-in" checks read this column, never
    # created_at; code that rotates a session token copies it over unchanged.
    authenticated_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    user = relationship("User", back_populates="sessions")


class Account(Base):
    __tablename__ = "accounts"
    __table_args__ = (UniqueConstraint("provider_id", "account_id"),)

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = Column(String, ForeignKey("users.id"), nullable=False)
    provider_id = Column(String, nullable=False)
    account_id = Column(String, nullable=False)
    password_hash = Column(String, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )

    user = relationship("User", back_populates="accounts")


class VerificationToken(Base):
    __tablename__ = "verification_tokens"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = Column(String, ForeignKey("users.id"), nullable=False)
    # "verify-email" or "password-reset" — one table, two flows, and the purpose is
    # matched at redemption so a reset link cannot pass as an email confirmation
    purpose = Column(String, nullable=False)
    # The address the token was issued for, so a later address change cannot
    # inherit the proof
    email = Column(String, nullable=False)
    # SHA-256 of the raw token; the raw value exists only inside the emailed link
    token_hash = Column(String, unique=True, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    consumed_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    user = relationship("User", back_populates="verification_tokens")


# --- schemas.py ---
from datetime import datetime
from typing import Literal

from pydantic import BaseModel


# Plain str on purpose: the email is canonicalized and validated by normalize_email /
# is_valid_email in routes.py, never by a schema validator (EmailStr) that would run on
# the raw input first — validate-before-canonicalize is CWE-180. Pydantic does not coerce to
# str, so a missing or non-string field is a 400 (see main.py) before any lookup, alike for
# known and unknown accounts.
class SignUpRequest(BaseModel):
    email: str
    password: str
    name: str | None = None


class SignInRequest(BaseModel):
    email: str
    password: str


class UserResponse(BaseModel):
    id: str
    email: str
    name: str | None

    model_config = {"from_attributes": True}


class SignUpResponse(BaseModel):
    status: Literal["check_email"] = "check_email"


class AuthResponse(BaseModel):
    user: UserResponse
    token: str


class SessionResponse(BaseModel):
    user: UserResponse
    expires_at: datetime


class VerifyEmailSendRequest(BaseModel):
    email: str


class VerifyEmailConfirmRequest(BaseModel):
    token: str


class PasswordResetRequest(BaseModel):
    email: str


class PasswordResetConfirmRequest(BaseModel):
    token: str
    password: str


class StatusResponse(BaseModel):
    success: bool


# --- mailer.py ---
import logging
from collections.abc import Awaitable, Callable

logger = logging.getLogger("auth.mail")

# Absolute base URL for the links we email. Configure it — never derive it from the
# request host, which the caller controls.
APP_BASE_URL = "https://example.com"

# This reference ships no mail transport: assign a real one here (SES, Postmark, SMTP), an
# async callable taking (to, subject, text). Until you do, nothing is delivered, nobody can
# confirm an address, and so nobody can sign in.
mail_transport: Callable[[str, str, str], Awaitable[None]] | None = None


def warn_if_mail_is_not_configured() -> None:
    if mail_transport is None:
        logger.warning("No mail transport configured: sign-ups cannot be confirmed")


async def send_mail(to: str, subject: str, text: str) -> None:
    # Runs in a BackgroundTasks job, after the response. A failure is logged and never
    # reaches the caller: mail goes to some addresses only, so a 500 or a slow reply here
    # would tell them apart. The text can hold a live token, so it is never logged.
    if mail_transport is None:
        return
    try:
        await mail_transport(to, subject, text)
    except Exception:
        logger.exception("Sending %r failed", subject)


async def send_finish_sign_up_link(email: str, token: str) -> None:
    # A password-reset token under another wording, so it opens the same page
    await send_mail(
        email,
        "Choose a password to finish signing up",
        "Choose a password to finish signing up: "
        f"{APP_BASE_URL}/reset-password?token={token}\n"
        "If you did not sign up, ignore this mail.",
    )


async def send_verification_link(email: str, purpose: str, token: str) -> None:
    # The emailed link is the only place the raw token is allowed to exist; the database
    # holds nothing but its SHA-256.
    # Map purpose to a path explicitly rather than interpolating it — the reset page is
    # /reset-password, not /password-reset, and the other reference implementations all
    # mail that path.
    if purpose == "password-reset":
        await send_mail(
            email,
            "Reset your password",
            f"Choose a new password: {APP_BASE_URL}/reset-password?token={token}",
        )
    else:
        # The link activates the password chosen at sign-up, whoever chose it, so say so
        await send_mail(
            email,
            "Confirm your email",
            "Someone created an account with this address and a password. If that was you, "
            f"confirm it: {APP_BASE_URL}/verify-email?token={token}\n"
            "If it was not you, do not open the link.",
        )


async def send_existing_account_notice(email: str) -> None:
    await send_mail(
        email,
        "You already have an account",
        "Someone, perhaps you, tried to sign up with this address. It already has an "
        f"account: sign in or reset your password at {APP_BASE_URL}/sign-in. "
        "If this was not you, ignore this mail.",
    )


async def send_password_changed_notice(email: str) -> None:
    await send_mail(
        email,
        "Your password was reset",
        "Your password was reset and every device was signed out. If this was not you, "
        f"reset it again at {APP_BASE_URL}/sign-in and secure this mailbox.",
    )


# --- routes.py ---
import asyncio
import hashlib
import logging
import os
import re
import secrets
import unicodedata
import uuid
from datetime import datetime, timedelta, timezone

import bcrypt
from fastapi import APIRouter, BackgroundTasks, Depends, Header, HTTPException, Request
from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from db import SessionLocal, describe_error, get_db
from mailer import (
    send_existing_account_notice,
    send_finish_sign_up_link,
    send_password_changed_notice,
    send_verification_link,
)
from models import Account, Session, User, VerificationToken
from schemas import (
    AuthResponse,
    PasswordResetConfirmRequest,
    PasswordResetRequest,
    SessionResponse,
    SignInRequest,
    SignUpRequest,
    SignUpResponse,
    StatusResponse,
    UserResponse,
    VerifyEmailConfirmRequest,
    VerifyEmailSendRequest,
)

logger = logging.getLogger("auth")

router = APIRouter(prefix="/api/auth")

SESSION_DURATION = timedelta(days=7)
VERIFY_EMAIL_DURATION = timedelta(hours=24)
PASSWORD_RESET_DURATION = timedelta(minutes=30)

# The one header your proxy overwrites on every request (cf-connecting-ip, x-real-ip, ...).
# Unset means the socket address. Never the first X-Forwarded-For entry: a proxy that
# appends leaves it exactly as the client sent it. Run uvicorn with --no-proxy-headers: by
# default it replaces the socket address with an X-Forwarded-For entry when the peer is local.
CLIENT_IP_HEADER = os.environ.get("CLIENT_IP_HEADER")


def client_ip(request: Request) -> str | None:
    if CLIENT_IP_HEADER:
        return request.headers.get(CLIENT_IP_HEADER)
    return request.client.host if request.client else None


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(12)).decode()


def verify_password(password: str, hashed: str) -> bool:
    # bcrypt reads 72 bytes and the library raises on more. No stored password is longer (see
    # is_valid_password), so a longer one is wrong, but it must cost the same as any other.
    raw = password.encode()
    return bcrypt.checkpw(raw[:72], hashed.encode()) and len(raw) <= 72


# Verified when there is no stored hash to check, so an unknown address costs the same as a
# wrong password. Made at boot by the same function, so its cost cannot drift from real ones.
DUMMY_HASH = hash_password(secrets.token_hex(32))


def is_valid_password(password: str) -> bool:
    return len(password) >= 8 and len(password.encode()) <= 72


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


# Canonicalize before validating (CWE-180): NFKC first, so a homoglyph such as a
# fullwidth ＠ (U+FF20) is folded before the single-@ check runs, and the string we
# validate is the exact string we store and mail — a mailer that normalizes on its own
# must never see something different from what we checked. Non-ASCII that survives is then
# rejected outright: this reference does not support internationalized addresses.
def normalize_email(raw: str) -> str:
    return unicodedata.normalize("NFKC", raw).strip().lower()


# Strict lowercase RFC 5322 dot-atom on both sides — no quotes, comments, angle brackets,
# commas, spaces, or non-ASCII — so no mail library can re-parse the string we validated
# into a different recipient. Exactly one "@", ≤ 254 chars. Uppercase is rejected on
# purpose: the validator then fails closed on anything that skipped normalize_email.
# IP-literal domains (`user@[127.0.0.1]`) are not accepted.
_EMAIL_SHAPE = re.compile(
    r"[a-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[a-z0-9!#$%&'*+/=?^_`{|}~-]+)*"
    r"@[a-z0-9-]+(?:\.[a-z0-9-]+)*"
)


def is_valid_email(email: str) -> bool:
    return len(email) <= 254 and _EMAIL_SHAPE.fullmatch(email) is not None


# IntegrityError alone proves nothing: it also covers NOT NULL and foreign-key failures. Read
# the SQLSTATE and the constraint from the driver's own error, never from the message.
def is_unique_violation(exc: IntegrityError, constraint: str) -> bool:
    # SQLAlchemy wraps asyncpg's error and keeps the original as __cause__. With psycopg it
    # is exc.orig itself, and the name is at .diag.constraint_name.
    err = getattr(exc.orig, "__cause__", None)
    return (
        getattr(err, "sqlstate", None) == "23505"
        and getattr(err, "constraint_name", None) == constraint
    )


def new_verification_token(
    user_id: str, email: str, purpose: str, duration: timedelta
) -> tuple[str, VerificationToken]:
    raw = secrets.token_hex(32)
    return raw, VerificationToken(
        user_id=user_id,
        purpose=purpose,
        email=email,
        token_hash=hash_token(raw),
        expires_at=datetime.now(timezone.utc) + duration,
    )


async def mail_password_link(email: str, finish_sign_up: bool = False) -> bool:
    """Mail a link to choose a password, and return whether one was issued.

    finish_sign_up is for an address that nobody has confirmed yet: it retires the confirmation
    link too, and does nothing for a confirmed address. Such an address never gets another
    confirmation link, because whoever asks may not be the one whose password is on the row. A
    stranger may have signed up with it before its owner did, and confirming would activate the
    stranger's password; the reset replaces it and strips the row.
    """
    # A BackgroundTasks job: the lookup, the insert and the mail all happen after the
    # response, so neither their time nor their failure can say whether the address has an
    # account. The request's own db session is closed by then; open a new one.
    try:
        async with SessionLocal() as db:
            # Locks the user row, like lock_user below. Without that, two overlapping requests
            # each miss the other's token and leave two working links, and a request can
            # deadlock with a reset.
            result = await db.execute(
                select(User).where(User.email == email).with_for_update(key_share=True)
            )
            user = result.scalar_one_or_none()
            if not user or (finish_sign_up and user.email_verified):
                return False

            # One outstanding link — issuing a new one retires the old
            retired = ["password-reset"]
            if finish_sign_up:
                retired.append("verify-email")
            await db.execute(
                delete(VerificationToken).where(
                    VerificationToken.user_id == user.id,
                    VerificationToken.purpose.in_(retired),
                )
            )
            raw, verification = new_verification_token(
                user.id, user.email, "password-reset", PASSWORD_RESET_DURATION
            )
            db.add(verification)
            await db.commit()
    except Exception as exc:
        # Token not stored, so there is nothing to mail
        logger.error("Issuing a password-reset token failed: %s", describe_error(exc))
        return False

    if finish_sign_up:
        await send_finish_sign_up_link(user.email, raw)
    else:
        await send_verification_link(user.email, "password-reset", raw)
    return True


async def mail_duplicate_sign_up(email: str) -> None:
    # Someone who has an account hears so, or they wait for a confirmation link that never
    # comes. An address nobody has confirmed gets the link that finishes the sign-up instead. If
    # that link could not be stored, the notice goes out: it holds no link and is still true.
    if not await mail_password_link(email, finish_sign_up=True):
        await send_existing_account_notice(email)


async def lock_user(db: AsyncSession, user_id: str) -> str | None:
    """Lock the user row until the transaction ends, and return its email."""
    # key_share=True is FOR NO KEY UPDATE. It stops complete_sign_in, but not the foreign-key
    # check of an insert that points at this user, which a plain FOR UPDATE could deadlock with.
    result = await db.execute(
        select(User.email).where(User.id == user_id).with_for_update(key_share=True)
    )
    return result.scalar_one_or_none()


async def revoke_access(db: AsyncSession, user_id: str) -> None:
    """End what could let someone back in without the new password, sessions last.

    Call it after lock_user and the credential write, in the same transaction. A password change
    (which keeps the calling session), a ban and any other credential strip call it too, once the
    build has them: with a list of their own, the row that one list forgot is the way back in.
    Each installed feature adds its rows above the sessions, in the order of "What a new password
    ends" in SKILL.md, which also says what a verified account keeps.
    """
    await db.execute(
        delete(VerificationToken).where(
            VerificationToken.user_id == user_id,
            VerificationToken.consumed_at.is_(None),
        )
    )
    await db.execute(delete(Session).where(Session.user_id == user_id))


async def complete_sign_in(
    db: AsyncSession,
    request: Request,
    user_id: str,
    method: str,
    verified_hash: str | None = None,
    authenticated_at: datetime | None = None,
) -> AuthResponse | None:
    """The only place a Session is minted; every sign-in method added later ends here too.

    Runs in the caller's transaction, which the caller commits before it answers. None means
    refused: roll back and return the generic 401.

    Pass authenticated_at only when redeeming a handoff or device code, with the value of the
    session that issued or approved it. Redeeming proves nothing new: with the default, now, an
    old stolen session would turn itself into a fresh one that may enrol a passkey. A handoff
    code also keeps the expiry of the session that issued it: add a parameter for that with
    the feature.
    """
    # Lock the user row, then the credential row. A password reset takes the user row first too:
    # either it commits first and we see its result, or it waits for our commit and deletes
    # the session we insert. Without the locks, a sign-in that read the old hash just before
    # the reset would insert its session just after, and survive it.
    result = await db.execute(
        select(User)
        .where(User.id == user_id)
        .with_for_update(read=True)
        # Otherwise a User already loaded in this db session keeps its old attributes
        .execution_options(populate_existing=True)
    )
    user = result.scalar_one_or_none()
    # No ban flag in this build. When there is one, refuse a banned user here, for every method,
    # and in GET /session too, so a session the ban failed to delete dies on its next request.
    if not user:
        return None

    # Every method looks again, under the lock, at the row that proved it, and refuses if it is
    # gone or belongs to someone else: a provider re-reads its Account FOR SHARE, a passkey does
    # its conditional counter update (each needs an argument that names the row, as verified_hash
    # does here). Otherwise a sign-in through a linked account that the owner has just removed
    # still gets a session. A link or code consumed in this transaction needs nothing more.
    if verified_hash is not None:
        result = await db.execute(
            select(Account.password_hash)
            .where(Account.user_id == user_id, Account.provider_id == "credential")
            .with_for_update(read=True)
        )
        if result.scalar_one_or_none() != verified_hash:
            return None

    # No second factor in this build. When there is one, and `method` does not already
    # satisfy it, return a challenge here and mint nothing.

    now = datetime.now(timezone.utc)
    token = secrets.token_hex(32)
    db.add(
        Session(
            user_id=user.id,
            token_hash=hash_token(token),
            expires_at=now + SESSION_DURATION,
            ip_address=client_ip(request),
            user_agent=request.headers.get("user-agent"),
            authenticated_at=authenticated_at or now,
        )
    )
    return AuthResponse(user=UserResponse.model_validate(user), token=token)


# Rate limit this per IP and per address: it sends mail on demand. See the rate-limiting
# feature.
@router.post("/sign-up", response_model=SignUpResponse)
async def sign_up(
    req: SignUpRequest, background: BackgroundTasks, db: AsyncSession = Depends(get_db)
):
    # Canonicalize email before validation and storage
    email = normalize_email(req.email)

    if not is_valid_email(email) or not is_valid_password(req.password):
        raise HTTPException(
            status_code=400, detail="Invalid email or password (min 8 chars, max 72 bytes)"
        )

    # Always hash password to prevent timing-based email enumeration. In a thread, as
    # everywhere below: bcrypt would hold up the event loop, and every other request, for
    # its full run.
    hashed = await asyncio.to_thread(hash_password, req.password)

    # Generate the id up front — SQLAlchemy column defaults only fire at flush,
    # and the rows below need the value now
    user = User(id=str(uuid.uuid4()), email=email, name=req.name)
    # For the credential provider, account_id is the new user's id
    account = Account(
        user_id=user.id,
        provider_id="credential",
        account_id=user.id,
        password_hash=hashed,
    )
    # Only this link or a password reset sets email_verified in this build, and a row that
    # never proves an identifier is reaped — so sign-up issues the confirmation token
    # in the same transaction that creates the user
    raw, verification = new_verification_token(
        user.id, email, "verify-email", VERIFY_EMAIL_DURATION
    )

    try:
        db.add_all([user, account, verification])
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        # Only a taken email gets the reply below. Anything else is a real failure and must
        # end as a 500: an outage reported as "check your email" creates nothing.
        if not is_unique_violation(exc, "users_email_key"):
            raise
        background.add_task(mail_duplicate_sign_up, email)
    else:
        background.add_task(send_verification_link, email, "verify-email", raw)

    # Same bytes on both branches, and no token, id or session on either. A fake token for a
    # taken address would give it away: one GET /session tells it from a real one. The user
    # signs in after confirming.
    return SignUpResponse()


@router.post("/sign-in", response_model=AuthResponse)
async def sign_in(req: SignInRequest, request: Request, db: AsyncSession = Depends(get_db)):
    # Canonicalize email before lookup
    email = normalize_email(req.email)

    result = await db.execute(
        select(User.id, User.email_verified, Account.password_hash)
        .join(Account, Account.user_id == User.id)
        .where(User.email == email, Account.provider_id == "credential")
    )
    row = result.one_or_none()
    stored_hash = row.password_hash if row else None
    # Hold no transaction or pooled connection while bcrypt runs
    await db.rollback()

    # Exactly one verification on every path, against the dummy when there is no hash
    matches = await asyncio.to_thread(verify_password, req.password, stored_hash or DUMMY_HASH)

    # One answer for every refusal. An unconfirmed address is refused like a wrong password,
    # before any further work: a distinct reply would tell whoever just signed up with it
    # whether that sign-up created the account. The sign-in page shows everyone a "did not get
    # the link?" action instead (POST /verify-email/send).
    if not row or not stored_hash or not matches or not row.email_verified:
        raise HTTPException(status_code=401, detail="Invalid credentials")

    auth = await complete_sign_in(db, request, row.id, "password", verified_hash=stored_hash)
    if not auth:
        await db.rollback()
        raise HTTPException(status_code=401, detail="Invalid credentials")

    # Hand out the token only once its row is stored
    await db.commit()
    return auth


@router.get("/session", response_model=SessionResponse)
async def get_session(
    authorization: str = Header(default=""),
    db: AsyncSession = Depends(get_db),
):
    token = authorization.removeprefix("Bearer ").strip()
    if not token:
        raise HTTPException(status_code=401, detail="Unauthorized")

    result = await db.execute(select(Session).where(Session.token_hash == hash_token(token)))
    session = result.scalar_one_or_none()

    if not session or session.expires_at < datetime.now(timezone.utc):
        raise HTTPException(status_code=401, detail="Unauthorized")

    result = await db.execute(select(User).where(User.id == session.user_id))
    user = result.scalar_one_or_none()
    # Deleted since. A banned user is refused here too, once there is a ban flag
    if not user:
        raise HTTPException(status_code=401, detail="Unauthorized")

    return SessionResponse(
        user=UserResponse.model_validate(user),
        expires_at=session.expires_at,
    )


@router.post("/sign-out", response_model=StatusResponse)
async def sign_out(
    authorization: str = Header(default=""),
    db: AsyncSession = Depends(get_db),
):
    token = authorization.removeprefix("Bearer ").strip()
    if token:
        # No row is fine, the session is already gone. A database error must stay a 500:
        # "signed out" about a session that still works is worse than an error.
        await db.execute(delete(Session).where(Session.token_hash == hash_token(token)))
        await db.commit()

    return StatusResponse(success=True)


# Sign-up mails the only confirmation link; this route is for people whose link is lost or
# expired. Rate limit it per address and per IP (3/hour is reasonable), because it sends mail on
# demand, in a bucket of its own: it mails nothing to a confirmed address, so sharing one with
# /password-reset/request would let a stranger use up the owner's resets unnoticed.
# See the rate-limiting feature.
@router.post("/verify-email/send", response_model=StatusResponse)
async def send_verify_email(req: VerifyEmailSendRequest, background: BackgroundTasks):
    # Canonicalize email before lookup
    email = normalize_email(req.email)
    background.add_task(mail_password_link, email, finish_sign_up=True)

    # Same 200 whether or not the address has an account
    return StatusResponse(success=True)


@router.post("/verify-email/confirm", response_model=StatusResponse)
async def confirm_verify_email(req: VerifyEmailConfirmRequest, db: AsyncSession = Depends(get_db)):
    token_hash = hash_token(req.token)

    # The purpose is part of the lookup: a password-reset token must not be
    # redeemable as an email confirmation
    result = await db.execute(
        select(VerificationToken).where(
            VerificationToken.token_hash == token_hash,
            VerificationToken.purpose == "verify-email",
        )
    )
    verification = result.scalar_one_or_none()

    if not verification:
        raise HTTPException(status_code=400, detail="Invalid or expired token")

    # User row first, then the token, as in a password reset. The other way round, a reset of the
    # same account deadlocks with this: each holds the row the other one needs next.
    await lock_user(db, verification.user_id)

    # Consume with one conditional write and check the affected-row count — a
    # find-then-update here is a race, and two requests would both redeem the link
    now = datetime.now(timezone.utc)
    consumed = await db.execute(
        update(VerificationToken)
        .where(
            VerificationToken.id == verification.id,
            VerificationToken.consumed_at.is_(None),
            VerificationToken.expires_at > now,
        )
        .values(consumed_at=now)
    )

    if consumed.rowcount != 1:
        await db.rollback()
        raise HTTPException(status_code=400, detail="Invalid or expired token")

    # Bind the proof to the address it was made about. email_verified stays out of
    # this guard — the write records a proof and authorizes nothing, so two honest
    # confirms of the same unchanged address must not collide. Zero rows means the
    # address changed after the link went out: discard the proof.
    proved = await db.execute(
        update(User)
        .where(User.id == verification.user_id, User.email == verification.email)
        .values(email_verified=True)
    )

    if proved.rowcount != 1:
        # Commit, do not roll back: the token was consumed above and a spent link is
        # never revived. Rolling back here would hand an attacker unlimited retries.
        await db.commit()
        raise HTTPException(status_code=400, detail="Invalid or expired token")

    # No credential strip here: this link was mailed by the very sign-up that set the
    # password, so it confirms that password rather than adopting a stranger's. A link that
    # anyone may request for any address must strip a row that was never confirmed.
    await db.commit()

    return StatusResponse(success=True)


# Rate limit as above.
@router.post("/password-reset/request", response_model=StatusResponse)
async def request_password_reset(req: PasswordResetRequest, background: BackgroundTasks):
    # Canonicalize email before lookup
    email = normalize_email(req.email)
    background.add_task(mail_password_link, email)

    # Same 200 whether or not the address has an account
    return StatusResponse(success=True)


@router.post("/password-reset/confirm", response_model=StatusResponse)
async def confirm_password_reset(
    req: PasswordResetConfirmRequest,
    background: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
):
    # Everything that can reject comes before the consume — a rejected password must not
    # burn the link
    if not is_valid_password(req.password):
        raise HTTPException(
            status_code=400, detail="Password must be at least 8 characters, at most 72 bytes"
        )

    # Read only: turn a junk token away before paying for a hash. Safe because the token is
    # 256 random bits; a 6-digit code would have to reserve an attempt here instead.
    result = await db.execute(
        select(
            VerificationToken.id, VerificationToken.user_id, VerificationToken.email
        ).where(
            VerificationToken.token_hash == hash_token(req.token),
            VerificationToken.purpose == "password-reset",
            VerificationToken.consumed_at.is_(None),
            VerificationToken.expires_at > datetime.now(timezone.utc),
        )
    )
    verification = result.one_or_none()
    await db.rollback()

    if not verification:
        raise HTTPException(status_code=400, detail="Invalid or expired token")

    # A breached-password check, if you add one, goes here
    hashed = await asyncio.to_thread(hash_password, req.password)

    # From here to the last commit is one transaction. An error rolls all of it back: old
    # password, old sessions, link still usable — never a new password with the attacker's
    # session still alive.
    #
    # The user row comes first, because it is the one row complete_sign_in locks for every method.
    current_email = await lock_user(db, verification.user_id)

    now = datetime.now(timezone.utc)
    consumed = await db.execute(
        update(VerificationToken)
        .where(
            VerificationToken.id == verification.id,
            VerificationToken.consumed_at.is_(None),
            VerificationToken.expires_at > now,
        )
        .values(consumed_at=now)
    )

    if consumed.rowcount != 1:
        await db.rollback()
        raise HTTPException(status_code=400, detail="Invalid or expired token")

    if current_email != verification.email:
        # The user is gone, or now holds a different address and the proof says nothing about
        # it. Commit, do not roll back: the token was consumed above and a spent link is never
        # revived, even though this reset changes nothing else.
        await db.commit()
        raise HTTPException(status_code=400, detail="Invalid or expired token")

    # Claim the row if it has never proven mailbox control. email_verified belongs in
    # *this* guard: winning the flip is what authorizes the strip below, and a row
    # that is already verified must never be stripped — its credentials belong to the
    # owner who proved it.
    claimed = await db.execute(
        update(User)
        .where(
            User.id == verification.user_id,
            User.email == verification.email,
            User.email_verified.is_(False),
        )
        # Whoever planted the row may have written its name and image
        .values(email_verified=True, name=None, image=None)
    )

    if claimed.rowcount == 1:
        # This reset is the first proof of mailbox control the row has ever had, so
        # everything it carries is unproven — a planted password, a planted passkey,
        # a linked provider. Drop every account row, then write the new password into
        # a fresh credential row, since the strip deleted the old one.
        await db.execute(delete(Account).where(Account.user_id == verification.user_id))
        db.add(
            Account(
                user_id=verification.user_id,
                provider_id="credential",
                account_id=verification.user_id,
                password_hash=hashed,
            )
        )
    else:
        # Already verified: rotate the password in place
        result = await db.execute(
            select(Account).where(
                Account.user_id == verification.user_id,
                Account.provider_id == "credential",
            )
        )
        account = result.scalar_one_or_none()

        if account:
            account.password_hash = hashed
        else:
            db.add(
                Account(
                    user_id=verification.user_id,
                    provider_id="credential",
                    account_id=verification.user_id,
                    password_hash=hashed,
                )
            )

    # Credential first, sessions last: the order every transaction that revokes sessions keeps
    await db.flush()

    # A reset is the remedy for a compromised account, so no session and no link of the
    # attacker's may survive it. Mint none either — require a fresh sign-in.
    await revoke_access(db, verification.user_id)

    await db.commit()
    background.add_task(send_password_changed_notice, verification.email)

    return StatusResponse(success=True)


# --- main.py ---
import logging
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError

from db import describe_error
from mailer import warn_if_mail_is_not_configured
from routes import router

logger = logging.getLogger("auth")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    warn_if_mail_is_not_configured()
    yield


app = FastAPI(lifespan=lifespan)
app.include_router(router)


# Malformed JSON, a missing field and a wrong type get one answer. FastAPI's own is a 422 that
# repeats the submitted values, which can include the password.
@app.exception_handler(RequestValidationError)
async def invalid_body(request: Request, exc: RequestValidationError) -> JSONResponse:
    return JSONResponse({"detail": "Invalid request body"}, status_code=400)


# The one place that sets no-store, on errors too: auth replies hold tokens, and a cached
# GET /session would replay "signed in" after the session has expired. Unhandled errors become
# JSON here, because Starlette's own 500 is made outside every middleware and would miss the
# header.
@app.middleware("http")
async def finish_reply(
    request: Request, call_next: Callable[[Request], Awaitable[Response]]
) -> Response:
    try:
        response = await call_next(request)
    except Exception as exc:
        if isinstance(exc, SQLAlchemyError):
            logger.error("%s %s: %s", request.method, request.url.path, describe_error(exc))
        else:
            logger.exception("%s %s failed", request.method, request.url.path)
        response = JSONResponse({"detail": "Internal server error"}, status_code=500)
    if request.url.path.startswith("/api/auth/"):
        response.headers["Cache-Control"] = "no-store"
    return response
