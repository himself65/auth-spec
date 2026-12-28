----------------------------- MODULE AuthRaces -----------------------------
(***************************************************************************)
(* Races between sign-in, password reset, ban and link issuing, for ONE    *)
(* user, on PostgreSQL at READ COMMITTED.                                  *)
(*                                                                         *)
(* An operation (one HTTP request) is a list of SQL statements, see        *)
(* Program. One interpreter runs them all, so the locking rules are        *)
(* written once. TLC picks every combination of operations and explores    *)
(* every interleaving of their statements, down to the single row lock.    *)
(*                                                                         *)
(* What a proof about this model does not say: see README.md.              *)
(***************************************************************************)
EXTENDS Integers, Sequences, FiniteSets, TLC

CONSTANTS
  N,       \* how many requests run
  Kinds,   \* which operations they may be
  Faults   \* known mistakes to put back in; {} is the current design

P == 1..N
None == [t |-> "none"]

----------------------------------------------------------------------------
(* Rows. The integer is 0 or less for rows that exist at the start, and    *)
(* the number of the request that inserts it otherwise.                    *)

User      == <<"user", 0>>
Acct      == <<"acct", 0>>      \* the password
Planted   == <<"planted", 0>>   \* a passkey or linked login enrolled before the address was proven
Epoch     == <<"epoch", 0>>     \* not a table: which reset came last, so the invariants can tell
Tok(n)    == <<"tok", n>>       \* verification_tokens, magic links
Ses(n)    == <<"ses", n>>       \* sessions; a pending 2FA challenge is one too
Dev(n)    == <<"dev", n>>       \* trusted devices, which skip the second factor

VerifyTok == Tok(0)
ResetTok  == Tok(-1)
MagicTok  == Tok(-2)
ChangeTok == Tok(-3)
OldSes    == Ses(0)
OldChal   == Ses(-1)

OldDev    == Dev(0)

Rows == {User, Acct, Planted, Epoch, VerifyTok, ResetTok, MagicTok, ChangeTok, OldSes, OldChal, OldDev}
        \cup {Tok(p) : p \in P} \cup {Ses(p) : p \in P} \cup {Dev(p) : p \in P}

----------------------------------------------------------------------------
VARIABLES
  db,      \* committed value of every row, or None
  ws,      \* ws[p]: what p's open transaction has written, row -> value
  lk,      \* row locks held: a set of <<row, p, mode>>
  kind,    \* kind[p]: the operation p performs
  pc,      \* pc[p]: index of the statement p runs next; 0 before, -1 after
  scan,    \* scan[p]: the statement being executed row by row
  intx,    \* intx[p]: a transaction is open
  loc,     \* loc[p]: what the request handler remembers between statements
  res,     \* res[p]: how the request ended
  mailed   \* links that have reached the mailbox

vars == <<db, ws, lk, kind, pc, scan, intx, loc, res, mailed>>

(* What a statement of p sees: committed data plus its own writes.         *)
View(p) == [r \in Rows |-> IF r \in DOMAIN ws[p] THEN ws[p][r] ELSE db[r]]

----------------------------------------------------------------------------
(* Row locks. KS = FOR KEY SHARE (every foreign-key check takes it on the  *)
(* user row), S = FOR SHARE, NKU = FOR NO KEY UPDATE (an UPDATE that       *)
(* leaves the key alone), U = FOR UPDATE (a DELETE, or an UPDATE of any    *)
(* column with a unique index: "move address" writes users.email).         *)

Conflicts(a, b) ==
  \/ a = "U" \/ b = "U"
  \/ a = "NKU" /\ b \in {"S", "NKU"}
  \/ b = "NKU" /\ a \in {"S", "NKU"}

(* Only holders block. PostgreSQL also queues a request behind an earlier  *)
(* waiter. Letting it pass only adds behaviours, except that a deadlock    *)
(* through the queue is missed. That takes a request that wants the user   *)
(* row while it holds another row, or a U on the user row. The first does  *)
(* not occur here. "move address" is the second, and it already holds NKU: *)
(* only a KS can be in its way, and in the design whoever has one holds a  *)
(* stronger lock too, so cannot be there. Look again before adding account *)
(* deletion.                                                               *)
Blockers(p, r, mode) ==
  {q \in P \ {p} : \E l \in lk : l[1] = r /\ l[2] = q /\ Conflicts(l[3], mode)}

----------------------------------------------------------------------------
(* Statements. A "scan" finds its rows in a snapshot, then locks them one  *)
(* at a time in any order, waiting where it must. After a lock it checks   *)
(* that row again in its newest version and skips it if it no longer       *)
(* matches. A row that appears after the snapshot is not seen. PostgreSQL  *)
(* promises no order, but two equal statements usually scan alike, so a    *)
(* deadlock between two DELETEs can be hard to reproduce.                  *)
(*                                                                         *)
(* No Match below may depend on a row other than the ones it locks:        *)
(* PostgreSQL does not read those again after a wait, and this would.      *)
(*                                                                         *)
(* zero says what an empty result means: "refuse" rolls back and answers   *)
(* 4xx, "ok" goes on.                                                      *)

Scan(name, mode, zero) == [sql |-> "scan", name |-> name, mode |-> mode, zero |-> zero]
Read(name)  == [sql |-> "read", name |-> name, mode |-> "", zero |-> "refuse"]
Begin       == [sql |-> "begin", name |-> "", mode |-> "", zero |-> ""]
Commit      == [sql |-> "commit", name |-> "", mode |-> "", zero |-> ""]

Has(f) == f \in Faults

Mint  == Scan("mint", "KS", "refuse")
Trust == Scan("trust device", "KS", "refuse")      \* "remember this device" was ticked

(* A proof of the address outranks whatever the row held before it.        *)
Claim ==
  << Scan("claim unverified user", "NKU", "ok"),
     Scan("strip credentials",     "U",   "ok"),
     Scan("strip links",           "U",   "ok"),
     Scan("strip sessions",        "U",   "ok") >>

(* The sign-in transaction, up to its last two steps.                      *)
LockActive(mode) ==
  IF Has("mint-without-user-lock") THEN << >> ELSE << Scan("lock active user", mode, "refuse") >>

ResetWrites ==
  Claim \o << Scan("write new hash", "NKU", "ok") >>
Revokes ==
  << Scan("delete tokens",   "U", "ok"),
     Scan("delete devices",  "U", "ok"),
     Scan("delete sessions", "U", "ok") >>

Issue(purpose) ==
  IF Has("issue-without-transaction")
  THEN << Read("user for " \o purpose),
          Scan("delete old links",   "U",  "ok"),
          Scan("insert link",        "KS", "refuse") >>
  ELSE IF Has("issue-without-user-lock")
  THEN << Read("user for " \o purpose), Begin,
          Scan("delete old links",   "U",   "ok"),
          Scan("insert link",        "KS",  "refuse"), Commit >>
  ELSE << Read("user for " \o purpose), Begin,
          Scan("lock user",          "NKU", "refuse"),
          Scan("delete old links",   "U",   "ok"),
          Scan("insert link",        "KS",  "refuse"), Commit >>

Program(k) ==
  CASE k = "sign-in" ->
         IF Has("sign-in-without-recheck")
         THEN << Read("password hash"), Mint >>
         ELSE << Read("password hash"), Begin,      \* bcrypt runs between these two
                 Scan("lock active user",   "S", "refuse"),
                 Scan("hash is unchanged",  "S", "refuse"),
                 Mint, Commit >>
    [] k = "2fa-challenge" ->
         IF Has("challenge-locks-user-late")
         THEN << Read("challenge"), Begin,
                 Scan("consume challenge", "U", "refuse"),
                 Scan("lock active user",  "S", "refuse"),
                 Mint, Commit >>
         ELSE << Read("challenge"), Begin >> \o LockActive("S")
              \o << Scan("consume challenge", "U", "refuse"), Mint >>
              \o (IF Has("trust-after-commit") THEN << Commit, Trust >> ELSE << Trust, Commit >>)
    [] k = "magic-link" ->
         (IF Has("magic-link-consumed-early")
          THEN << Scan("consume magic link", "U", "refuse"), Begin >> \o LockActive("NKU")
          ELSE << Read("magic link"), Begin >>
               \o LockActive(IF Has("magic-link-locks-share") THEN "S" ELSE "NKU")
               \o << Scan("consume magic link", "U", "refuse") >>)
         \o Claim \o << Mint, Commit >>
    [] k = "verify-email" ->
         CASE Has("verify-without-transaction") ->
                << Scan("consume token", "NKU", "refuse"), Scan("mark verified", "NKU", "refuse") >>
           [] Has("verify-consumes-first") ->
                << Begin, Scan("consume token", "NKU", "refuse"),
                   Scan("mark verified", "NKU", "refuse"), Commit >>
           [] OTHER ->
                << Read("verify token"), Begin, Scan("lock user", "NKU", "refuse"),
                   Scan("consume token", "NKU", "refuse"),
                   Scan("mark verified", "NKU", "refuse"), Commit >>
    [] k = "reset" ->
         << Read("reset token"), Begin >>           \* the new hash is computed between these two
         \o (IF Has("reset-without-user-lock") THEN <<>>
             ELSE << Scan("lock user", "NKU", "refuse") >>)
         \o << Scan("consume token", "NKU", "refuse") >>
         \o (IF Has("reset-revokes-first") THEN Revokes \o ResetWrites
             ELSE ResetWrites \o Revokes)
         \o << Commit >>
    [] k = "ban" ->
         IF Has("ban-deletes-first")
         THEN << Begin >> \o Revokes \o << Scan("set banned", "NKU", "refuse"), Commit >>
         ELSE << Begin, Scan("lock user", "NKU", "refuse"), Scan("set banned", "NKU", "refuse") >>
              \o Revokes \o << Commit >>
    [] k = "sign-out"    -> << Scan("delete own session", "U", "ok") >>   \* one row, no user lock
    [] k = "send-verify" ->       \* the first link is lost: mail one that sets a new password
         << Read("user for verify"), Begin, Scan("lock unverified user", "NKU", "refuse"),
            Scan("delete old links", "U", "ok"), Scan("insert link", "KS", "refuse"), Commit >>
    [] k = "send-reset"  -> Issue("reset")
    [] k = "send-magic"  -> Issue("magic")
    [] k = "send-change" ->       \* the caller asks to move the account to another address
         << Read("own session"), Begin, Scan("lock user", "NKU", "refuse") >>
         \o (IF Has("change-link-without-session-check") THEN << >>
             ELSE << Scan("own session is live", "S", "refuse") >>)
         \o << Scan("delete old links", "U", "ok"), Scan("insert link", "KS", "refuse"), Commit >>
    [] k = "change-email" ->
         << Read("change token"), Begin, Scan("lock user", "NKU", "refuse"),
            Scan("consume token", "NKU", "refuse"), Scan("move address", "U", "refuse"),
            Scan("delete tokens", "U", "ok"), Scan("delete devices", "U", "ok"),
            Scan("delete sessions", "U", "ok"), Commit >>
    [] k = "change-password" ->
         << Read("own session"), Begin, Scan("lock user", "NKU", "refuse") >>
         \o (IF Has("change-password-without-recheck") THEN << >>
             ELSE << Scan("hash is unchanged", "S", "refuse"), Scan("own session is live", "S", "refuse") >>)
         \o << Scan("write new hash", "NKU", "ok"), Scan("delete tokens", "U", "ok"),
               Scan("delete devices", "U", "ok"), Scan("delete other sessions", "U", "ok"), Commit >>

Purpose(k) ==
  CASE k = "verify-email" \/ (k = "send-verify" /\ Has("resend-mails-confirmation")) -> "verify"
    [] k \in {"send-verify", "send-reset", "reset"} -> "reset"
    [] k \in {"send-magic", "magic-link"}    -> "magic"
    [] k \in {"send-change", "change-email"} -> "change"
    [] OTHER                                 -> "none"

(* Requests that redeem a link from the mailbox.                           *)
Redeems(k) == k \in {"verify-email", "reset", "magic-link", "change-email"}

Stmt(p) == Program(kind[p])[pc[p]]

(* Inserting a missing password row locks no more of the user than its     *)
(* foreign key does.                                                       *)
Mode(p, r) == IF Stmt(p).name = "write new hash" /\ r = User THEN "KS" ELSE Stmt(p).mode

----------------------------------------------------------------------------
(* The rows a statement matches in view v.                                 *)

Live(v, r, purpose) ==
  v[r] # None /\ v[r].live /\ (v[r].purpose = purpose \/ Has("link-purpose-ignored"))

IsTok(r) == r[1] = "tok"
IsSes(r) == r[1] = "ses"
IsDev(r) == r[1] = "dev"

(* A link proves one address. It acts only on a user who still has it.     *)
SameAddress(v, t) == t = None \/ v[t] = None \/ v[t].addr = v[User].addr \/ Has("redeem-ignores-address")

Match(p, name, v) ==
  LET k == kind[p]
      t == loc[p].link
  IN CASE name \in {"mint", "insert link", "trust device", "move address"} -> {User}
       [] name = "lock user" -> IF SameAddress(v, t) THEN {User} ELSE {}
       [] name = "lock unverified user" -> IF v[User].verified THEN {} ELSE {User}
       [] name = "lock active user" -> IF v[User].banned \/ ~SameAddress(v, t) THEN {} ELSE {User}
       [] name = "own session is live" -> IF v[OldSes] # None THEN {OldSes} ELSE {}
       [] name = "hash is unchanged" ->
            IF v[Acct] # None /\ v[Acct].hash = loc[p].epoch THEN {Acct} ELSE {}
       [] name \in {"consume token", "consume magic link"} ->
            IF Live(v, t, Purpose(k)) THEN {t} ELSE {}
       [] name = "consume challenge" ->
            IF v[OldChal] # None THEN {OldChal} ELSE {}
       [] name = "mark verified" -> {User}
       [] name = "claim unverified user" -> IF v[User].verified THEN {} ELSE {User}
       [] name = "strip credentials" ->
            IF loc[p].claimed /\ ~Has("claim-without-strip")
            THEN {r \in {Acct, Planted} : v[r] # None} ELSE {}
       [] name = "strip links" ->
            IF loc[p].claimed /\ ~Has("claim-without-strip")
            THEN {r \in Rows : IsTok(r) /\ v[r] # None /\ v[r].live} ELSE {}
       [] name = "strip sessions" ->
            IF loc[p].claimed /\ ~Has("claim-without-strip")
            THEN {r \in Rows : IsSes(r) /\ v[r] # None} ELSE {}
       [] name = "delete own session" -> IF v[OldSes] # None THEN {OldSes} ELSE {}
       [] name = "write new hash" -> IF v[Acct] # None THEN {Acct} ELSE {User}
       [] name = "set banned" -> {User}
       [] name = "delete sessions" -> {r \in Rows : IsSes(r) /\ v[r] # None}
       [] name = "delete other sessions" -> {r \in Rows : IsSes(r) /\ v[r] # None /\ r # OldSes}
       [] name = "delete devices" ->
            {r \in Rows : IsDev(r) /\ v[r] # None /\ ~Has("reset-spares-devices")}
       [] name = "delete tokens" ->
            {r \in Rows : /\ IsTok(r) /\ v[r] # None /\ v[r].live
                          /\ ~Has("reset-deletes-no-links")
                          /\ ~(Has("reset-spares-magic-links") /\ v[r].purpose = "magic")}
       [] name = "delete old links" ->
            {r \in Rows : /\ IsTok(r) /\ v[r] # None
                          /\ \/ v[r].purpose = Purpose(k)
                             \/ k = "send-verify" /\ v[r].purpose = "verify" /\ ~Has("resend-spares-first-link")}

(* What it writes, once it holds a lock on every row in hit.               *)
Writes(p, name, hit, v) ==
  LET k == kind[p]
      t == loc[p].link
  IN CASE name = "mint" ->
            \* A user with 2FA gets a pending challenge until the second factor is proven.
            Ses(p) :> [full  |-> (k = "2fa-challenge" \/ ~v[User].twofa
                                  \/ (k = "magic-link" /\ Has("magic-link-skips-2fa"))),
                       epoch |-> loc[p].epoch]
       [] name \in {"consume token", "consume magic link"} -> t :> [v[t] EXCEPT !.live = FALSE]
       [] name = "mark verified" -> User :> [v[User] EXCEPT !.verified = TRUE]
       [] name = "claim unverified user" ->
            IF hit = {} THEN << >> ELSE User :> [v[User] EXCEPT !.verified = TRUE, !.claimed = TRUE]
       [] name = "write new hash" ->
            Acct :> [hash |-> p] @@ Epoch :> [last |-> p, earned |-> loc[p].epoch = v[Epoch].last]
       [] name = "delete other sessions" ->
            \* The caller's own session stays, and now rests on the new password.
            [r \in hit |-> None] @@ (IF v[OldSes] = None THEN << >> ELSE OldSes :> [v[OldSes] EXCEPT !.epoch = p])
       [] name = "trust device" -> Dev(p) :> [epoch |-> loc[p].epoch]
       [] name = "move address" -> User :> [v[User] EXCEPT !.addr = p, !.verified = TRUE]
       [] name = "set banned" -> User :> [v[User] EXCEPT !.banned = TRUE]
       [] name = "insert link" ->
            \* Anyone may ask for a link and it goes to the mailbox, so it is as old as the
            \* moment it is stored, not as the moment somebody asked for it. Not so a link that
            \* moves the account: it goes where the caller says, so it is as old as their session.
            Tok(p) :> [purpose |-> Purpose(k), live |-> TRUE, addr |-> loc[p].addr,
                       epoch |-> IF k = "send-change" THEN loc[p].epoch ELSE v[Epoch].last]
       [] name \in {"strip credentials", "strip links", "strip sessions", "consume challenge", "delete sessions",
                    "delete own session", "delete tokens", "delete old links", "delete devices"} -> [r \in hit |-> None]
       [] OTHER -> << >>

(* Plain SELECTs: no lock, one atomic look. TRUE means go on. Each one     *)
(* that starts a sign-in also remembers the epoch: the reset that was the  *)
(* latest one when this proof of identity was made.                        *)
ReadOk(p, name) ==
  CASE name = "password hash" -> db[User].verified /\ db[Acct] # None
    [] name = "challenge" -> db[OldChal] # None
    [] name \in {"reset token", "magic link"} -> Live(db, loc[p].link, Purpose(kind[p]))
    [] name = "verify token" -> Live(db, loc[p].link, "verify")
    [] name = "change token" -> Live(db, loc[p].link, "change")
    [] name = "own session" -> db[User].verified /\ db[OldSes] # None /\ db[Acct] # None
    [] name = "user for verify" -> ~db[User].verified
    [] OTHER -> TRUE

ReadEpoch(p, name) ==
  CASE name = "challenge" -> db[OldChal].epoch
    [] name \in {"magic link", "reset token"} -> db[loc[p].link].epoch
    [] name = "own session" -> db[OldSes].epoch
    [] name = "password hash" -> db[Acct].hash
    [] OTHER -> 0

----------------------------------------------------------------------------
NoLoc  == [link |-> None, epoch |-> 0, addr |-> 0, claimed |-> FALSE, astray |-> FALSE]
NoScan == [on |-> FALSE, todo |-> {}, hit |-> {}, wait |-> None]

Order(k) == CHOOSE i \in 1..13 :
  k = <<"sign-in", "2fa-challenge", "magic-link", "verify-email", "reset",
        "ban", "sign-out", "send-verify", "send-reset", "send-magic",
        "send-change", "change-email", "change-password">>[i]

Init ==
  \E verified, twofa, password \in BOOLEAN :
    /\ twofa => verified
    /\ ~password => verified       \* a user who has only ever used links
    /\ db = [r \in Rows |->
               CASE r = User -> [verified |-> verified, banned |-> FALSE, twofa |-> twofa, claimed |-> FALSE, addr |-> 0]
                 [] r = Acct /\ password -> [hash |-> 0]
                 [] r = Epoch -> [last |-> 0, earned |-> TRUE]
                 [] r = Planted /\ ~verified -> [planted |-> TRUE]
                 [] r = VerifyTok /\ ~verified -> [purpose |-> "verify", live |-> TRUE, epoch |-> 0, addr |-> 0]
                 [] r = ResetTok -> [purpose |-> "reset", live |-> TRUE, epoch |-> 0, addr |-> 0]
                 [] r = MagicTok -> [purpose |-> "magic", live |-> TRUE, epoch |-> 0, addr |-> 0]
                 [] r = ChangeTok /\ verified -> [purpose |-> "change", live |-> TRUE, epoch |-> 0, addr |-> 0]
                 [] r = OldDev /\ twofa -> [epoch |-> 0]
                 [] r = OldSes -> [full |-> TRUE, epoch |-> 0]
                 [] r = OldChal /\ twofa -> [full |-> FALSE, epoch |-> 0]
                 [] OTHER -> None]
    /\ mailed = {r \in Rows : IsTok(r) /\ db[r] # None}
    \* The requests are interchangeable, so one order of each combination is enough.
    /\ kind \in {f \in [P -> Kinds] : \A p, q \in P : p < q => Order(f[p]) <= Order(f[q])}
    /\ ws = [p \in P |-> << >>]
    /\ lk = {}
    /\ pc = [p \in P |-> 0]
    /\ scan = [p \in P |-> NoScan]
    /\ intx = [p \in P |-> FALSE]
    /\ loc = [p \in P |-> NoLoc]
    /\ res = [p \in P |-> "running"]

Unlocked(p) == {l \in lk : l[2] # p}

(* p's request is over. What the invariants ask about stays.               *)
Finish(p, how) ==
  /\ pc' = [pc EXCEPT ![p] = -1]
  /\ res' = [res EXCEPT ![p] = how]
  /\ loc' = [loc EXCEPT ![p] = [NoLoc EXCEPT !.link = loc[p].link, !.astray = loc[p].astray]]
  /\ scan' = [scan EXCEPT ![p] = NoScan]
  /\ intx' = [intx EXCEPT ![p] = FALSE]
  /\ ws' = [ws EXCEPT ![p] = << >>]
  /\ lk' = Unlocked(p)

Rollback(p, how) == Finish(p, how) /\ UNCHANGED <<db, kind, mailed>>

(* Everything p wrote becomes visible at once, its locks go. A new link is *)
(* mailed only now.                                                        *)
Publish(p, w) ==
  /\ db' = [r \in Rows |-> IF r \in DOMAIN w THEN w[r] ELSE db[r]]
  /\ mailed' = mailed \cup {r \in DOMAIN w : r = Tok(p) /\ w[r] # None}

Last(p) == pc[p] = Len(Program(kind[p]))

(* Any link may be tried at any endpoint. A dead one is refused at once, so*)
(* only a live one is worth starting from. It can still die on the way.    *)
Start(p) ==
  /\ pc[p] = 0
  /\ \E link \in IF Redeems(kind[p]) THEN {r \in mailed : db[r] # None /\ db[r].live} ELSE {None} :
       loc' = [loc EXCEPT ![p] = [NoLoc EXCEPT !.link = link]]
  /\ pc' = [pc EXCEPT ![p] = 1]
  /\ UNCHANGED <<db, ws, lk, kind, scan, intx, res, mailed>>

DoRead(p) ==
  /\ pc[p] > 0 /\ Stmt(p).sql = "read"
  /\ IF ReadOk(p, Stmt(p).name)
     THEN /\ loc' = [loc EXCEPT ![p].epoch = ReadEpoch(p, Stmt(p).name), ![p].addr = db[User].addr]
          /\ pc' = [pc EXCEPT ![p] = @ + 1]
          /\ UNCHANGED <<db, ws, lk, kind, scan, intx, res, mailed>>
     ELSE Rollback(p, "refused")

DoBegin(p) ==
  /\ pc[p] > 0 /\ Stmt(p).sql = "begin"
  /\ intx' = [intx EXCEPT ![p] = TRUE]
  /\ pc' = [pc EXCEPT ![p] = @ + 1]
  /\ UNCHANGED <<db, ws, lk, kind, scan, loc, res, mailed>>

DoCommit(p) ==
  /\ pc[p] > 0 /\ Stmt(p).sql = "commit"
  /\ Publish(p, ws[p])
  /\ IF Last(p)
     THEN Finish(p, "ok")
     ELSE /\ pc' = [pc EXCEPT ![p] = @ + 1]
          /\ intx' = [intx EXCEPT ![p] = FALSE]
          /\ ws' = [ws EXCEPT ![p] = << >>]
          /\ lk' = Unlocked(p)
          /\ UNCHANGED <<scan, loc, res>>
  /\ UNCHANGED kind

(* The statement has all its locks: apply it. Outside a transaction it     *)
(* commits on its own.                                                     *)
Complete(p, hit, locks) ==
  LET s == Stmt(p)
      w == Writes(p, s.name, hit, View(p)) @@ ws[p]
      epoch == CASE s.name = "consume magic link" /\ hit # {} -> View(p)[loc[p].link].epoch
                 [] s.name = "own session is live" /\ hit # {} -> View(p)[OldSes].epoch
                 [] OTHER -> loc[p].epoch
      astray == loc[p].astray \/ (/\ s.name \in {"consume token", "consume magic link"} /\ hit # {}
                                  /\ View(p)[loc[p].link].addr # View(p)[User].addr)
  IN IF hit = {} /\ s.zero = "refuse"
     THEN Rollback(p, "refused")
     ELSE IF intx[p]
     THEN /\ ws' = [ws EXCEPT ![p] = w]
          /\ lk' = locks
          /\ scan' = [scan EXCEPT ![p] = NoScan]
          /\ pc' = [pc EXCEPT ![p] = @ + 1]
          /\ loc' = [loc EXCEPT ![p].epoch = epoch, ![p].astray = astray,
                                ![p].claimed = @ \/ (s.name = "claim unverified user" /\ hit # {})]
          /\ UNCHANGED <<db, kind, intx, res, mailed>>
     ELSE /\ Publish(p, w)
          /\ IF Last(p)
             THEN Finish(p, "ok")
             ELSE /\ lk' = Unlocked(p)
                  /\ scan' = [scan EXCEPT ![p] = NoScan]
                  /\ pc' = [pc EXCEPT ![p] = @ + 1]
                  /\ loc' = [loc EXCEPT ![p].epoch = epoch, ![p].astray = astray]
                  /\ UNCHANGED <<ws, intx, res>>
          /\ UNCHANGED kind

ScanStart(p) ==
  /\ pc[p] > 0 /\ Stmt(p).sql = "scan" /\ ~scan[p].on
  /\ LET todo == Match(p, Stmt(p).name, View(p))
     IN IF todo = {}
        THEN Complete(p, {}, lk)
        ELSE /\ scan' = [scan EXCEPT ![p] = [NoScan EXCEPT !.on = TRUE, !.todo = todo]]
             /\ UNCHANGED <<db, ws, lk, kind, pc, intx, loc, res, mailed>>

(* Reach for the next row: get its lock, or queue for it.                  *)
ScanRow(p) ==
  /\ scan[p].on
  /\ \E r \in IF scan[p].wait = None THEN scan[p].todo ELSE {scan[p].wait} :
       IF Blockers(p, r, Mode(p, r)) # {}
       THEN /\ scan[p].wait = None
            /\ scan' = [scan EXCEPT ![p].wait = r]
            /\ UNCHANGED <<db, ws, lk, kind, pc, intx, loc, res, mailed>>
       ELSE LET s     == Stmt(p)
                still == r \in Match(p, s.name, View(p))
                hit   == IF still THEN scan[p].hit \cup {r} ELSE scan[p].hit
                todo  == scan[p].todo \ {r}
                locks == IF View(p)[r] = None THEN lk ELSE lk \cup {<<r, p, Mode(p, r)>>}
            IN IF todo = {}
               THEN Complete(p, hit, locks)
               ELSE /\ lk' = locks
                    /\ scan' = [scan EXCEPT ![p] = [on |-> TRUE, todo |-> todo, hit |-> hit, wait |-> None]]
                    /\ UNCHANGED <<db, ws, kind, pc, intx, loc, res, mailed>>

(* The client hangs up, the process dies, the database says no: at any     *)
(* moment the request can end, and its open transaction rolls back.        *)
Abort(p) == pc[p] > 0 /\ Rollback(p, "aborted")

Next == \E p \in P : \/ Start(p) \/ DoRead(p) \/ DoBegin(p) \/ DoCommit(p)
                     \/ ScanStart(p) \/ ScanRow(p) \/ Abort(p)

Spec == Init /\ [][Next]_vars

(* For compare.mjs: exactly these requests, for a user with a proven       *)
(* address.                                                                *)
JustThese == db[User].verified /\ {kind[p] : p \in P} = Kinds

----------------------------------------------------------------------------
(* What must hold in every reachable state.                                *)

Sessions == {r \in Rows : IsSes(r) /\ db[r] # None}
Links    == {r \in Rows : IsTok(r) /\ db[r] # None /\ db[r].live}

(* A new password, by reset or by the owner's change, ends every session   *)
(* but the one that made the change, and none appears later on the         *)
(* strength of the old password, an old challenge or an old link.          *)
NoSessionSurvivesReset == \A s \in Sessions : db[s].epoch = db[Epoch].last

(* The same for every link that could still open or change the account.    *)
NoLinkSurvivesReset == \A t \in Links : db[t].epoch = db[Epoch].last

(* A device trusted before the reset would skip the second factor after it.*)
NoDeviceSurvivesReset ==
  \A r \in Rows : (IsDev(r) /\ db[r] # None) => db[r].epoch = db[Epoch].last

(* No new password on the strength of a session or link that a password    *)
(* change before it had ended.                                             *)
NewPasswordIsEarned == db[Epoch].earned

(* The old mailbox opens nothing once the account has moved.               *)
OldAddressIsPowerless == \A p \in P : res[p] = "ok" => ~loc[p].astray

(* Somebody else may have made the row and be waiting. Once the owner has  *)
(* claimed it, nothing from before is left. (The confirm-your-email link   *)
(* is not a claim: it confirms the password of its own sign-up.)           *)
NothingPlantedSurvivesClaim ==
  db[User].claimed => /\ db[Planted] = None /\ db[OldSes] = None
                      /\ Links \cap {VerifyTok, ResetTok, MagicTok, ChangeTok} = {}
                      /\ (db[Acct] = None \/ db[Acct].hash # 0)

(* Both of these proofs come through the mailbox, so they verify it.       *)
MailboxProofVerifies ==
  (db[Epoch].last # 0 \/ \E p \in P : kind[p] = "magic-link" /\ res[p] = "ok") => db[User].verified

(* Whoever asks for another link may not be the one who chose the password *)
(* on the row, so no link that would confirm it is left.                   *)
ResendConfirmsNothing ==
  (\E p \in P : kind[p] = "send-verify" /\ res[p] = "ok") => \A t \in Links : db[t].purpose # "verify"

BanTakesEffect == \A p \in P : (kind[p] = "ban" /\ res[p] = "ok") => db[User].banned

(* A link is spent only together with what it was for.                     *)
NoLinkWasted ==
  \A t \in Rows : (IsTok(t) /\ db[t] # None /\ ~db[t].live) =>
    /\ db[t].purpose = "verify" => db[User].verified
    /\ db[t].purpose = "reset"  => db[Epoch].last # 0
    /\ db[t].purpose = "change" => db[User].addr # 0

NoSessionForBannedUser == db[User].banned => Sessions = {}

OneLiveLink == \A t, u \in Links : db[t].purpose = db[u].purpose => t = u

LinkUsedOnce ==
  \A p, q \in P : (p # q /\ res[p] = "ok" /\ res[q] = "ok"
                   /\ Redeems(kind[p]) /\ Redeems(kind[q])) => loc[p].link # loc[q].link

(* A spent link was spent on what it was issued for.                       *)
RightPurpose ==
  \A p \in P : (Redeems(kind[p]) /\ res[p] = "ok") =>
    LET t == loc[p].link IN db[t] = None \/ db[t].purpose = Purpose(kind[p])

ChallengeUsedOnce ==
  \A p, q \in P : (p # q /\ kind[p] = "2fa-challenge" /\ kind[q] = "2fa-challenge")
                  => ~(res[p] = "ok" /\ res[q] = "ok")

SecondFactorNotSkipped ==
  db[User].twofa => \A p \in P : (db[Ses(p)] # None /\ db[Ses(p)].full) => kind[p] = "2fa-challenge"

(* A group of requests that all wait for each other. PostgreSQL ends it by *)
(* failing one of them with a 500, and that one may be the ban.            *)
NoDeadlock ==
  ~ \E S \in SUBSET P :
      /\ S # {}
      /\ \A p \in S : /\ scan[p].wait # None
                      /\ Blockers(p, scan[p].wait, Mode(p, scan[p].wait)) \cap S # {}
=============================================================================
