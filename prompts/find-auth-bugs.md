You are checking a login system: the one in this repository. Use TLA+, a formal language whose checker tries every order in which requests can overlap, to find bugs that code review and ordinary tests miss. Then prove each bug against the running app.

The kind of bug you are after: a thief signs in with a stolen password. While the server is still comparing the hash, the owner resets the password, and all sessions are deleted. Then the thief's session is stored. Every request was correct on its own, and the thief is still in.

RULES
- Only what you reproduced against the running app is a finding. The model gives candidates, and many are harmless because of code elsewhere.
- Use a local throwaway database only. Never production, shared staging, or a database with real users. Send no real email or SMS.
- Do not change the app's code until I ask for fixes. Put your model, tests and notes in a new folder outside the repository and tell me where.
- Work only on code I own or may test. If the bug is in a library or framework, do not post it anywhere. Tell me, so that I can report it to the maintainers privately.
- Say plainly what you did not check. "No bug found" is a fine result. An invented one is not.
- Reply in the language I write to you in. If I wrote nothing but this prompt, reply in English.

STEP 1. MAP THE CODE
Read the whole repository, not only the auth folder, and search for writes to each table, not for function names. List, with file:line:
a) Everything that opens an account: passwords, sessions, refresh tokens, remembered devices, API keys, OAuth grants and codes, passkeys, linked logins, reset links, sign-in links, email-change links, one-time codes, pending 2FA challenges, device-login codes, support or impersonation sessions.
b) Everything that ends access: password change, password reset, sign out everywhere, ban, delete, removing a login method, refresh-token reuse detection.
Also what decides who gets in without being access itself, such as the phone for the second step or a recovery address.
c) For each request, its SQL or KV statements in order, and which of them share a transaction. An ORM call outside an explicit transaction commits on its own. Note every row lock, and every place where an affected-row count is ignored.
d) Where access is checked when it is used. If every request reads the user row and refuses a banned user, a leftover session of that user does nothing until the ban is lifted.

Then make a table: one row per thing in (a), one column per action in (b), and one for the moment the owner first proves the address, each cell "ended", "kept on purpose" or "forgotten". Forgotten cells need no race at all. They are the most common bug, so list them as candidates now. If nothing is forgotten, say so. Say in one sentence which things from (a) and (b) the app does not have; a missing way to end access, such as no sign-out or no list of devices, belongs in the report. Where it is a product decision (does a password change end API keys?), assume the strict answer for a reset and say that you assumed it.

If the app has teams, roles, invitations, API tokens, share links or staff accounts, make a second table: one row for everything somebody hands out or starts (invitation, pending transfer, scheduled job, token, a role stored in a token or a session, a session in which staff act as somebody else), one column for each way that person's right ends: role lowered, removed from the team, disabled or deleted. Fill it in by running the app, with a control in which nothing ended. Then ask three questions that need no ending: can somebody give a role above their own, what can the weakest token do to its maker's account, and who can become the first user? These cells need no TLA+ model.
Then suspend a test person, if the app can do that, and let them try to come back, one request after the other: every step that opens an account (invitation, trial, payment, sync job, an admin who adds them), and a second account at the same address. For that, store their address with capitals in the database and sign in with it in lower case. Try each step again after the suspension is lifted: it must work then, or the test proves nothing.
Last, log the SQL of a sign-in, a refresh and a profile change. A save that writes the whole user row from an old copy can undo a reset, a ban or a demotion that answered "done".

STEP 2. WRITE THE TLA+ MODEL
One action per SQL statement, copied from the code as it IS, with file:line in a comment. Model one user and all the requests from step 1 together; split them only if TLC takes minutes. Start from the file below, which runs as it stands. Keep the part "How the database behaves", and replace the requests and the rules with yours, one request at a time.

```tla
---- MODULE Login ----
\* A starting point: one user, a few requests, one action per SQL statement, PostgreSQL at READ COMMITTED.
\* Replace the requests and rules with yours, and end each comment with the file:line it was copied from.
EXTENDS Naturals, FiniteSets
CONSTANT Defects                      \* the protections that are missing in this run
Has(d) == d \in Defects
\* Every protection that can be missing. Each must break a rule, or the rules notice nothing.
AllDefects  == {"claim-keeps-password", "claim-keeps-sessions", "link-skips-2fa", "login-without-lock",
                "login-without-recheck", "count-after-check", "link-before-user"}
\* Those your code lacks. {} is the repaired design.
CodeDefects == {"claim-keeps-password"}

Guesses  == {"guess1", "guess2"}
Requests == {"login", "link", "ask"} \cup Guesses
VARIABLES pc,      \* pc[r]: the next statement of request r; "ok" or "refused" at the end
          user,    \* the user row, committed
          rows,    \* rows of other tables, committed: <<kind, whose, made by>>. No two inserts may make the same row.
          lock,    \* who holds the lock on the user row, or "none"
          tries,   \* wrong guesses so far: a column of the row with the code, which nobody else locks here
          tx,      \* tx[r]: what r has written and not committed. Nobody else sees it.
          seen     \* seen[r]: what r remembers. Find overwrites seen[r].rows; for more, add a field.
vars == <<pc, user, rows, lock, tries, tx, seen>>

\* Two accounts. "squatted": a thief signed up with the owner's address, which nobody has proven yet.
\* "owned": the owner's, with two-step verification, and the thief knows the password.
Squatted == [start |-> "squatted", pw |-> "known", verified |-> FALSE, second |-> FALSE]
Owned    == [start |-> "owned",    pw |-> "known", verified |-> TRUE,  second |-> TRUE,  tries |-> 0]
Limit    == 1                                 \* guesses allowed at a code
Init == /\ user \in {Squatted, Owned}
        /\ rows = {<<"link", "owner", "before">>}
                  \cup (IF user.verified THEN {} ELSE {<<"session", "thief", "before">>})
        /\ pc = [r \in Requests |-> IF r = "ask" THEN "lock" ELSE "start"]
        /\ lock = "none" /\ tries = 0
        /\ tx = [r \in Requests |-> [user |-> user, add |-> {}, del |-> {}]]
        /\ seen = [r \in Requests |-> [user |-> user, rows |-> {}]]

\* ---- How the database behaves. Keep this part.
At(r, step)  == pc[r] = step
Step(r, next) == pc' = [pc EXCEPT ![r] = next]
\* A variable that only a few actions change is named here. Those actions use Step and say what it becomes.
Go(r, next)  == Step(r, next) /\ UNCHANGED tries
\* What a statement of r sees: committed rows and its own writes.
Mine(r)      == (rows \ tx[r].del) \cup tx[r].add
Of(S, k)     == {x \in S : x[1] = k}
\* SELECT ... FOR UPDATE or FOR NO KEY UPDATE on the user row, or an UPDATE of it. Afterwards tx[r].user is the
\* fresh row, and later writes to it change tx[r].user. An INSERT that refers to the user waits only for FOR UPDATE,
\* a DELETE, or an UPDATE that changes a column with a plain unique index (not one on lower(email), nor one with a
\* WHERE). Nobody does that here.
Lock(r, next) == /\ lock \in {"none", r} /\ lock' = r /\ Go(r, next)
                 /\ tx' = (IF lock = r THEN tx ELSE [tx EXCEPT ![r].user = user]) /\ UNCHANGED <<user, rows, seen>>
\* DELETE and UPDATE take two steps: they find rows, then wait for whoever is changing one of them.
\* Rows committed during the wait are missed, and a row deleted during the wait no longer matches.
Find(r, S, next) == /\ seen' = [seen EXCEPT ![r].rows = S] /\ Go(r, next) /\ UNCHANGED <<user, rows, lock, tx>>
Matched(r)       == seen[r].rows \cap Mine(r)
Delete(r, next)  == /\ \A q \in Requests \ {r} : tx[q].del \cap Matched(r) = {}
                    /\ tx' = [tx EXCEPT ![r].del = @ \cup (Matched(r) \cap rows), ![r].add = @ \ Matched(r)]
                    /\ Go(r, next) /\ UNCHANGED <<user, rows, lock, seen>>
Insert(r, x, next) == /\ tx' = [tx EXCEPT ![r].add = @ \cup {x}] /\ Go(r, next) /\ UNCHANGED <<user, rows, lock, seen>>
EndTx(r, next)   == /\ Go(r, next) /\ lock' = (IF lock = r THEN "none" ELSE lock)
                    /\ tx' = [tx EXCEPT ![r].add = {}, ![r].del = {}] /\ UNCHANGED seen
\* Also after a single statement outside a transaction. next is "ok", or the first step of what follows.
Commit(r, next)  == /\ rows' = Mine(r) /\ user' = (IF lock = r THEN tx[r].user ELSE user) /\ EndTx(r, next)
Rollback(r)      == UNCHANGED <<user, rows>> /\ EndTx(r, "refused")

\* ---- login: the thief, with the password.
Login == LET r == "login" IN
  \* SELECT the user, then a slow password hash                                   @ login.ts:31
  \/ /\ At(r, "start") /\ seen' = [seen EXCEPT ![r].user = user]
     /\ Go(r, IF user.pw # "known" THEN "refused" ELSE IF Has("login-without-lock") THEN "insert" ELSE "lock")
     /\ UNCHANGED <<user, rows, lock, tx>>
  \* BEGIN; SELECT ... FOR NO KEY UPDATE                                          @ login.ts:40
  \/ At(r, "lock") /\ Lock(r, "again")
  \* the same hash as before?                                                     @ login.ts:41
  \/ /\ At(r, "again")
     /\ IF tx[r].user.pw # seen[r].user.pw /\ ~Has("login-without-recheck") THEN Rollback(r)
        ELSE Go(r, "insert") /\ UNCHANGED <<user, rows, lock, tx, seen>>
  \* INSERT INTO sessions, or a challenge for the second step                      @ session.ts:12
  \/ At(r, "insert") /\ Insert(r, <<IF seen[r].user.second THEN "challenge" ELSE "session", "thief", r>>, "commit")
  \/ At(r, "commit") /\ Commit(r, "ok")                                          \* COMMIT

\* ---- link: the owner opens the sign-in link from the mail, which proves the address.
Link == LET r == "link" IN
  \* SELECT the link                                                              @ link.ts:15
  \/ At(r, "start") /\ Find(r, Of(rows, "link"), IF Of(rows, "link") = {} THEN "refused"
                                                 ELSE IF Has("link-before-user") THEN "use" ELSE "lock")
  \* BEGIN; SELECT ... FOR NO KEY UPDATE                                          @ link.ts:21
  \/ At(r, "lock") /\ Lock(r, IF Has("link-before-user") THEN "claim" ELSE "find")
  \* DELETE FROM links WHERE id = ... RETURNING                                    @ link.ts:22
  \/ At(r, "find") /\ Find(r, Of(seen[r].rows, "link") \cap Mine(r), "use")
  \/ At(r, "use") /\ Matched(r) # {} /\ Delete(r, IF Has("link-before-user") THEN "lock" ELSE "claim")
  \/ At(r, "use") /\ Matched(r) = {} /\ Rollback(r)
  \* the first proof of the address: UPDATE users SET verified, password = NULL    @ link.ts:27
  \/ /\ At(r, "claim")
     /\ tx' = [tx EXCEPT ![r].user.verified = TRUE,
                         ![r].user.pw = IF tx[r].user.verified \/ Has("claim-keeps-password") THEN @ ELSE "none"]
     /\ Go(r, IF tx[r].user.verified \/ Has("claim-keeps-sessions") THEN "insert" ELSE "sweep")
     /\ UNCHANGED <<user, rows, lock, seen>>
  \* DELETE FROM sessions                                                         @ link.ts:28
  \/ At(r, "sweep") /\ Find(r, Of(Mine(r), "session"), "delete")
  \/ At(r, "delete") /\ Delete(r, "insert")
  \* INSERT INTO sessions, or a challenge for the second step                      @ session.ts:12
  \/ At(r, "insert") /\ Insert(r, <<IF tx[r].user.second /\ ~Has("link-skips-2fa") THEN "challenge" ELSE "session",
                                    "owner", r>>, "commit")
  \/ At(r, "commit") /\ Commit(r, "ok")                                          \* COMMIT

\* ---- ask: somebody asks for a new link, which replaces the old one.
Ask == LET r == "ask" IN
  \/ At(r, "lock")   /\ Lock(r, "find")                      \* BEGIN; SELECT ... FOR NO KEY UPDATE @ send-link.ts:9
  \/ At(r, "find")   /\ Find(r, Of(Mine(r), "link"), "delete") \* DELETE FROM links                @ send-link.ts:10
  \/ At(r, "delete") /\ Delete(r, "insert")                  \* the same DELETE, once nobody else holds the link
  \/ At(r, "insert") /\ Insert(r, <<"link", "owner", r>>, "commit") \* INSERT INTO links           @ send-link.ts:11
  \/ At(r, "commit") /\ Commit(r, "ok")                      \* COMMIT

\* ---- guess: one try at a code. "ok" means that the guess was compared.
Guess(r) ==
  \* UPDATE codes SET tries = tries + 1 WHERE tries < limit, one statement          @ code.ts:18
  \/ /\ At(r, "start") /\ ~Has("count-after-check")
     /\ IF tries < Limit THEN tries' = tries + 1 /\ Step(r, "ok") ELSE Go(r, "refused")
     /\ UNCHANGED <<user, rows, lock, tx, seen>>
  \* the defect: SELECT tries and compare it in the code
  \/ /\ At(r, "start") /\ Has("count-after-check") /\ Go(r, IF tries < Limit THEN "count" ELSE "refused")
     /\ UNCHANGED <<user, rows, lock, tx, seen>>
  \* the defect: then UPDATE codes SET tries = tries + 1
  \/ /\ At(r, "count") /\ tries' = tries + 1 /\ Step(r, "ok") /\ UNCHANGED <<user, rows, lock, tx, seen>>

\* Without this, TLC would call it a deadlock when every request has ended. A request that makes no sense in one of
\* the accounts can start as "refused" in Init.
Ended == (\A r \in Requests : pc[r] \in {"ok", "refused"}) /\ UNCHANGED vars
Next  == Login \/ Link \/ Ask \/ (\E r \in Guesses : Guess(r)) \/ Ended
Spec  == Init /\ [][Next]_vars

\* RULES. Every definition from here on is checked in every state. Put helpers above this line.
\* Once the owner has proven the address, nothing the thief put on the account works.
NothingPlanted == user.start = "squatted" /\ user.verified =>
                    user.pw # "known" /\ \A x \in Of(rows, "session") : x[2] # "thief"
\* With two-step verification on, no first step gives a full session.
SecondStep     == user.start = "owned" => Of(rows, "session") = {}
\* No more guesses are compared than the limit allows.
GuessLimit     == Cardinality({r \in Guesses : pc[r] = "ok"}) <= Limit
====
```

Each name in AllDefects takes one protection away, wherever Has("...") asks for it. Without defects the model is the repaired design. CodeDefects lists what your code lacks today. TLC does not read that by itself: Login.cfg says which defects are in.

```
SPECIFICATION Spec
CONSTANT Defects = {"claim-keeps-password"}
INVARIANTS NothingPlanted SecondStep GuessLimit
```

Run it with Java 11 or newer. If the download is blocked, ask me for the file.

```
curl -fsSLO https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar
java -cp tla2tools.jar tlc2.TLC -difftrace -config Login.cfg Login.tla
```

TLC prints the shortest order of statements that breaks a rule, and stops at the first rule that breaks: check the rules one at a time, and the defects one at a time, to see them all. It looks for deadlocks by itself. In PostgreSQL a deadlock ends one of the two requests with an error, so it costs a request, not an account.

How the database behaves, for PostgreSQL at its default level, READ COMMITTED:
- A statement sees rows that were committed before it began. A DELETE misses rows that another transaction has inserted but not committed, and rows committed while it waited for a lock.
- SELECT ... FOR UPDATE waits for the lock and then returns the locked row fresh. Rows of other tables joined into that same statement can be stale. A second look must be a separate statement after the lock.
- An INSERT that refers to the user row waits for FOR UPDATE on that row, and for an UPDATE that changes a column with a plain unique index. It does not wait for any other UPDATE of it, nor if the index is on lower(email) or has a WHERE.
- Checking in application code and then writing is two steps. DELETE ... RETURNING, or UPDATE ... WHERE used_at IS NULL with the row count checked, is one.
- Redis and similar stores write at once, are not part of the transaction, and are not rolled back.
- A request can die between any two transactions.
For another database or isolation level, look up its rules in its documentation first and model those.

Rules to check, as invariants. Use those that apply:
1. After a reset, a password change, a ban or a sign-out everywhere has answered, nothing it should have ended still works, and nothing works that was created on the strength of such a thing.
2. A one-time link or code works once, only for its own purpose, only for the address it was sent to, and only up to its limit of attempts. Asking for a new code must not give a fresh set.
3. A banned or deleted user cannot get in, and a finished ban is not undone by another request.
4. With 2FA on, no path gives a full session without the second factor.
5. If someone signs up with an address they do not own, nothing they planted (password, passkey, linked login, session) still works once the real owner has proved the address.
6. A sensitive action (new password, new email, new login method) needs a recent sign-in, and no flow turns an old session into a recent one.
7. The last login method, and the last owner of an organization, cannot be removed by two requests at once.
8. No deadlock.

Test the model itself, with a small script for the runs:
- With no defects, every rule holds and nothing deadlocks.
- With each defect alone, TLC catches it, by the rule you meant. "Deadlock" is right only for a defect in the order of locks; anywhere else a step name is mistyped. A model that never fails proves nothing.
- For each request, the rule "it never succeeds" (pc[r] # "ok") is broken. An attack may need the defects for that; a normal sign-in, link or reset must succeed without them. Otherwise that request was never really tried.
- With the defects of the code as it is, whatever breaks is a candidate. Compare every step of the trace with the code again. A wrong step gives a false alarm. A lock that is in the model but not in the code hides a bug.

STEP 3. REPRODUCE EVERY CANDIDATE
Start the app against the throwaway database. For a race, hold one request at the exact statement from the trace, run the other to its end, let the first one go, then try to USE the access over HTTP.
- On PostgreSQL, hold it without touching the app: add a BEFORE INSERT, UPDATE or DELETE trigger that takes pg_advisory_xact_lock_shared(key), while your test connection holds the same key with pg_advisory_lock(key).
- No trigger fires at a SELECT, nor at SELECT ... FOR UPDATE. If the gap is between a plain read and a lock, hold the OTHER request at its last write, uncommitted, start this one, and let it read and then queue for the row. If you hold it at its write instead, it already has the lock, and a real bug looks harmless.
- If both requests write that table, let the trigger hold only the first one to arrive (count with a sequence). Otherwise both stand still, and it looks as if a lock protected the account.
- A row trigger does not fire for a DELETE that finds nothing. Hold the request at another write, or use a statement trigger.
- Wait until the request has arrived. Never sleep a fixed time and hope. One that is held at your trigger shows in pg_locks as locktype 'advisory', not granted. One that waits for a row of the other request shows as 'transactionid' or 'tuple'.
- If the other request cannot end because it waits for the held one, that is the protection at work. Note the line, let go, and look at the result.
- Read links and codes from the app's log or a local fake mail server.
- Judge by what the attacker can do, not by rows left in a table.
- Write each test as what SHOULD hold. It fails now, which is the proof, and it guards the fix later. Start its name with DECISION: if only I can judge what it shows.
- Run controls. Without the overlap, the old password must fail after a reset, and a normal sign-in must work.
- For a race, ask what the overlap gives. If the same person would have the same access after the reset without it, the overlap adds nothing: report the plain hole instead, if there is one.
- If a candidate does not reproduce, find the line that saves it and list it as ruled out, with a test that passes.
- Show that a test which passes could fail, above all if you confirm nothing: remove the locks and second looks from a COPY of the app, outside the repository, and run them there.
- If you cannot run the app, say so and call the candidates unconfirmed.
Then drop the triggers, run the pair 50 times or more, and count how often it goes wrong. Measure the slowest step first, usually the password hash, and work out when each commit lands. A reset that hashes first has to start BEFORE the sign-in it should meet, so try negative delays too. Spread them closely: an even spread can miss a real bug every time. Zero hits does not take back a bug you reproduced. It says how narrow the window is.

STEP 4. REPORT
Start with one line: how many confirmed, ruled out, unconfirmed, and how many are my decision. Then each confirmed bug, worst first:
- what the attacker needs, does and gets, in plain words
- the order of events
- file:line of the statement to change
- one command that shows it: from a fresh checkout, on a throwaway database, it prints in plain words what the attacker gets, with the controls next to it. Run it yourself from a clean copy and paste the real output. A finding without such a command is unconfirmed
- how often it happened without the holds
Then what reproduces but is my decision, not counted as a bug: for example a session from before a ban that works again once the ban is lifted, or, in an app that never asks for a recent sign-in, a new device added from an old session. Say what happens and what each answer would cost.
After that, briefly: the table from step 1, ruled out and why, what you assumed, and what the model leaves out. Be exact about what was shown. TLC tried every order for the few requests in the model. It checks the model, not the code, and it says nothing about password hashing, cookies, CSRF or rate limits.

Then stop and ask me whether to fix. The usual cure, if I say yes:
- Every write that opens the account and every write that ends access first locks the same user row, in one transaction, then looks again under that lock, in a new statement, at everything it relies on: same password hash, link unused, session still there, user not banned.
- Reset, password change and ban all call one shared function that ends access, so no list forgets something.
- Spend one-time things in one conditional statement, and stop when it matches no row.
- Do slow work such as password hashing before the transaction.
- For JWTs or sessions in Redis, keep a version number on the user row, copy it into the session, and compare it on every use.
After a fix, update the model, run it again, and show that the failing tests now pass. Give me the same command with its output before and after the fix, so that a reviewer can see it without reading TLA+. Take the fix out once more and show that it fails again.

Start with step 1 now.
