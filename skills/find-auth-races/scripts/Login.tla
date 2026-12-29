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
