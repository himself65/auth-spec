# When the map is not enough: TLA+

`check-flows.mjs` knows one kind of rule: what must be gone after a request, and what works once. Some login rules are of another kind. For those, write a model in TLA+, a language whose checker (TLC) tries every order and prints the shortest one that breaks a rule.

| Question | In the template |
|---|---|
| Somebody signs up with an address that is not theirs. Does anything they left there (password, session, passkey, linked login) still work once the owner has proven the address? | `NothingPlanted` |
| Two-step verification is on. Does any way in skip it: a link, a remembered device, a social login, a session made while it was being turned on? | `SecondStep` |
| Can guesses at a code that overlap get more tries than the limit? | `GuessLimit` |
| Can two requests at once remove the last login method, or the last owner of an organization? | write the rule |
| Can an old session be turned into a fresh one, or one that never expires? | write the rule |

If none of these applies, or reading the code already answers it, skip this step. Most bugs are found by the table in step 1 and the checker. Do not use a model for password hashing, cookies, CSRF or rate limits; it says nothing about them.

## Write it

Copy `scripts/Login.tla` and replace its requests with yours. It runs as it stands, so change one request at a time and run it after each:

```bash
node ${CLAUDE_SKILL_DIR}/scripts/tlc.mjs Login.tla
```

This needs Node 18 and Java 11. The first run downloads TLC, 2 MB, from the TLA+ project's releases on GitHub and checks its hash. If that is blocked, ask the user for `tla2tools.jar` and set `TLA2TOOLS` to its path. A run that prints an error of TLC instead of a result usually means a typing mistake in the model; `UNCHANGED` missing for one variable is the usual one.

- **One action per SQL statement**, copied from the code as it is, with a comment that ends in ` @ file:line`. The output shows these comments.
- **Keep the part "How the database behaves".** `Lock`, `Find`, `Delete`, `Insert` and `Commit` follow PostgreSQL at READ COMMITTED. Look up the rules of another database or isolation level and change this part first. In particular, an `INSERT` that refers to the user waits for `FOR UPDATE` on that user, but not for an ordinary `UPDATE`. Model the wait where there is none and you hide the bug.
- **A statement outside a transaction** changes `rows` or `user` at once, as `Guess` does. So does Redis, and a rollback does not undo that.
- **Two transactions in one request**: between them it can die. Add an action that ends the request there.
- **Name each missing protection** in `AllDefects`: the repaired code is the action without the defect, and `Has("…")` turns the protection off. `CodeDefects` lists those your code lacks today. If it lacks none, leave it `{}`.
- **Try all requests together first.** Split them only if TLC takes minutes.

## Read the result

`tlc.mjs` makes four kinds of runs:

1. No defects: every rule must hold.
2. Each defect alone: a rule must catch it. "No rule notices it" means that your rules are too weak, or that another protection does the same job. Find out which.
3. Each request: it must be able to succeed. Otherwise a mistake in the model stops it early, and nothing about it was tried.
4. The code as it is: every rule that breaks, with the shortest order. **These are the candidates for step 3 of the skill**, nothing more.

Do not report the fourth part while one of the first three says FAIL. A rule that breaks with "deadlock" costs a request, not an account: PostgreSQL ends one of the two after a second, and its user sees an error.

A model checks the model. It covers the requests in it, one user, and nothing you left out. Say so in the report.
