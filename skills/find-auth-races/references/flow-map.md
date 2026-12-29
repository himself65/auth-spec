# The flow map

One JSON file: what kinds of things open an account, and what each request does to them, in the order of its SQL statements.

```json
{
  "kinds": {
    "password": { "on": "user" },
    "reset_link": { "once": true }
  },
  "requests": {
    "sign-in": {
      "steps": [
        "check user @ src/login.ts:31",
        "read password @ src/login.ts:31",
        "insert session @ src/session.ts:12"
      ]
    },
    "reset": {
      "ends": ["password", "session", "reset_link"],
      "steps": [
        "begin @ src/reset.ts:20",
        "use reset_link @ src/reset.ts:22",
        "replace password @ src/reset.ts:30",
        "delete session @ src/reset.ts:34",
        "delete reset_link @ src/reset.ts:35",
        "commit"
      ]
    }
  }
}
```

The map is about **one user**. At the start, one row of every kind exists. Names of kinds and requests are yours; a kind is one word, such as `remembered_device`.

## Steps

| Step | In the code |
|---|---|
| `begin`, `commit` | A transaction. Statements outside one commit on their own. |
| `read X` | A plain `SELECT` that finds X and refuses when there is none. From here on, what the request does **rests on** that X. |
| `check X` | Looks for that same X again with a plain `SELECT`, and stops, or skips its writes, when it is gone or replaced. Add `for update`, `for no key update` or `for share` if the statement has it. |
| `use X` | One statement that spends X and stops when it matched no row: `DELETE … RETURNING`, `UPDATE … WHERE used_at IS NULL`. |
| `insert X` | Creates an X for this user. |
| `replace X` | Overwrites the one X a user has, such as the password hash. Swapping one token for the next is `use X`, `insert X`. |
| `replace X if unchanged` | The same, with the old value in the `WHERE`, refusing on no match. |
| `delete X` | Deletes **all** of the user's X rows; no rows is fine. |
| `delete one X` | Ends only the X this request read, by its id, and goes on whether or not it was still there. |
| `delete other X` | The same, but keeps the X this request read. |
| `lock user` | `SELECT … FOR UPDATE` on the user row. Also `for no key update`, `for share`, `for key share`. |
| `check user` | Refuses when the account is disabled or gone. |
| `write back user` | Saves the **whole** user row as this request first read it, or a fixed list of columns: every kind with `"on": "user"` and whether the account is on. Add `or insert` for an upsert, which brings a deleted user back. |
| `disable user`, `delete user` | Deleting also deletes the rows that refer to the user. |

End a step with ` @ file:line` and it shows up in the output.

## Requests

- `ends`: the kinds that must be gone once this request has answered, and with them whatever rests on one. Policy, not code.
- `leaves`: for a request that ends access or replaces something, such as the password, every kind that is not in `ends`, also the one it replaces, each with the reason: `"leaves": { "passkey": "named in the mail to the owner" }`. The checker insists, because the kind nobody thought of is the most common bug.
- `keeps`: the kinds of which the caller's own row stays, such as `["session"]` for "change password and sign out my other devices". List them in `ends` as well.

## Kinds

- `"once": true`: works a single time.
- `"on": "user"`: stored in a column of the user row, as password hashes often are, so changing it locks that row.
- `"tied_to": "password"`: carries a copy of the password hash, or a version that changes with it, and is refused once that has changed. Sessions are often made this way, and so are signed links that have no row. Nothing needs to delete them.
- `"kv": true`: lives in Redis or similar. Written at once, whether or not a transaction is open, and not rolled back.

A kind that no step touches is allowed if it stands in `kinds` and in an `ends` or `leaves`. That is how to write down something the request forgets.

## Easy to get wrong

- **A save that writes more than it changed.** `user.name = …; save(user)` looks harmless, but many ORMs then write every column, or every one that differs from the database, with the values from when the row was read. A sign-in that stores a counter, a refresh or a new profile picture puts the old password, role and disabled flag back. Log the SQL of these requests and look at the column list. If it names more than the change, write `check user`, `read password`, `write back user`, and make the role a kind too: `"role": { "on": "user" }`, with `replace role` where it is set and `"ends": ["role"]`.
- **A check without effect.** `UPDATE … SET used_at = now() WHERE id = $1`, or a result whose row count nobody looks at, is `delete one X`, not `use X`: it goes on when the row is gone. Nor is it `delete X`: the user's other links still work.
- **A check on a value read earlier** (`if (link.usedAt) return`) is no step. It belongs to the `read`.
- **One `SELECT` that joins** user, password and flags is `check user` followed by `read password`.
- **One statement that locks and reads.** In `SELECT … FROM users u JOIN session s … FOR SHARE OF u`, PostgreSQL looks up the session *before* it waits for the lock, and after the wait returns it even if it has been deleted. Write `read session`, then `lock user`, then `check user`. Only the locked row itself is fresh. A lock and a `DELETE` in one statement (`WITH … AS (SELECT … FOR UPDATE) DELETE …`) go wrong the same way: put the `delete` before the `lock user`. A step after `lock user` has to be a statement of its own.
- **A lock without a second look.** `lock user` alone does not stop a request that decided before it waited. Write `check X` only if the code reads X again after the lock.
- **The ORM's transaction.** Prisma's `$transaction([...])` and `$transaction(async (tx) => …)` are `begin … commit`; inside the latter, calls on `prisma` instead of `tx` are outside it. In Django and Rails, look for `atomic` and `transaction do`; without them every call commits alone.
- **Different ways to the same thing.** Password sign-in on the web and in the app are two requests if they are two pieces of code. The reverse holds too: one endpoint that makes either kind of link is two requests.
- **What decides who gets in**, such as the phone for the second step, is a kind too: `replace phone` where it is set. Put it in `ends` of a reset if the reset should clear it.
- **Refused on use.** Some access is still there but every endpoint refuses it, such as a session of a disabled user. The map cannot say that. Keep it in `ends`, and rule the candidate out in the report, so that nobody forgets what happens when the account is enabled again.
- **Sign-up in two commits**, the user and then the session, is `read password`, `insert session`: the session rests on the password just written. The output calls it the one there at the start.
- **Verifying a request that needs something else first.** A step that reads the caller's session is `read session`, even when a middleware does it.

## Output

What a request never ends comes first, in one line for each request; then the orders that need an overlap; last those that need a crash. `survives`: a request ends without ending what it should. `opened-late`: something is open that rests on what a request ended. `ban-undone`: the account is on again after a request that disabled or deleted it. `alive-after-disable`, `used-twice` and `deadlock` say it themselves. "Only if it dies between two commits" means that no order without a crash or an error was found; one entry stands for everything the same missing transaction leaves behind.

`Proven for any number of requests` lists the kinds for which every request that creates one holds the lock on the user row, has looked again under it at all it rests on, and every request that ends one does so in a single transaction that locks that row for itself first. Instead of the user row, a request may lock a row that the new one rests on, such as the grant of a refresh token, with `check grant for update` or `use grant`. That counts if every request that ends all the tokens also ends all the grants, and deletes the grants in an earlier step. `not proven` gives the first step that does otherwise. It speaks about the map, for PostgreSQL at READ COMMITTED, and is printed only when nothing was found.

`--requests 3` also tries three at a time. Each kind starts with one row, so an order that needs two reset links needs a third request to make the second one. `--json` prints the same for a program. Exit code 1 means something was found, 2 that the map is wrong or the search was cut short.
