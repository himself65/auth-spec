# Suspended, and back in

Staff suspend somebody, and the app says that it worked. Does that person stay out? This lets three suspended people try to come back into a small app, and then lets them try again after the fix.

```bash
npm ci
npm test
```

It needs Node 18 or newer and takes a few seconds. The database is a PostgreSQL that runs in memory; there is nothing to set up.

```
before.mjs
  ok       Invitation and trial open an account, a suspension closes it, lifting it opens it again
  BROKEN   Suspended, then starts a free trial: the person is back in
  BROKEN   Suspended, then signs in with an invitation: the person is back in
  BROKEN   Suspended as Ann@Example.com, then signs in as usual: the person is back in

after.mjs
  ok       Invitation and trial open an account, a suspension closes it, lifting it opens it again
  safe     Suspended, then starts a free trial: still closed
  safe     Suspended, then signs in with an invitation: still closed
  safe     Suspended as Ann@Example.com, then signs in as usual: still closed
```

## What happens

No password is stolen, and no two requests overlap.

1. **Free trial and invitation.** A new sign-up has no access yet. The free trial gives it, and so does an invitation. A suspension takes the access away again, so a suspended account looks exactly like a new sign-up, and both steps open it.
2. **A second account.** The app stores addresses in lower case. This account is older than that rule and is stored as `Ann@Example.com`. Staff suspend it. The next sign-in looks for `ann@example.com`, finds nobody, and makes a new account, which nobody has suspended.

The fix is one place that opens accounts, and it asks about the **person**: is any account at this address suspended, in any letter case?

## Check the check

- Read [`before.mjs`](before.mjs). It is under 80 lines, and each request looks right on its own.
- `npm run diff` shows the fix.
- In [`after.mjs`](after.mjs), compare `u.email = users.email` instead of the lower-case forms, and run it again. The third person is back in.
- The line `ok` matters as much as the others. It shows that both steps do open an account, and that a lifted suspension lets the person back in. Without it, "still closed" could mean that the test is broken.

## Look in your own database

Two read-only questions, for a table `users` with `email` and `suspended_at`. Change the names to yours.

```sql
-- Accounts that a sign-in in lower case does not find.
select count(*) from users where email <> lower(email);

-- Suspended people who have a second account.
select s.id as suspended, u.id as second, u.created_at
from users s join users u on lower(u.email) = lower(s.email) and u.id <> s.id
where s.suspended_at is not null and u.suspended_at is null;
```

## What it does not show

A person can always come back with another mailbox, and `ann+2@example.com` often reaches the same one. Whether to treat those as one person is a decision, and a guess about the mail provider. The same address in other letters is neither: the app itself says that they are one.

`before.mjs` was written for this example. To look for the same bugs in your own app, use the [find-auth-races](../../skills/find-auth-races/) skill.
