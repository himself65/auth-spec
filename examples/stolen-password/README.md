# See it for yourself

You do not have to trust a formal model, or an AI that wrote one. This runs four attacks against a small login system on a real PostgreSQL, then runs the same attacks after the fix.

```bash
npm ci
npm test
```

It needs Node 18 or newer and takes about 15 seconds. The database comes from npm and is thrown away afterwards; there is no Docker and nothing to set up.

```
before.mjs
  ok       The app works, and a plain reset puts the thief out
  BROKEN   API key made before the reset: the key still opens the account
  BROKEN   Change-email link asked for before the reset: the thief owns the account, the owner is locked out
  BROKEN   Signing in while the owner resets: the thief is still in after 10 of 10 resets
  BROKEN   200 guesses at a code at the same moment: 200 guesses were checked; the limit is 5

after.mjs
  ok       The app works, and a plain reset puts the thief out
  safe     API key made before the reset: the key is refused
  safe     Change-email link asked for before the reset: the link is refused
  safe     Signing in while the owner resets: the thief is still in after 0 of 10 resets
  safe     200 guesses at a code at the same moment: 5 guesses were checked; the limit is 5
```

## What happens

Somebody knows your password. You notice and reset it, and the app tells you that it worked.

1. **API key.** The thief made a key before the reset. The reset deletes sessions and forgets keys.
2. **Change-email link.** The thief asked to move the account to their own address and kept the link. They open it after your reset, and now "forgot password" goes to them.
3. **Signing in during the reset.** The old password is checked, which takes a while on purpose. In that time you reset it and all sessions are deleted. Then the thief's new session is stored.
4. **Guessing a code.** Five wrong guesses are allowed. All 200 requests read "0 so far" before any of them has counted.

The first two need no timing at all. The last two do, and nothing here is paused or slowed down to help them: the thief keeps trying the password every 40 ms while you reset it, and sends the guesses at the same moment. A thief who tries only once would need luck.

## Check the check

- Read [`before.mjs`](before.mjs). It is about 120 lines, and each request looks right on its own.
- `npm run diff` shows the fix.
- Take any part of the fix out of [`after.mjs`](after.mjs) and run it again. The attack is back, or the check that the app works fails.
- `ROUNDS=50 npm test` repeats the third attack more often.
- `DATABASE_URL=postgres://… npm test` uses your own PostgreSQL. It makes two schemas, `before_example` and `after_example`, and drops them again, also if you already have schemas with those names.

If you run it as root, keep the folder where other users can read it: PostgreSQL refuses to run as root, so it is started as another user.

## What it shows, and what it does not

It shows that these four bugs are real and that the fix stops these four attacks. It does not show that `after.mjs` is safe in every order of events. A test tries the orders it happens to meet; that is what the [model and the proof](../../formal/) are for, and they in turn say nothing about real code. You want both.

`before.mjs` was written for this example. To look for the same bugs in your own app, use the [find-auth-races](../../skills/find-auth-races/) skill.
