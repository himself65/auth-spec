# auth-spec

A toolkit that helps you **build authentication from scratch**, following the [Agent Skills](https://agentskills.io) open standard.

## Quick Start

### Claude Code — Plugin (recommended)

```bash
npx plugins add himself65/auth-spec
```

### Claude Code — Individual Skills

```bash
npx skills add himself65/auth-spec
```

### Other Agents

```bash
npx skills add himself65/auth-spec -a <agent-name>
```

## What is this?

When you build a web app, users need to sign up, sign in, and sign out. This project provides **Claude Code skills** that can generate auth code for you as a starting point. It works with **any language or framework** — TypeScript, Python, Go, Rust, Kotlin, and more.

## Why build auth from scratch?

This project follows a simple rule: **write your own auth code**. No plug-and-play auth libraries like NextAuth, Passport, or Lucia. You only need three things:

- A **web framework** (Express, Next.js, FastAPI, etc.)
- A **database library** (Prisma, Drizzle, SQLAlchemy, etc.)
- A **password hashing library** (bcrypt, argon2, etc.)

Writing auth yourself helps you understand how it actually works — password hashing, sessions, cookies, and security best practices.

## Available Skills

| Skill | Description | Platform |
|---|---|---|
| [create-auth](skills/create-auth/) | Scaffold sign-up, sign-in, session, and sign-out endpoints with security best practices | All |
| [find-auth-races](skills/find-auth-races/) | Find login and permission bugs that reading the code misses, such as access that outlives a password reset or a removal from the team, and prove them against your running app | Any language; PostgreSQL |
| [security-best-practice](skills/security-best-practice/) | Audit and harden your auth code against OWASP top 10 and common security pitfalls | All |

## See it for yourself

Four attacks on a small login system with a real PostgreSQL, before and after the fix. You need Node, and it takes about 15 seconds:

```bash
git clone https://github.com/himself65/auth-spec
cd auth-spec/examples/stolen-password
npm ci
npm test
```

```
before.mjs
  BROKEN   API key made before the reset: the key still opens the account
  BROKEN   Change-email link asked for before the reset: the thief owns the account, the owner is locked out
  BROKEN   Signing in while the owner resets: the thief is still in after 10 of 10 resets
  BROKEN   200 guesses at a code at the same moment: 200 guesses were checked; the limit is 5
```

[examples/stolen-password](examples/stolen-password/) explains each one. A second one, [examples/suspended-account](examples/suspended-account/), needs no stolen password: a person whom staff suspended simply signs in again.

## Test your own login system

With the plugin installed, ask your agent:

> Use find-auth-races on this repository. Can anyone stay in an account after a password reset or a ban?

Or, if your app has teams, roles or API tokens:

> Use find-auth-races on this repository. What can somebody still do after we lower their role or remove them from the team?

Or, if your staff can suspend somebody:

> Use find-auth-races on this repository. Can a suspended person get a working account again?

It copies your sign-in, reset and ban code into a short list of SQL steps, a small program tries every order in which they can overlap, and each suspicious order is then run against your app and a throwaway database. You get only what was reproduced, with one command that shows each bug before the fix and its absence after it. Your app's code is not changed to run the tests.

It starts with two tables that need no overlap at all. For each thing that opens an account: does a reset, a password change and a ban end it? And for everything somebody handed out or started, such as an invitation, an API token or a pending transfer: what happens to it when that person is demoted, removed or disabled? For rules that a list of steps cannot express, such as skipping two-step verification or a password planted by somebody who signed up with your address, it has a [TLA+ template](skills/find-auth-races/references/tla.md).

To install only this skill:

```bash
npx skills add himself65/auth-spec --skill find-auth-races
```

Without the skill, paste [prompts/find-auth-bugs.md](prompts/find-auth-bugs.md) into your coding agent. It needs Java. The skill brings its own checker and test tools; with the prompt, the agent writes them.

You can also use the program alone: `node skills/find-auth-races/scripts/check-flows.mjs auth-flows.json`. [flow-map.md](skills/find-auth-races/references/flow-map.md) describes the file.

## Evals

Changes to the skills are measured, not eyeballed: [`evals/`](evals/) holds a `claude plugin eval` suite of planted-vulnerability audits, scaffolding tasks and false-positive/trigger controls. Before changing a skill, run `pnpm eval:compare` locally: it scores the base branch and your working tree on the same cases and flags any regression. See [`evals/README.md`](evals/README.md).

## Model

`formal/` holds a TLA+ model of the locking rules in `create-auth`: sign-in, links, password reset and ban running at the same time. It also holds a proof in Lean that requests which follow those rules are safe in any number. `pnpm formal` checks both, checks that the program in `find-auth-races` agrees with them, and tests the TLA+ template. See [`formal/README.md`](formal/README.md) for what it does and does not show.

## License

MIT
