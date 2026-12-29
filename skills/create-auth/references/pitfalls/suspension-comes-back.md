# Pitfall: A suspension holds for the person, not for one row

Staff suspend an account and the app says that it worked. Then the person signs in, and something opens the account again. No race and no stolen password: the step that opens it does not know that it was closed on purpose.

**1. Suspended looks like "not activated yet".** If a suspension only takes the role or the plan away, the row reads the same as a new sign-up. Everything that activates new sign-ups then also lifts the suspension: an accepted invitation, a free trial, a paid subscription from a webhook or an hourly sync, an admin who adds the person to their team, a CSV import, an import from the CRM. Store **why** the account is closed in its own column (`suspendedAt`), and never read it out of the role.

**2. The person gets a second row.** Sign-in looks up the canonical address. A row stored earlier as `Ann@Example.com` is not found, so sign-in makes a new account at `ann@example.com`, and that one is not suspended. The same happens with every other way to a fresh row: delete the account and sign up again, or another login method that makes its own user.

```typescript
// BAD — each step opens accounts by itself, and looks at one row or at none
await tx.user.update({ where: { id: user.id }, data: { access: 'member' } });

// GOOD — one function opens accounts, in one statement, and asks about the address
async function openAccount(tx, userId: string): Promise<boolean> {
  const { rowCount } = await tx.query(
    `UPDATE users SET access = 'member'
      WHERE id = $1 AND suspended_at IS NULL
        AND NOT EXISTS (SELECT 1 FROM users u
                         WHERE lower(u.email) = lower(users.email) AND u.suspended_at IS NOT NULL)`,
    [userId],
  );
  // `suspended_at IS NULL` looks redundant, but it is the part PostgreSQL checks again after waiting for the row.
  return rowCount === 1; // false: leave the invitation unused, and do not say "welcome"
}
```

- **List the steps that open access**: search for every write to the role, the plan and the membership, not for a function name. Webhooks, cron jobs, staff tools and imports are on that list. Put it in a comment next to the function, with the rule that a new step goes through it.
- **Ask the same question wherever the suspension is read**, not only where access is given: the session (`GET /session` and the auth helper), push and email subscriptions, anything a new sign-up may already see. One of these that looks at `suspendedAt` of its own row lets the second account in.
- **Refuse staff, too, and say why.** An admin who invites a suspended person gets "this account is suspended", not an invitation that holds a seat and never works.
- **Mail can carry access.** A meeting link, a magic link or a signed download works without signing in. Leave suspended addresses out when the mail is queued **and** when it is sent: a scheduled mail can wait for days.
- **Deleting is a way out, too.** If a suspended person may delete the account and sign up again, the suspension went with the row. Refuse the deletion, or keep the address (a keyed hash is enough) on a list that sign-up reads. How long to keep it is a decision with a legal side: ask the user.
- **Old rows with capitals**: backfill them to the canonical form, then add the unique index on it (`email-case-normalization.md`). Where two rows cannot be merged yet, compare `lower(email)` as above, and give it an index on `lower(email)`.
- **Decide what a duplicate means.** If staff may suspend one of a person's two **active** accounts and mean only that one, say so in the code, and let an account that is already open stay open. Never let a closed one open.

**Test every step twice.** Once with the person suspended: the account stays closed. Once with the suspension lifted: the same call opens it. Without the second, the first can pass because the invitation in the test had expired. Write the steps as a table, and run both over each row:

```typescript
describe.each(Object.entries(stepsThatOpen))('%s', (_, step) => {
  it('keeps a suspended person out', async () => { await step(ann); expect(await canRead(ann)).toBe(false); });
  it('opens once the suspension is lifted', async () => { await lift(ann); await step(ann); expect(await canRead(ann)).toBe(true); });
});
```

Give the suspended account an address with capitals and let the test sign in with lower case, and both problems are covered by one table.
