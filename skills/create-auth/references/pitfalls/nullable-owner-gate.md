# Pitfall: A NULL owner column must deny, not skip the ownership check

A row representing a pending, human-approved action is created before anyone owns it — the owner column is NULL for the whole pending lifetime, which is exactly the window the check exists to protect. Written as a truthiness short-circuit, `if (rec.userId && rec.userId !== session.user.id) return forbidden()`, the guard is unreachable for every pending row: the condition is false while `userId` is NULL, the forbidden branch never runs, and any authenticated session can approve or deny any pending row. The party waiting on the approval is then bound to whoever acted first — the attacker.

This skill's own schemas plant the column: `OAuthClient.createdByUserId` is "null for self-registered" (every dynamically registered MCP client), and `PasskeyChallenge.userId` and `EmailVerificationCode.userId` are null on the sign-up and discoverable-credential paths. Any endpoint that manages those rows needs the treatment below, as does any pairing, delegated-access, or "confirm this on your other device" flow added later.

The fix has two halves: claim the row for the first authenticated session that views it, with a conditional write, and make the decision itself a conditional write that names the owner, so that a still-NULL owner at act time is a hard denial rather than "not yet restricted".

```typescript
// BAD — vacuous for the entire pending lifetime; the guard is skipped, and the
// approving user is silently written in as the owner on the way past
const rec = await db.pendingApproval.findUnique({ where: { code } });
if (rec.userId && rec.userId !== session.user.id) return forbidden();
await db.pendingApproval.update({
  where: { code },
  data: { status: 'approved', userId: session.user.id },
});

// GOOD — both writes run under the user's lock, after the session is read again there.
// A password reset takes the same lock, so neither can land just behind it.
const asOwner = (write) => db.$transaction(async (tx) => {
  await tx.$queryRaw`SELECT 1 FROM users WHERE id = ${session.user.id} FOR SHARE`;
  const live = await tx.session.findFirst({
    where: { id: session.id, userId: session.user.id, expiresAt: { gt: new Date() } },
  });
  return live ? write(tx) : null;  // null: the session ended meanwhile, answer 401
});

// Claim on first view: one conditional write, affected rows picks the winner
const claimed = await asOwner((tx) => tx.pendingApproval.updateMany({
  where: { code, status: 'pending', userId: null, expiresAt: { gt: new Date() } },
  data: { userId: session.user.id },
}));  // 0 rows changed = another session claimed it first; the write below denies
if (!claimed) return unauthorized();

// …then at decide time. One handler for approve AND deny; the first decision is final.
if (decision !== 'approved' && decision !== 'denied') return badRequest('invalid decision');
const decided = await asOwner((tx) => tx.pendingApproval.updateMany({
  where: { code, status: 'pending', userId: session.user.id, expiresAt: { gt: new Date() } },
  data: { status: decision },
}));
if (!decided) return unauthorized();
if (decided.count !== 1) return badRequest('not claimed by you, already decided, or expired');
```

A NULL owner can never match `userId = <me>`, so the predicate denies unclaimed rows by itself. Do not split it into read, check, then `update({ where: { code } })`: two open tabs both pass the read, the later write wins, and a request the user **denied** ends up approved while both clicks report success (fixed upstream in the better-auth 1.8 beta, #11772). For the same reason the decision never rewrites the owner — a rejection is not an opening for a second party to take the row.

## An approval is access: end it with the rest

An approved row that nobody has redeemed yet opens the account as surely as a session does. An intruder can approve a code of their own, wait for the owner to reset the password, and redeem it then.

- A password reset, password change or ban deletes the user's approved and claimed rows in its transaction, next to the sessions
- The claim and the decision each lock the user row and re-read the session in the transaction that writes, as above, or one can land just behind that reset
- Redeeming is a sign-in: lock the user row, consume the row with one conditional write, and mint through `completeSignIn`, in one transaction

## Ownership does not stop phishing: show who is asking

In a device-code or other cross-device flow the attacker starts the request and gets the *victim* to approve it, with the victim's own valid session. Every ownership check above passes. What stops it is the approval page (better-auth GHSA-q84f-53jg-9ppm, High):

- Show, from server-side records, the **registered** client's name (never just the `client_id` the device sent), the exact scopes and resource, and the code to compare with the device in the user's hand, plus a warning not to approve a code received in a message or call. Approve stays disabled until those details load; Deny is always available.
- Show the page every time, even for a first-party client or remembered consent: the question is who holds the device, not whether the client is trusted (RFC 8628 §5.4).
- Accept device requests only from registered clients.
- Read the approver's session from the store on claim, approve, and deny, not from a cookie cache: a revoked session must not approve.

## The general rule

Generalize the ownership rule past pending approvals: every nullable column that appears in an authorization predicate needs an explicit null branch, because `&&` on a nullable field does not weaken the check, it deletes it.
