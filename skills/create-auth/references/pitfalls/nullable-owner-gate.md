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

// GOOD — claim on first view: one conditional write, affected rows picks the winner
await db.pendingApproval.updateMany({
  where: { code, status: 'pending', userId: null, expiresAt: { gt: new Date() } },
  data: { userId: session.user.id },
});  // 0 rows changed = another session claimed it first; the write below denies

// …then at decide time. One handler for approve AND deny; the first decision is final.
if (decision !== 'approved' && decision !== 'denied') return badRequest('invalid decision');
const { count } = await db.pendingApproval.updateMany({
  where: { code, status: 'pending', userId: session.user.id, expiresAt: { gt: new Date() } },
  data: { status: decision },
});
if (count !== 1) return badRequest('not claimed by you, already decided, or expired');
```

A NULL owner can never match `userId = <me>`, so the predicate denies unclaimed rows by itself. Do not split it into read, check, then `update({ where: { code } })`: two open tabs both pass the read, the later write wins, and a request the user **denied** ends up approved while both clicks report success (fixed upstream in the better-auth 1.8 beta, #11772). For the same reason the decision never rewrites the owner — a rejection is not an opening for a second party to take the row.

## Ownership does not stop phishing: show who is asking

In a device-code or other cross-device flow the attacker starts the request and gets the *victim* to approve it, with the victim's own valid session. Every ownership check above passes. What stops it is the approval page (better-auth GHSA-q84f-53jg-9ppm, High):

- Show, from server-side records, the **registered** client's name (never just the `client_id` the device sent), the exact scopes and resource, and the code to compare with the device in the user's hand, plus a warning not to approve a code received in a message or call. Approve stays disabled until those details load; Deny is always available.
- Show the page every time, even for a first-party client or remembered consent: the question is who holds the device, not whether the client is trusted (RFC 8628 §5.4).
- Accept device requests only from registered clients.
- Read the approver's session from the store on claim, approve, and deny, not from a cookie cache: a revoked session must not approve.

## The general rule

Generalize the ownership rule past pending approvals: every nullable column that appears in an authorization predicate needs an explicit null branch, because `&&` on a nullable field does not weaken the check, it deletes it.
