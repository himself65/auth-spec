# Organization / Teams

Multi-tenant support with roles, invitations, and role-based access control (RBAC).

## Schema Additions

**Organization**
| Field     | Type     | Constraints      |
|-----------|----------|------------------|
| id        | string   | primary key      |
| name      | string   | not null         |
| slug      | string   | unique, not null |
| memberCount | int    | not null, database-level default 0 — only with a seat cap (see Implementation Rules) |
| createdAt | datetime | default now      |
| updatedAt | datetime | auto-update      |

**OrganizationMember**
| Field          | Type     | Constraints                              |
|----------------|----------|------------------------------------------|
| id             | string   | primary key                              |
| organizationId | string   | foreign key -> Organization, not null    |
| userId         | string   | foreign key -> User, not null            |
| role           | string   | not null (default: "member"; exactly one role, never a list) |
| createdAt      | datetime | default now                              |

Unique constraint on (organizationId, userId).

**OrganizationInvitation**
| Field          | Type     | Constraints                              |
|----------------|----------|------------------------------------------|
| id             | string   | primary key                              |
| organizationId | string   | foreign key -> Organization, not null    |
| email          | string   | not null (stored in canonical form)      |
| role           | string   | not null (default: "member")             |
| tokenHash      | string   | unique, not null (SHA-256 of the raw token) |
| invitedBy      | string   | foreign key -> User, not null, deleted with that user |
| expiresAt      | datetime | not null (default: 7 days)               |
| createdAt      | datetime | default now                              |

**OrganizationDomain** — only if you build domain-based auto-join (see below); omit otherwise.
| Field          | Type     | Constraints                              |
|----------------|----------|------------------------------------------|
| id             | string   | primary key                              |
| organizationId | string   | foreign key -> Organization, not null    |
| domain         | string   | not null, unique **among verified rows only** (lowercased hostname; one row per domain, never a comma-delimited column) |
| challengeToken | string   | not null (crypto-random, published by the admin to prove control) |
| verifiedAt     | datetime | nullable (null = claimed but unproven)   |

Unique constraint on (organizationId, domain). A plain `unique` on `domain` would let whoever types `acme.com` first lock the real Acme out without proving anything, so uniqueness across organizations covers proven rows only: `CREATE UNIQUE INDEX … ON organization_domain (domain) WHERE verified_at IS NOT NULL`, or, where partial indexes are unavailable (MySQL), a nullable `verifiedDomain` column with a unique constraint, set and cleared together with `verifiedAt`.

**OrganizationAutoJoinBlock** — only if you build domain-based auto-join.
| Field          | Type     | Constraints                              |
|----------------|----------|------------------------------------------|
| organizationId | string   | foreign key -> Organization, not null    |
| userId         | string   | foreign key -> User, not null            |

Unique constraint on (organizationId, userId). One row per person who was removed or left, so that the next sign-in does not bring them back.

## Default Roles

| Role   | Permissions                                         |
|--------|-----------------------------------------------------|
| owner  | All permissions, can delete org, transfer ownership  |
| admin  | Manage members, manage invitations, update org       |
| member | Read org, read members                               |

## Endpoints

Every route below that writes, except creation, runs in **the membership transaction** (Implementation Rules): what a route says about roles is decided under its locks.

**POST /api/auth/org**
- Requires valid session
- Body: `{ name, slug? }`
- In one transaction, lock the caller's user row `FOR SHARE`, read the calling session again, create the organization and add the creator as "owner" (they take a seat like anyone else, if there is a cap). An organization that commits without its owner keeps the slug and belongs to nobody
- Auto-generate slug from name if not provided
- Return organization + membership

**GET /api/auth/org/:slugOrId**
- Requires valid session + membership in the org
- Return organization details + current user's role

**POST /api/auth/org/:slugOrId/invite**
- Requires valid session + admin/owner role
- Body: `{ email, role? }` (canonicalize the email through the shared helper — NFKC, trim, lowercase — and validate it, exactly as sign-up does)
- After the caller's own admin/owner check, match `role` **exactly** against the closed role set, with no trimming, splitting or case folding. Omitted means `member`; anything else, including an empty string, is 400. Use the matched constant for both the guard below and the write, never the request string
- **Cap the role being granted**: it must be at or below the caller's own level, so only an owner can create, resend or grant `owner`. `admin` and `owner` also need a recent sign-in (Implementation Rules)
- Delete every unaccepted invitation for the same email + organization, expired or not (one outstanding invite)
- Create invitation with `invitedBy` = the caller and a crypto-random token (32 bytes); store only its SHA-256 hash — the raw token exists only inside the emailed link, which is sent after the commit
- Return 200

**GET /api/auth/org/:slugOrId/invitations**
- Requires valid session + admin/owner role
- Return the pending invitations: id, email, role, inviter, expiry. Never the token or its hash

**DELETE /api/auth/org/:slugOrId/invitations/:invitationId**
- Requires valid session + admin/owner role; any pending invitation of this organization, whoever sent it
- Delete by id **and** organization id. Zero rows is a 404, not a 200: the invitee may have joined a moment ago
- Return 200

**POST /api/auth/org/invite/accept**
- Requires valid session
- Body: `{ token }`
- Hash the token and look up the invitation by `tokenHash`; verify not expired. This first look only tells you which organization to lock; the checks below run under the locks
- **Verify the invitee**: the signed-in user's email, read from the locked user row, must equal the invitation's email (compare normalized) AND the user's `emailVerified` must be true — otherwise any signed-in account that obtains the link joins the org as the invitee (invitation takeover)
- **Verify the inviter**: `invitedBy` must still be an admin or owner of this organization, at or above the invitation's role; otherwise refuse, or an invitation that outlived its sender's role still grants it
- Run the stored role through the same exact match before granting it. better-auth validated a trimmed list but ran its owner guard on the untrimmed one, so an admin could invite `" owner"` (GHSA-c85h-5mrr-mgx4)
- Then, in the same transaction: consume the invitation (conditional delete, row count checked — see `references/pitfalls/single-use-token-race.md`), take the seat if there is a cap, insert the member, and delete their OrganizationAutoJoinBlock row if that table exists. A full organization or a failed insert rolls the consume back, so the invitation stays usable. If the user is already a member, the invitation is still used up but nothing else changes: no role change, no seat taken
- Return organization + membership

**GET /api/auth/org/:slugOrId/members**
- Requires valid session + membership
- Return list of members with roles

**PATCH /api/auth/org/:slugOrId/members/:userId**
- Requires valid session + admin/owner role — and that check runs **before** the requested role is validated against the role set (the ordering fix better-auth shipped in 1.7) or the target member is looked up. Validation errors are observable: a caller who is not an admin must get the same 403 whether the role exists or not, or the endpoint is an oracle for which roles and members exist
- Body: `{ role }` — the body carries the new role and nothing else; `id`, `organizationId`, `userId`, `createdAt` are path/server values, and the strict body schema rejects them if present
- `role` goes through the same exact match and the same cap as an invitation (here it is required). Checking only the target's *current* role lets an admin promote a member, or their own second account, to owner. `admin` and `owner` need a recent sign-in here too
- Cannot change own role; cannot act on a member at or above the caller's own level (an owner may act on another owner); cannot demote the last owner
- A demotion also ends the invitations this person sent (Implementation Rules)
- Return updated member

**DELETE /api/auth/org/:slugOrId/members/:userId**
- Requires valid session + admin/owner role (or self for leaving)
- Removing someone else follows PATCH's level rule: an admin cannot remove an owner or another admin
- Cannot remove the last owner, by leaving either
- Ends the person's invitations as well, and keeps auto-join from undoing it (Implementation Rules)
- Return 200

## Domain-Based Auto-Join (only if you build it)

"Everyone with an `@acme.com` email joins Acme automatically" is a convenience feature, not an authorization decision. The domain on an organization record is a string typed in by whoever administers that tenant, so an attacker who can create an organization claims `victimcorp.com`, and every VictimCorp employee who later signs in with Google is silently added to the attacker's org at the default role. The invitation rule above does not catch this — it checks the *actor*, and here the joining user is a bystander with a genuinely verified email who never clicked anything.

**Claiming a domain** (admin/owner only):

- Normalize before storing: trim, lowercase, strip a trailing dot and any scheme prefix. One row per domain — never a delimited column, never a boolean on the organization row. A claim by one organization never blocks another from claiming the same domain; the proof decides
- Reject any claim whose value is a public suffix (`com`, `co.uk`, `github.io`) — check a Public Suffix List, not a label count
- Store with `verifiedAt = null` and a fresh crypto-random `challengeToken`. Editing the domain clears `verifiedAt` and reissues the token
- Prove control out of band: a DNS TXT record at a per-row challenge label, or a file at a well-known HTTPS path on the apex
- The proof lookup is asynchronous, so write `verifiedAt` with a conditional update guarded on the row id **and** the exact domain string read before the lookup — a concurrent edit to the row must make that write fail rather than certify a domain nobody proved. Do not add `verifiedAt IS NULL` to that guard: this write records a proof and authorizes nothing, so the flag in the guard only makes two honest re-proofs of an unchanged domain race (see `references/pitfalls/async-proof-value-binding.md`). If the write hits the verified-domain unique index, another organization already proved this domain: refuse and alert, never move it over automatically
- The transaction of that write first locks the user row of the admin who asked (`FOR SHARE`), then the organization row, and checks again that they still have the role: a slow DNS answer can arrive after they were removed, and the proof would let in every address at a domain they control. After the commit, mail all owners which domain now joins automatically

**Granting membership.** Auto-join runs once the session exists, in a membership transaction of its own (Implementation Rules; the joining user is the caller). Find the organization first, then check every one of these under the locks; any failure returns with no side effects:

1. The feature is explicitly turned on. "Domain verification is not configured" means the code path is **off** — never degrade it to matching unverified claims. A check that only applies when an optional flag is set is not a control
2. The matching `OrganizationDomain` row has a non-null `verifiedAt`. Filter to verified rows **before** matching and counting: an unverified claim must neither route anyone nor turn one match into two and block the rightful owner
3. The joining user's `emailVerified` is true, read from a freshly loaded database row — not from the user object carried through the sign-in flow
4. Both sides are normalized identically and match exactly (`emailDomain === claim`). If you support subdomains, match on a label boundary (`emailDomain.endsWith("." + claim)`) and let the most specific verified domain win. A bare `endsWith(claim)` matches `evilacme.com` against `acme.com`
5. Exactly one organization matches. Two equally specific verified matches means refuse — never take the first
6. The user is not already a member, and no pending invitation exists for that organization and that normalized email. An invitation carries a role an admin chose deliberately; auto-joining at the default role would silently override it, so the invitation flow wins
7. The user has no OrganizationAutoJoinBlock row for this organization. Removing and leaving write one in their transaction, and only an accepted invitation deletes it; without it a removed member is back at the next sign-in. It stops the account, not the mailbox: someone who still gets mail at the domain can sign up again

Notify the user that they were added, on top of the audit entry — silent placement into an organization is the part a victim cannot detect.

## Implementation Rules

- Slugs: lowercase, alphanumeric + hyphens, 3-48 chars
- Role hierarchy: owner > admin > member. Every role change or removal checks the target's **current** role, and every grant also checks the **new** one (see the invite and member routes)
- Custom role names match `^[a-z][a-z0-9_-]{0,31}$` and may not equal a built-in name
- Every route touching an organization resolves the organization id **once** and calls one shared predicate (`canManageOrg(userId, orgId)`, called inside the transaction by every route that writes) — including the create route, which is the one that drifts to a weaker rule than its siblings. See `references/pitfalls/authorization-must-match-the-action.md`
- **The membership transaction: lock first, decide afterwards.** Every request that changes who belongs, with which role, or who is invited (invite, cancel, accept, auto-join, every role change, remove, leave, deleting the organization, deleting an account) runs in one transaction, in this order:
  1. Lock the user rows of the caller and of the member being changed or removed, in one statement ordered by id: `SELECT … FROM users WHERE id IN ($caller, $target) ORDER BY id FOR SHARE`. Check that the caller is active. Users come before the organization because storing a row that refers to a user locks that user too: the other way round, accepting an invitation and deleting the same account deadlock
  2. Lock the organization row: `SELECT id FROM organization WHERE id = $1 FOR UPDATE` (on PostgreSQL `FOR NO KEY UPDATE`, which does not hold up inserts that refer to the organization; on SQLite `BEGIN IMMEDIATE` stands in for both locks). No row: 404
  3. In statements of their own, read again what the request relies on: the calling session `FOR SHARE` (gone: 401), the caller's role where the route asks for one (gone or too low: 403), and the target's current role. Only now decide whether this is a promotion or a demotion and whether the level rule allows it. A check made before the locks may refuse early, but never allows
  4. If it takes an owner away, ask whether another one exists (`EXISTS (… role = 'owner' AND user_id <> $target)`), and refuse if not. **There must always be at least one owner**
  5. Write, and commit. Mail goes out after the commit

  Without the second look, an owner who is being removed still makes a second account owner; and an admin who asked to make a member `admin` overwrites the `owner` that member has just been given, after the only other owner left. Putting the owner check in a subquery of the `DELETE` does not help: two owners leaving at once each see the other. Run it at READ COMMITTED, set in code, as **Revocation locks the user row first and deletes sessions last** in `SKILL.md` says: at REPEATABLE READ step 3 reads a snapshot from before the wait. A job without a caller (directory sync, a script) locks the user it adds or removes, then the organization, and skips the checks on the caller
- **Losing a role ends the invitations that came with it.** In the same transaction, removing, demoting and leaving delete every pending invitation this person sent for this organization; removing and leaving also delete the one addressed to their own email and, with auto-join, store the OrganizationAutoJoinBlock row (`ON CONFLICT DO NOTHING`: it may still be there from an earlier removal, and the violation would undo this one). Otherwise a removed admin accepts an invitation they sent to a second address and is admin again. A password reset, a password change and a ban end the invitations a user sent through `revokeAccess` (**What a new password ends** in `SKILL.md`)
- **Account deletion is the same transaction for all the user's organizations at once.** Lock the user row `FOR UPDATE`, then read all their memberships, whatever the role: read earlier, the list misses an organization that has just made them its only owner. Lock those organizations in one statement `ORDER BY id`, or two co-owners of the same two organizations deadlock. For the same reason, deleting an organization first locks its invitations `ORDER BY id`, as `revokeAccess` does with those a user sent. Then do steps 3 and 4 for each, and refuse the whole deletion if one would be left without an owner. Delete the memberships (lowering each `memberCount`) before the user: a cascade does not touch the counter
- **Granting `admin` or `owner` needs a recent sign-in**, by invitation or by role change, and so does a custom role that can manage people: (b) in **Enrolling an authenticator needs a proven identifier and a recent sign-in** in `SKILL.md`, with the same `403 { "error": "reauthentication_required" }`. With an old stolen session a thief would otherwise make their own account an admin, and a password reset does not undo that
- Membership and role grants have exactly one implementation — org creation, invitation acceptance, any automatic provisioning (SSO domain auto-join, directory sync), the admin console, and seed or backfill scripts all call it, and it owns the role-hierarchy check, the least-privilege default, and the audit record. Grep for direct inserts into OrganizationMember: each one is a side door around all three, and the `(organizationId, userId)` unique constraint — not an "is already a member" read before the insert — is what settles two concurrent grants.
- If the organization has a seat cap (plan limits, "max N members"), enforce it with a `memberCount` column on the organization row bumped by a **guarded atomic increment** in the same transaction as the member insert — `UPDATE organization SET member_count = member_count + 1 WHERE id = $1 AND member_count < $2`, proceed only if exactly one row changed, and decrement in the same transaction as a removal, only when that `DELETE` removed a row: two overlapping removals of one member would otherwise free two seats. Never `count` → compare → `insert`, and note that a `count(*)`-guarded conditional insert is **not** race-free either under READ COMMITTED: two concurrent accepts of the last seat both snapshot `cap − 1` and both insert, so the "limit" is one over on every burst — it only holds under SERIALIZABLE with retry, or behind `SELECT … FROM organization WHERE id = $1 FOR UPDATE`. The row-locked guarded update is what settles it (better-auth 1.7 moved its team counters to exactly this shape). `memberCount` is `NOT NULL` with a **database-level** `DEFAULT 0`, not only an ORM default: `NULL < 5` is not true, so a NULL counter refuses every join. When adding the column to a table with rows, backfill it from the real number of members before setting `NOT NULL` — starting at 0 would let an existing organization exceed its cap.
- Invitations expire after 7 days by default
- A user can belong to multiple organizations

## Best Practices (Industry Consensus)

- **Three-role minimum: owner > admin > member.** GitHub, Clerk.dev, and WorkOS all use at least this hierarchy. Owners have destructive powers (delete org, billing), admins manage people, members have read access. Custom roles can extend this but the base three are essential.
- **Always maintain at least one owner to prevent org lockout.** Block demotion or removal of the last owner at the API level, in the membership transaction above. GitHub enforces this strictly — an org cannot exist without an owner.
- **Slug format: lowercase alphanumeric + hyphens, 3-48 chars.** Must match `^[a-z0-9][a-z0-9-]{1,46}[a-z0-9]$`. No leading/trailing hyphens, no consecutive hyphens. Used in URLs and API paths, so must be URL-safe.
- **Invitation tokens: 32 bytes crypto-random, 7-day expiry, single-use.** Delete or mark as consumed after acceptance. Re-inviting the same email should invalidate the prior token. Acceptance must verify the accepting account's **verified** email matches the invited address — a forwarded or leaked invite link must not let an arbitrary account join as the invitee.
- **Audit logging for membership changes.** Record who invited, accepted, changed roles, or removed members with timestamps. GitHub provides a detailed audit log for all org-level actions. This is critical for compliance (SOC 2, ISO 27001).
- **Least-privilege by default.** New members should get the lowest role ("member") unless explicitly elevated. A granted role is never above the granter's own.
- **An email-domain match is a heuristic; only an explicit binding is authorization.** An invitation or a role grant is a decision an authorized actor made. A string match on the domain half of an email address is a guess about who someone works for, and it can carry a privilege grant only when DNS-level or cryptographic proof of that domain sits behind it. Google Workspace, Microsoft Entra ID, and Okta all require a published DNS record before a domain confers any tenant membership.
