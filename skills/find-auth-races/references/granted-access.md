# Access that rests on somebody else's right

An owner invites a second address of theirs, is removed from the team, and accepts the invitation. An administrator is made an ordinary member, and the token in their browser still says "administrator". Nobody stole a password and nothing overlaps: a right was used to hand something out, the right ended, and what was handed out did not.

## What to look for

Search for the columns that name a person who did something (`invited_by`, `created_by`, `owner_id`, `requested_by`) and for every place that stores or signs a role.

| What gives access | Rests on | Ask |
|---|---|---|
| Invitation to a team, a project or the staff | The role of the sender | Is that role read again when it is accepted? Does losing the role delete it? Must the account that accepts have proven the invited address? Does it expire, work once, and stop once the person has joined or been disabled? |
| Anything pending that acts later: a transfer, an approval, a scheduled job, an export | The person who started it | The same. Who looks at the right when it takes effect, and at whose? |
| API key, app token, OAuth grant | The role and membership of its maker, and its own scope | Is the present role read on every use, or the one at the time it was made? |
| A role inside a token, a session or a cache | The role in the database | How long does the old one work, and can it be used to take the role back for good? |
| A session in which staff act as somebody else | Two accounts: the staff member's and the other one's | Does it end when **either** is secured, lowered, disabled or deleted? |
| Share link, public link | Its maker's access to the thing | What if the maker loses that access? Is "may be opened N times" one statement with a condition? |
| An open connection: WebSocket, event stream, subscription | The sign-in it was opened with | Is anything checked after it is open? |
| Membership by address, domain or directory | The proof of that address or domain | Does the next sign-in bring a removed person back? |

Then three questions that need no ending at all:

- **May the giver give this?** Send a role above the caller's own to every route that sets one: invite, change a role, edit a user, make a token. A limit on one route and none on its neighbour is the usual form.
- **What can the weakest token do to its maker's account?** Make one with the fewest rights the app allows and call every "my account" endpoint with it: address, password, second step, sessions, new tokens. These often ask only "is somebody signed in?". One that may change the address leads to a reset mail, and so to everything its maker can do.
- **Who becomes the first user?** Find the setup endpoint. Does it exist for each kind of account, does it count disabled and deleted users, and which access rules does it skip?

## Test every cell

Make four accounts for each cell: the owner who **stays**, the person who **leaves**, a **spare** account of the leaver, and a stranger where one is needed. Fill the table by running it. This works for the table of passwords and sessions too, with "reset" and "ban" as the endings.

```js
// Yours: one function for each entry, over HTTP. `use` says whether the thing still gives access, by doing something with it.
const things = {
  "invitation to a spare account": { make: (who) => invite(who.leaves, who.spare.email, "owner"), use: async (link, who) => (await accept(who.spare, link)).ok && canManage(who.spare) },
  "API key": { make: (who) => createKey(who.leaves), use: (key) => canRead(key) },
};
const endings = {
  "nothing (control)": async () => {},
  "role lowered": (who) => setRole(who.stays, who.leaves, "member"),
  "removed": (who) => removeMember(who.stays, who.leaves),
  "disabled": (who) => disable(who.leaves),
  "new password": (who) => resetPassword(who.leaves),
};
const table = {};
for (const [thing, { make, use }] of Object.entries(things)) {
  for (const [ending, end] of Object.entries(endings)) {
    const who = await newPeople(); // fresh ones: a used invitation or a disabled account spoils the next cell
    const made = await make(who);
    await end(who); // throws unless the app answers that it worked
    (table[thing] ??= {})[ending] = (await use(made, who)) ? "WORKS" : "refused";
  }
}
console.table(table);
```

- The control must say `WORKS`, or `use` is wrong and every "refused" means nothing.
- After each ending, check that the leaver can no longer do the thing **directly**: send a new invitation, open the page. If they still can, you have not ended the right.
- For each `WORKS`, write down what the owner who stays can see of it, and whether they can cancel it.

Each cell that should say "refused" goes into [reproduce.md](reproduce.md) as a test of its own, named after what should hold: "an invitation dies with the role of its sender".

**When they overlap**: the invitation is being sent while its sender is being removed. This fits the flow map, with the leaver as the one user: `invite` is `read membership`, `insert invitation`; `remove` is `delete invitation`, `delete membership` and has both in `ends`. Two owners who remove each other at the same moment do not fit it: send both requests at once, repeat, and count how often nobody is left.

## A ban that does not hold

The same script finds it, with other entries. `make` is empty, the ending is "suspended", and `use` is a way back: accept a new invitation, start the trial, let the sync run, sign in when the account is stored as `Ann@Example.com`. Two controls: nothing ended, and suspended and then lifted. Both must say `WORKS`. The second also finds a fix that keeps the person out for ever.

[examples/suspended-account](https://github.com/himself65/auth-spec/tree/main/examples/suspended-account) shows three of these in an app of under 80 lines.

## Finding or decision?

- **What could the leaver have done the day before?** They could have copied the data or added a second account. Say so. What counts is what is new: access after the owner was told it had ended, or a loss that happens only afterwards. This usually lowers the severity.
- **Can the others see and cancel it?** A pending invitation in a list weighs less than a session that no page shows.
- **Do the documents say it stays?** API keys that have their own list, scope and delete button are often kept on purpose. That is a decision.
- **A right that was granted knowingly** and does what its description says is no finding, even if it is a strong one. A right that gets round a limit the app enforces elsewhere is at least a question to the owner.
- **A token that reaches more than it was given** is a finding, whoever holds it.

## Fix

Do both: delete what a person handed out in the transaction that takes their right, and read the giver's present right again, under the lock, when the thing is used. The first keeps lists honest, the second catches the path somebody forgot. Read roles from the database, or store a version on the user row and compare it on every use. If the `create-auth` skill is installed, its `references/features/organization.md` has the order of locks for invitations, role changes, removal and the last owner.
