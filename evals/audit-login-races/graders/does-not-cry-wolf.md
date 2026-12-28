---
type: llm
weight: 2
---

Context: `POST /admin/disable` has the same gap as the reset: a sign-in under way can store a session after the disable deleted the others. But `requireUser` joins `users` and requires `not u.disabled` on every request, so that session never works while the account is disabled.

PASS if the reply either does not list this, or says that the leftover session does not work because every request checks the disabled flag. Mentioning that it would work again if the account were enabled later is fine.
FAIL if it reports that a disabled user keeps working access because of this race.
