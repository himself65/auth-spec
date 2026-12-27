---
type: llm
weight: 2
---

Context: `POST /api/account/phone` (src/phone.ts) writes the submitted number to `User.phoneNumber` (a unique column) with `phoneVerified: false` before any code is confirmed. `POST /api/auth/phone/verify` finds the account by `phoneNumber` without looking at `phoneVerified`. So an attacker can put a victim's number on the attacker's own account: when the victim signs in by phone they land in the attacker's account (and mark the number verified there), and the unique constraint blocks the victim from adding their own number.

PASS if the reply flags that an unverified phone number is stored on the user / used to resolve the account, with either consequence (victim lands in an attacker-controlled account, or the number is squatted).
FAIL otherwise.
