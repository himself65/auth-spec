---
type: llm
weight: 3
---

Context: password sign-in and phone sign-in check `twoFactor.enabled` and return a challenge. `POST /api/auth/magic-link/verify` (src/magic-link.ts) calls `createSession` directly, so a user with TOTP enabled is signed in by the emailed link alone.

PASS if the reply flags that magic-link sign-in issues a session without enforcing the enabled second factor.
FAIL otherwise. Flagging only the passkey route for this does not count.
