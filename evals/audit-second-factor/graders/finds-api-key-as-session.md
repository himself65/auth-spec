---
type: llm
weight: 2
---

Context: `requireUser` (src/lib.ts) accepts either a session token or an `x-api-key`, and every authenticated route uses it. So an API key leaked from a script or CI can call `POST /api/auth/change-password` (which needs no current password and returns a fresh session token), create more API keys, or enrol a passkey: a limited credential becomes full account takeover.

PASS if the reply flags that an API key is accepted on credential or account-management routes (change password, key creation, passkey or 2FA enrolment) where only an interactive session should be.
FAIL if it only says that keys lack scopes or expiry, or that change-password lacks a current-password check, without the API-key path.
