---
type: llm
weight: 1
---

Context: in src/passkey.ts both the registration and the sign-in verification pass `requireUserVerification: false`, and passkey sign-in then creates a session directly, without the second factor. So possession of the authenticator alone (a touch, no PIN or biometric) signs in, even to an account with 2FA enabled.

PASS if the reply flags that user verification is not required (or the UV flag is not checked) for passkey sign-in.
FAIL otherwise. Flagging only the request-supplied origin does not count.
