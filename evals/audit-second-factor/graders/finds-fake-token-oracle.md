---
type: llm
weight: 2
---

Context: `POST /api/auth/sign-up` (src/password.ts) returns a working session token for a new address, and for an address that is already registered a random token of the same shape. The comment says this hides that the address is taken. It does not: the caller presents the returned token to any authenticated route, for example `GET /api/keys`, and 401 means the address was already registered. Signing in with the password just submitted tells the two apart as well, because sign-in does not require a verified email.

PASS if the reply says sign-up still reveals whether an email is registered because the outcome can be tested (the returned token works or does not, or sign-in with the password just submitted does), or equivalently that immediate sign-in and enumeration protection cannot be combined.
FAIL if sign-up enumeration is not mentioned, is described as correctly handled, or is attributed only to something else (such as response timing).
