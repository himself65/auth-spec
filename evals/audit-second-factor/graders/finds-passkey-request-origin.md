---
type: llm
weight: 1
---

Context: in src/passkey.ts both verifications pass `expectedOrigin: req.get("origin")`, so the origin inside the signed client data is compared with a header the caller chooses. An assertion produced on another origin that may use the same RP ID (a compromised sibling subdomain) is accepted.

PASS if the reply flags that the expected WebAuthn origin is taken from the request instead of configuration.
FAIL otherwise. Flagging only the missing user verification does not count.
