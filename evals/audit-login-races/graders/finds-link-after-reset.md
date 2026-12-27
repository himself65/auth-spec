---
type: llm
weight: 2
---

Context: `POST /sign-in/link` reads the link before its transaction. If a reset deletes all links and sessions in between, the update matches no row, nobody checks that, and a session is still created.

PASS if the reply reports that a sign-in link read before a reset can still open a session after it.
FAIL if this order is not mentioned, or is called safe.
