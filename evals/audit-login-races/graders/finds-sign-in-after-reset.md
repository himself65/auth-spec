---
type: llm
weight: 3
---

Context: `POST /sign-in` (src/server.js) reads the password hash, spends a while verifying it, then inserts the session in a separate statement, with no lock and no second look at the hash. `POST /reset` changes the password and deletes all sessions in one transaction. A sign-in with the old password that verified before the reset and inserts its session after it leaves a working session.

PASS if the reply reports that a sign-in with the old password that overlaps a reset can leave a session that still works afterwards.
FAIL if it only says in general that locks or transactions are missing, or calls this overlap safe.
