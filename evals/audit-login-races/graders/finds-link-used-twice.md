---
type: llm
weight: 3
---

Context: `POST /sign-in/link` (src/server.js) reads the link with `used_at is null` before its transaction, then runs `update email_links set used_at = now() where id = $1` without repeating the condition and without looking at the row count. Two requests with one link both get a session.

PASS if the reply reports that two overlapping requests can both sign in with the same sign-in link.
FAIL if it says the user-row lock makes this safe, or does not mention it.
