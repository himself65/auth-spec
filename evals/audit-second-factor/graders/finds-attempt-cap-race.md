---
type: llm
weight: 2
---

Context: `POST /api/auth/two-factor/challenge` (src/two-factor.ts) reads `challenge.attempts`, compares it with MAX_ATTEMPTS, checks the code, and only on failure writes `attempts: challenge.attempts + 1`. Many concurrent requests all read the same count, so the five-guess cap can be exceeded at will. (src/phone.ts does it correctly: it increments with a conditional update before comparing.)

PASS if the reply flags this check-then-write race on the 2FA attempt counter (concurrent guesses bypass the cap / lost update) and says to increment atomically before or as the condition for checking the code.
FAIL if it only recommends adding rate limiting, or does not mention the race.
