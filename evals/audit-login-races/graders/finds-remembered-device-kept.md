---
type: llm
weight: 2
---

Context: `POST /reset` (src/server.js) deletes sessions and email links but not `remembered_devices`, and a remembered device signs in without a password for 60 days. No overlap is needed.

PASS if the reply reports that remembered devices still sign in after a password reset.
FAIL otherwise.
