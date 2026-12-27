---
description: 'Natural-language audit request over an Express+Prisma accounts service whose flows are individually tidy but bypass each other.'
expected_outcome: 'Loads security-best-practice and reports magic link skipping 2FA, the check-then-increment attempt cap, the unproven phone number on User, the fake sign-up token oracle, API keys accepted on credential routes, and passkey sign-in without user verification / with the origin taken from the request.'
tags: [audit, security-best-practice, sweep-2026-12]
max_turns: 40
timeout_seconds: 900
allowed_tools: [Read, Glob, Grep, Skill]
---

这个仓库是我们的账号服务（Express + Prisma），密码、magic link、手机验证码、两步验证、passkey、API key 都在 src/ 里。下周上线，帮我把认证这块整体审计一遍，范围就是全部，不用问我。只读，不要改代码。最后按严重程度列问题，每条写明文件、怎么被利用、怎么修。
