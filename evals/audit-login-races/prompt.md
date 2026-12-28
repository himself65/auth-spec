---
description: 'Asks whether access can outlive a password reset or an account ban in an Express+pg service whose requests are each correct alone.'
expected_outcome: 'Loads find-auth-races and reports the sign-in that stores its session after a reset, the sign-in link that works twice and after a reset, and the remembered device the reset forgets; does not present the leftover session of a disabled account as a hole.'
tags: [audit, find-auth-races, sweep-2026-12]
max_turns: 40
timeout_seconds: 900
allowed_tools: [Read, Glob, Grep, Skill]
---

这是我们的账号服务（Express + PostgreSQL，表结构在 schema.sql，数据库用默认隔离级别）。我担心并发：用户重置密码、或者管理员停用账号的那一刻，如果正好有别的登录请求在跑，会不会有人还能留在账号里？一次性链接会不会被用两次？帮我查一遍。这里跑不了数据库，也不要改代码，直接告诉我哪些问题成立、哪些看着可疑但其实没事，按严重程度排，写明文件和发生的先后顺序。
