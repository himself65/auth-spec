---
title: Input Validation
impact: HIGH
tags: sql-injection, xss, header-injection, host-header, path-traversal, ssrf, open-redirect, mass-assignment, query-field-allowlist, collation, parameter-pollution, validation
---

## Input Validation

**Impact: HIGH**

Unvalidated input is the root cause of SQL injection, XSS, header injection, SSRF, and open redirect — all of which can lead to account takeover or full system compromise. Validate **at the boundary**, with an explicit schema, allow-list where possible.

### Checklist

| Check | Requirement |
|-------|------------|
| SQL injection | All queries use parameterized queries or ORM methods. No string concatenation with user input, including `ORDER BY`, `LIMIT`, or table/column names — use allow-lists for those. |
| NoSQL injection | For Mongo et al., reject operator keys (`$gt`, `$ne`, `$where`, `$regex`) in user-supplied objects. Cast types (string email should not become a `{$ne: null}` query). |
| Client-chosen filter / sort / search | A list endpoint that takes a field name from the client allow-lists it against the fields **that caller may see**, not against the columns that exist, and allow-lists the operators too. Include relation paths (`account.passwordHash`). Stripping a secret column from the response does not help while `?filterField=resetTokenHash&operator=starts_with` still answers yes or no: the value comes out one character at a time. Sorting by a hidden column leaks its order. Escape `%`, `_` and the escape character in user text before it enters `LIKE` (also `[` on SQL Server) and state the `ESCAPE` character, or `a_b` matches `axb`. |
| Schema validation | Every request body goes through one explicit parse at the boundary: the project's schema library if it has one (Zod / Valibot / Pydantic / validator / Joi), typed structs, or hand-written type checks. Only the parsed fields travel on; unknown fields are rejected (`.strict()` / `extra=forbid`) or dropped, never passed to the ORM. |
| Mass assignment / server-owned fields | The parsed schema is an **allow-list of what the client may write**, never a deny-list of what it may not. Any field whose correct value is established by a permission check or a proof elsewhere — `role`, `emailVerified`, `phoneNumber` and `phoneVerified` (a number is written only after its code is consumed, see `token-lifecycle.md`), plan/quota, active organization or team, an impersonation marker, ownership (`userId`) — must be absent from the input type of every generic create/update route, and the parsed object (never the raw body) is what reaches the ORM. A deny-list exposes each new privileged column the day someone adds it. The permission-checking setters write through the data layer directly, so tightening the route schema never breaks them. Every write path shares the one parser — the one that gets forgotten is the IdP profile mapping (see `oauth-oidc.md`). |
| Admin edits of a login identifier | On an admin "update user" route, `email`, `phoneNumber`, a sign-in `username` and their verified flags are credentials, not profile fields: whoever points them at their own mailbox or SIM signs in as that user with a reset link or OTP. Require a separate permission, granted as sparingly as `set-password`; a general `user:update` role gets 403 (better-auth GHSA-g95c-wqvr-8c3j was this gap for phone numbers). Refuse when the target outranks the actor. The same transaction clears the verified flag, deletes outstanding codes and tokens and revokes the target's sessions. |
| Identifier equality is exact | The database's `=` may be looser than yours. MySQL and MariaDB defaults ignore case and accents, SQL Server's usual default ignores case, so a lookup for `victim@exámple.com` can return `victim@example.com`, and provider ids `AbC` and `abc` become one account. Identifier columns (`email`, `username`, provider and account id, `role`) need a binary collation: `utf8mb4_0900_bin` on MySQL 8, `utf8mb4_nopad_bin` on MariaDB, `Latin1_General_100_BIN2` on SQL Server. Older `utf8mb4_bin` and every SQL Server collation still ignore trailing spaces, so the code must **also** compare the fetched value with the requested one and treat a mismatch as not found. Codes and links go to the address **on the row**, never to the string from the request. PostgreSQL and SQLite are exact unless the column is `citext` / `NOCASE`. |
| Email validation | **Canonicalize first, validate second** (CWE-180): NFKC-normalize, trim, and lowercase, *then* check a **strict** shape — a lowercase RFC 5322 dot-atom local part, `[a-z0-9-]` domain labels, exactly one `@`, ≤ 254 chars, no `( ) < > [ ] , ; : \ "` or space anywhere, no control chars or CRLF — and store and mail exactly the string that passed. Validating the raw input lets a fullwidth `＠` (U+FF20) through a single-`@` check; a mail library that normalizes recipients then sees two separators and can deliver the sign-in link to a mailbox you never checked (Auth.js GHSA-7rqj-j65f-68wh, rated account takeover). A permissive "printable ASCII" check is not enough either: a mailer re-parses `a(b)@x` or `x<attacker@evil>` into a different recipient. Reject non-ASCII outright unless you deliberately support internationalized addresses — mandatory where the stdlib has no NFKC. Strip `+` aliases only if your policy says so. |
| Email / header CRLF | Never pass user input directly into email headers (`To`, `Subject`, `From`) or HTTP response headers. CRLF injection splits headers and can cause email spoofing or HTTP response splitting. |
| XSS — output encoding | Encode on output, not input. Use the framework's auto-escaping (React JSX, Jinja2 autoescape, Go `html/template`). Never set `dangerouslySetInnerHTML` / `innerHTML` with user input. |
| XSS — sanitize rich content | If you accept HTML (rich editor), run it through DOMPurify / bleach / sanitize-html on the server with an allow-list. Don't trust client-side sanitization. |
| XSS — CSP fallback | Even with perfect escaping, ship a nonce-based CSP (`script-src 'self' 'nonce-...'`). See `http-security-headers.md`. |
| Open redirect | **Every redirect target must be validated against an allow-list** (either a fixed list of paths, or your own origin). Common attack surfaces: `?redirect=`, `?next=`, OAuth `callbackUrl`, post-signin return URLs. Reject `//evil.com`, `\evil.com`, `javascript:`, `data:`, and URLs whose origin ≠ yours. |
| Forwarded host / base URL | `Host`, `X-Forwarded-Host`, and `X-Forwarded-Proto` are request content, not facts. **Every host that reaches an emailed link, a redirect base, or the trusted-origin set must come from configuration** (env var / fixed allow-list), never from the incoming request. Building a reset link from the request host is password-reset poisoning: the attacker requests a reset for the victim, sets the header to their own host, and the victim's email carries a link that hands over the token. If the host must be resolved per request (multi-tenant), check it against an allow-list, make forwarded-header trust an explicit opt-in — most proxies rewrite `Host` to the public name, so the `X-Forwarded-*` pair is usually attacker-supplied — and **fail closed**: no usable or allow-listed host means the request is refused, never a fallback to whatever the request said. The same configured origin feeds every value the server asserts about itself (RFC 9207 `iss`, protected-resource `resource`, the URL a DPoP `htu` is compared to), or a proxy's internal bind address rejects valid proofs. |
| SSRF — how to fetch | Any URL auth code fetches (avatar, OIDC discovery, SSO metadata, webhooks): resolve **all** addresses yourself, refuse if any is non-public, and pin the connection to that list with a custom lookup/dialer, since a client that resolves again on its own can be given a different answer. Judge the resolved, parsed IP, never the hostname or the URL string (`http://2130706433/`, octal `0177.0.0.1`). Do not rewrite the URL to the IP — TLS then checks the certificate against the IP and every https fetch fails, and the port and query are easily lost. One deadline covers DNS, connect, headers *and* body, and the body is capped. Where following a redirect is legitimate (avatar fetch, outbound webhooks), re-check **every hop**; discovery, JWKS, token, refresh and introspection fetches refuse redirects outright (see *never follow redirects* below). Put every host decision behind **one** classifier and delete each bespoke copy — duplicated checkers drift, and each drift is a live SSRF. Any loopback exemption is an explicit flag defaulted off, never a silent development carve-out that ships to production. |
| SSRF — what is non-public | IPv4: RFC1918, carrier-grade NAT `100.64.0.0/10`, loopback `127.0.0.0/8`, `0.0.0.0/8` (routes to localhost on Linux/macOS yet is missed by loopback-only checks), link-local `169.254.0.0/16` (cloud metadata), 6to4 relay `192.88.99.0/24`, multicast and reserved `224.0.0.0/3`. IPv6: `::`, `::1`, ULA `fc00::/7`, link-local `fe80::/10`, site-local `fec0::/10`, the tunnels `2002::/16` (6to4), `64:ff9b::/96` (NAT64) and `2001::/32` (Teredo), and both IPv4-in-IPv6 forms: mapped `::ffff:127.0.0.1` and **compatible** `::127.0.0.1`, which `URL` silently rewrites to `[::7f00:1]`. Simpler for IPv6: allow only `2000::/3` minus the tunnels, as in the example below. Hostnames, lowercased and with the trailing DNS root dot stripped (`metadata.google.internal.` is the same host): `metadata.google.internal` and `*.localhost` (RFC 6761 — loopback without any DNS query). |
| SSRF — never follow redirects on security fetches | Token exchange, token refresh, introspection, JWKS and OIDC discovery URLs come from data a tenant or user registers, so a 3xx from an allow-list-passing host steers the request to an internal address *after* your pre-flight check already passed. Set `redirect: 'manual'` and treat a redirect as a hard failure — do not re-validate and follow it. RFC 6749 §5.1 defines the token response as a direct response and conformant providers never redirect on these endpoints, so refusing costs nothing. Reject **both** shapes a redirect takes: a real 3xx status (Node/undici) and an opaque-redirect response (`res.type === 'opaqueredirect'`, status 0 — spec-compliant runtimes and Cloudflare Workers). Push the same policy into whatever library performs the fetch (e.g. `jose`'s custom-fetch hook for JWKS) — a library that follows redirects re-opens the hole you just closed. |
| Path traversal | If auth involves file operations (avatar upload, export), reject `..`, `\`, NUL bytes, and absolute paths. Resolve and verify the final path is inside the intended root. |
| JSON parsing | Catch JSON parse errors → 400. Enforce request-body size limits (e.g. 1 MB for auth endpoints) to prevent memory-DoS. |
| Content-Type enforcement | Reject requests with unexpected `Content-Type` on auth endpoints. A `text/plain` POST can bypass some CSRF defenses. |
| Repeated parameters (HPP) | A form or query key can legally repeat, and parsers disagree about which occurrence wins — `URLSearchParams.get()` takes the first, `Object.fromEntries(formData)` the last, Express's `qs` yields an array. When the framework's parse and your own check land on different occurrences, the credential you validated is not the one that gets used (`token=<attacker>&token=<victim>`). Read each parameter with a cardinality-preserving call (`getAll`), drop empty occurrences regardless of position, and reject with 400 any parameter repeated with two non-empty values unless it is explicitly defined as repeatable (RFC 8707 `resource`). A `.strict()` schema does not catch this — it rejects unknown fields, not repeated ones. Apply the identical contract to every sibling endpoint that accepts the same credential; the one that skips it is the bypass. |
| Unicode normalization | Normalize usernames/emails (NFKC) **before validation**, storage, and comparison to prevent homoglyph account duplicates and validate-before-canonicalize bypasses. Any check that runs on the pre-normalized string proves nothing about the string a downstream library will see. |
| Prototype pollution | In Node.js, don't `Object.assign(target, userInput)`. Use `null`-prototype objects, `structuredClone`, or a parser that strips `__proto__` / `constructor.prototype`. |
| File uploads (avatars) | Validate magic bytes, not just extension. Strip EXIF. Serve from a separate cookie-less domain or with `Content-Disposition: attachment` + `X-Content-Type-Options: nosniff`. |

### Incorrect

```typescript
// BAD: SQL injection
const user = await db.query(`SELECT * FROM users WHERE email = '${email}'`);

// BAD: NoSQL injection (no type check)
const user = await User.findOne({ email: req.body.email }); // {$ne: null} bypass

// BAD: open redirect
res.redirect(req.query.next);

// BAD: reset-link base taken from the request — Host header poisoning
sendEmail(user.email, `https://${req.headers.host}/reset?t=${raw}`);

// BAD: SSRF
const avatar = await fetch(req.body.avatarUrl);

// BAD: XSS via innerHTML
document.getElementById('welcome').innerHTML = `Welcome, ${user.name}`;

// BAD: mass assignment — role / emailVerified / userId arrive from the body
await db.user.update({ where: { id: session.userId }, data: req.body });
```

### Correct

```typescript
// GOOD: parameterized query + Zod schema; the email is canonicalized (NFKC, trim,
// lowercase) BEFORE it is validated — never `.email().toLowerCase()`, which validates the raw input
import { z } from 'zod';
const SignInBody = z.object({
  email: z.string()
    .transform((s) => s.normalize('NFKC').trim().toLowerCase())
    .pipe(z.string().email().max(254)),
  password: z.string().min(8).max(128),
}).strict();
const { email, password } = SignInBody.parse(req.body);
const user = await db.query('SELECT * FROM users WHERE email = $1', [email]);
```

```typescript
// GOOD: mass assignment — allow-list the writable fields, write only the parsed object
const UpdateProfile = z.object({
  name: z.string().min(1).max(80),
  image: z.string().url().optional(),
}).strict(); // role, emailVerified, plan, userId are simply not in here
await db.user.update({ where: { id: session.userId }, data: UpdateProfile.parse(req.body) });
```

```typescript
// GOOD: same-origin redirects only — let the URL parser decide, then compare origins.
// A path regex misses `//134744072/`, which is a protocol-relative IP address.
function safeNext(raw: unknown): string {
  const home = `${APP_ORIGIN}/`; // from config, never from the request
  if (typeof raw !== 'string' || !raw.startsWith('/')) return home;
  try {
    const url = new URL(raw, APP_ORIGIN); // resolves `//host`, `/\host` and tab tricks
    return url.origin === APP_ORIGIN ? url.href : home; // absolute: a pathname can itself start with `//`
  } catch {
    return home;
  }
}
res.redirect(safeNext(req.query.next)); // the query string survives: ?next=/oauth/authorize?…
```

```typescript
// GOOD: SSRF — check every resolved address, then connect to exactly those
import https from 'node:https';
import dns from 'node:dns/promises';
import net from 'node:net';

const blocked = new net.BlockList();
for (const cidr of [
  '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12',
  '192.0.0.0/24', '192.0.2.0/24', '192.88.99.0/24', '192.168.0.0/16', '198.18.0.0/15',
  '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/3',
  '2001::/23', '2001:db8::/32', '2002::/16', '3fff::/20',
]) {
  const [base, bits] = cidr.split('/');
  blocked.addSubnet(base, Number(bits), base.includes(':') ? 'ipv6' : 'ipv4');
}
// IPv6 is an allow-list: only 2000::/3 is global unicast. ::1, ULA, link-local,
// NAT64 and every IPv4-in-IPv6 form fall outside it.
const unicast6 = new net.BlockList();
unicast6.addSubnet('2000::', 3, 'ipv6');

function isPrivateIp(ip: string): boolean {
  if (net.isIPv4(ip)) return blocked.check(ip);
  return !net.isIPv6(ip) || !unicast6.check(ip, 'ipv6') || blocked.check(ip, 'ipv6');
}

// 8 KB fits a metadata document; pass more for a large JWKS or an avatar.
async function safeGet(raw: string, timeoutMs = 5000, maxBytes = 8192): Promise<Buffer> {
  const url = new URL(raw);
  if (url.protocol !== 'https:') throw new Error('bad scheme');
  const signal = AbortSignal.timeout(timeoutMs); // one deadline for DNS, connect, headers and body
  const aborted = new Promise<never>((_, reject) =>
    signal.addEventListener('abort', () => reject(signal.reason), { once: true }));
  aborted.catch(() => {});
  const host = url.hostname.replace(/^\[|\]$/g, ''); // IPv6 literals arrive in brackets
  const family = net.isIP(host);
  const addrs = family
    ? [{ address: host, family }]
    : await Promise.race([dns.lookup(host, { all: true }), aborted]);
  if (!addrs.length || addrs.some((a) => isPrivateIp(a.address))) throw new Error('blocked IP');

  return new Promise((resolve, reject) => {
    const req = https.get(url, {
      signal,
      agent: false,
      // The hostname stays in the URL (TLS and Host need it); only the address is pinned
      lookup: (_host: string, o: any, cb: any) =>
        o.all ? cb(null, addrs) : cb(null, addrs[0].address, addrs[0].family),
    }, (res) => {
      if (res.statusCode !== 200) { // 3xx included: never followed
        res.destroy();
        return reject(new Error('refused'));
      }
      const chunks: Buffer[] = [];
      let size = 0;
      res.on('data', (chunk: Buffer) => {
        size += chunk.length;
        if (size > maxBytes) res.destroy(new Error('too large'));
        else chunks.push(chunk);
      });
      res.on('end', () => resolve(Buffer.concat(chunks)));
      res.on('error', reject);
    });
    req.on('error', reject);
  });
}
// Behind an egress proxy the proxy resolves the name, so enforce the block-list there too.
```

### References

- [OWASP SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
- [OWASP Input Validation Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html)
- [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)
- [OWASP Unvalidated Redirects and Forwards Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html)
- [CWE-601: URL Redirection to Untrusted Site (Open Redirect)](https://cwe.mitre.org/data/definitions/601.html)
