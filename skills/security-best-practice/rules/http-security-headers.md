---
title: HTTP Security Headers
impact: LOW
tags: hsts, csp, coop, coep, corp, x-frame-options, referrer-policy, permissions-policy, cache-control, clear-site-data, trusted-types
---

## HTTP Security Headers

**Impact: LOW (individually) / HIGH (cumulatively)**

Security headers are a defense-in-depth layer. They don't prevent auth bugs directly, but they contain the blast radius of XSS, clickjacking, protocol downgrade, and cross-origin attacks. Auth routes deserve stricter headers than the rest of the site.

### Checklist

| Check | Requirement |
|-------|------------|
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains; preload` once you've verified full HTTPS coverage (preload is hard to reverse). |
| `Content-Security-Policy` | At minimum: `default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'`. Prefer **nonce-** or **hash-** based `script-src` over `'unsafe-inline'`. Use `'strict-dynamic'` for modern apps. One exception: an OAuth consent page that posts a form and is then redirected to the client's `redirect_uri` must omit `form-action`, because browsers apply it to the redirect as well. |
| `X-Content-Type-Options` | `nosniff` — prevents MIME sniffing. |
| `X-Frame-Options` / `frame-ancestors` | `X-Frame-Options: DENY` for legacy + `frame-ancestors 'none'` in CSP for modern browsers. Use `SAMEORIGIN` only if the app genuinely iframes itself. |
| `Referrer-Policy` | `strict-origin-when-cross-origin` (general) or `no-referrer` (auth pages, reset links) — prevents leaking URLs with tokens. **`no-referrer` also nulls the `Origin` of any HTML form the page navigates with**: per Fetch, a non-CORS non-`GET` request's Origin serializes to `null` under this policy. So a CSRF gate on that form's target that compares `Origin` against an allow-list will 403 your own consent and reset submissions, and `new URL('null')` throws on top of it. Either pair this with the `Sec-Fetch-Site: same-origin` accept in `csrf-protection.md`, or use `same-origin` policy on those pages — it still sends **no** Referer cross-origin (including across the redirect that follows the POST), while leaving the same-origin `Origin` intact. `fetch()` callers never see this; only plain form navigations do. |
| `Permissions-Policy` | Deny features the app doesn't use: `camera=(), microphone=(), geolocation=(), interest-cohort=()`. |
| `Cross-Origin-Opener-Policy` | `same-origin` on authenticated pages — prevents cross-origin window references and enables Spectre-style isolation. Required for some modern APIs. |
| `Cross-Origin-Embedder-Policy` | `require-corp` or `credentialless` — pairs with COOP for full origin isolation. Can break legacy embeds — verify before rolling out. |
| `Cross-Origin-Resource-Policy` | `same-origin` on auth responses — prevents other origins from embedding them via `<img>`/`<script>` for side-channel leaks. |
| `Cache-Control` on auth responses | `no-store` on sign-in, sign-up, token, reset, session, and user-profile responses, plus anything else whose body carries a credential (an API key at creation, backup codes, a newly registered client's secret) — and on those endpoints' **error** responses too; RFC 6749 §5.1 makes it a MUST for the token endpoint either way. Prevents caching tokens or PII in browser/proxy caches. `GET` is the sharp edge: a browser will disk-cache `GET /session` and keep serving "signed in" long after the server-side session died. Set the header where the endpoint is declared rather than by hand at each `return`, and assert it in a test — dispatch and serialization layers are exactly where response headers and status codes get dropped unnoticed. |
| `Clear-Site-Data` on logout | `Clear-Site-Data: "cache", "storage"` on the **successful** logout response, beside expiring the session cookie by name — reliably wipes client state. Add `"cookies"` only if no cookie should outlive the session: it wipes the whole registrable domain, a trusted-device cookie and sibling subdomains included. Never on a 5xx: when the store could not delete the session, wiping the cookie destroys the only copy a retry could revoke while the session stays live (see `session-security.md`), so do not set it before the delete or in blanket middleware. Omit `"executionContexts"` unless you want to force reload. |
| `Trusted Types` (optional, high security) | `Content-Security-Policy: require-trusted-types-for 'script'; trusted-types default` — eliminates DOM XSS sinks. Requires app code changes. |
| Verbose server headers | Strip `Server`, `X-Powered-By`, framework-version headers — they help attackers fingerprint your stack. |
| HTTPS redirect | Plain HTTP must 301 → HTTPS at the edge. Don't rely on HSTS alone for the first visit. |

### Correct

```typescript
// Middleware to set security headers on every response
function securityHeaders(req, res, next) {
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains; preload');
  res.setHeader(
    'Content-Security-Policy',
    [
      "default-src 'self'",
      "base-uri 'none'",
      "object-src 'none'",
      "frame-ancestors 'none'",
      "form-action 'self'",
      `script-src 'self' 'nonce-${res.locals.cspNonce}' 'strict-dynamic'`,
      "style-src 'self' 'unsafe-inline'", // tighten later with hashes/nonces
      "img-src 'self' data:",
      "connect-src 'self'",
      "upgrade-insecure-requests",
    ].join('; ')
  );
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), interest-cohort=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  // COEP is stricter — turn on only after auditing embeds
  // res.setHeader('Cross-Origin-Embedder-Policy', 'require-corp');
  res.removeHeader('X-Powered-By');
  next();
}

// On auth endpoints, add — on error responses as well as success:
res.setHeader('Cache-Control', 'no-store');
res.setHeader('Pragma', 'no-cache'); // RFC 6749 §5.1 / RFC 7591 §3.2.1 pair this with no-store

// On logout, only once the store confirmed the session is gone:
res.setHeader('Clear-Site-Data', '"cache", "storage"'); // plus Set-Cookie … Max-Age=0
```

### Notes

- Deploy CSP in **report-only** mode first (`Content-Security-Policy-Report-Only`) and collect violations for 1–2 weeks before enforcing. A too-strict CSP breaks the app.
- Prefer nonce-based CSP over `'unsafe-inline'`. The nonce should be a per-request 128-bit random value.
- HSTS `preload` is a one-way trip — removal from the preload list takes weeks. Only preload once you're sure every subdomain serves HTTPS.

### References

- [MDN HTTP Security Headers](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers#security)
- [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/)
- [web.dev — Why you need Cross-Origin Isolation](https://web.dev/articles/why-coop-coep)
- [MDN — Clear-Site-Data](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Clear-Site-Data)
- [W3C — Trusted Types](https://w3c.github.io/trusted-types/dist/spec/)
