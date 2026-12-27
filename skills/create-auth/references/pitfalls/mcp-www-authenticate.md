# Pitfall: 401 — and a recoverable 403 — on MCP endpoints must include `resource_metadata` in `WWW-Authenticate`

When the MCP transport returns 401, MCP clients (Claude Desktop, mcp-inspector, Cursor, etc.) read the `WWW-Authenticate` header to discover which authorization server to use. If `resource_metadata=` is missing, the client has no way to auto-configure — it surfaces a generic "auth failed" error and the user has to manually configure auth, which mostly means they give up.

## The rule

Every 401 response from any MCP transport endpoint MUST include a `WWW-Authenticate: Bearer …` header carrying `realm="mcp"` (any short identifier — humans see this) and `resource_metadata="<absolute URL to your PRM document>"`. Whether it also carries `error` depends on whether a token was presented:

- **No `Authorization` header, or a scheme you do not support** (`Basic`, a bare token with no scheme): no `error`. RFC 6750 §3.1 says the server SHOULD NOT send one, because nothing was judged; the client is only being told where to start.
- **A `Bearer` token was presented and failed**: `error="invalid_token"` and `error_description`.

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer realm="mcp",
  resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource"
```

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer realm="mcp",
  error="invalid_token",
  error_description="The access token is expired or invalid",
  resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource"
Content-Type: application/json

{"error":"invalid_token"}
```

The `resource_metadata` value MUST be an absolute URL (scheme + host + path), even if your framework would happily accept a relative one. Per RFC 9728 §5.1.

## Common mistakes

**Missing the header entirely.** Many web frameworks send a bare 401 by default. Override at the bearer middleware so every 401 path goes through one helper that always sets the header — the validated version of it is at the end of this file.

```typescript
// BAD — right shape (one helper), wrong values: raw interpolation lets a `"` or CRLF split the header,
// and `error` is sent even when no token was presented
function unauthorized(res: Response, error = "invalid_token", description = "…") {
  res.setHeader(
    "WWW-Authenticate",
    `Bearer realm="mcp", error="${error}", error_description="${description}", resource_metadata="${PRM_URL}"`,
  );
  return res.status(401).json({ error });
}
```

**Returning 403 instead of 401.** A missing or invalid token is `401`. A valid token that lacks a scope is `403` with `error="insufficient_scope", scope="…", resource_metadata="…"` — a compliant client SHOULD respond to that by stepping up: re-authorizing for more scope and retrying. A `403` for something re-authorizing cannot fix gets **no** `WWW-Authenticate` at all; a challenge there sends the client through consent for scopes it already holds, and users who see repeated pointless prompts learn to approve them without reading.

**PRM URL pointing at the wrong host.** The `resource_metadata` URL must be served by the same host that hosts the MCP endpoint, and its `resource` field must match the canonical MCP server URL. If you front the MCP server with a proxy, the PRM URL has to point at the externally visible URL, not the internal one.

**Insufficient scope returning 401.** `401` means *your credential is bad*, so the client discards a working token and re-authenticates for the same scope set — then hits the identical wall, forever. Name every scope the operation needs and the token lacks in that one `403` header; drip-feeding them one per 403 costs a browser round trip each.

**Hiding the header from browser clients.** `WWW-Authenticate` is not CORS-safelisted. If the endpoint answers cross-origin requests, send `Access-Control-Expose-Headers: WWW-Authenticate` with every challenge, on the token, registration, and revocation endpoints too. Merge it into the list your CORS layer already sends; do not replace it — and check the final response, since a CORS middleware that runs later may overwrite yours.

**Interpolating unvalidated values into the header.** The helper above interpolates raw: a `"` or a CR/LF reaching `error_description` splits the challenge apart or injects a second header. Each kind of value is handled differently:

- **Scopes are rejected, never escaped.** Each must match `^[\x21\x23-\x5b\x5d-\x7e]+$` (RFC 6749 `scope-token` — no space, no `"`, no `\`). They are configuration, so a bad one is your own bug: throw and let it 500 rather than send a challenge no client can step up from. De-duplicate before joining on a space.
- **The description is sanitized, never thrown on.** It is often a caught error's message, and one `"` in it must not turn a 401 into a 500 with no challenge at all (better-auth #12445). Replace `"` with `'` and every other disallowed byte with a space, and omit the parameter if nothing is left.
- **The `resource_metadata` URL** may legitimately contain those bytes, so it gets RFC 7230 quoted-string escaping (`\` → `\\`, `"` → `\"`); a control character (`\x00-\x1f`, `\x7f`) is fatal.

```typescript
const SCOPE_TOKEN = /^[\x21\x23-\x5b\x5d-\x7e]+$/;

function scopeParam(scopes: string[]) {
  for (const s of scopes) if (!SCOPE_TOKEN.test(s)) throw new TypeError(`invalid scope: ${s}`);
  return [...new Set(scopes)].join(" "); // de-dupe before joining
}
function descriptionParam(text: string): string | undefined {
  return text.replace(/"/g, "'").replace(/[^\x20-\x21\x23-\x5b\x5d-\x7e]+/g, " ").trim() || undefined;
}
function quoted(value: string) {
  if (/[\x00-\x1f\x7f]/.test(value)) throw new TypeError("invalid WWW-Authenticate parameter");
  return value.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}

// GOOD — the same single helper; each optional parameter is emitted only when set
type Challenge = {
  error?: "invalid_token" | "insufficient_scope"; // absent when no token was presented
  description?: string;
  scopes?: string[]; // 403 insufficient_scope only
};
function challenge(res: Response, status: 401 | 403, { error, description, scopes = [] }: Challenge = {}) {
  const text = error && description ? descriptionParam(description) : undefined;
  res.setHeader("WWW-Authenticate", [
    `Bearer realm="mcp"`,
    ...(error ? [`error="${error}"`] : []), // fixed set, so no runtime check needed
    ...(text ? [`error_description="${text}"`] : []),
    ...(scopes.length ? [`scope="${scopeParam(scopes)}"`] : []),
    `resource_metadata="${quoted(PRM_URL)}"`,
  ].join(", "));
  const exposed = String(res.getHeader("Access-Control-Expose-Headers") ?? "")
    .split(",").map((h) => h.trim()).filter(Boolean);
  if (!exposed.some((h) => h.toLowerCase() === "www-authenticate")) exposed.push("WWW-Authenticate");
  res.setHeader("Access-Control-Expose-Headers", exposed.join(", "));
  return res.status(status).json(error ? { error } : {});
}

challenge(res, 401); // no token
challenge(res, 401, { error: "invalid_token", description: "The access token is expired or invalid" });
challenge(res, 403, { error: "insufficient_scope", description: "Write access required", scopes: ["files:write"] });
```
