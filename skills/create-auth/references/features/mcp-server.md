# MCP Server Auth

Authentication for a [Model Context Protocol](https://modelcontextprotocol.io) server. MCP clients (Claude Desktop, mcp-inspector, Cursor, ChatGPT desktop, custom agents) authenticate to the MCP server via OAuth 2.1 bearer tokens. This feature scaffolds the endpoints, schema, middleware, and discovery documents required by the MCP authorization spec.

**Spec reference:** MCP authorization is profiled under `/specification/2026-07-28/basic/authorization` — the current protocol revision is **2026-07-28** (the prior stable was 2025-11-25). As of this revision the authorization doc is split across four pages — `index`, `authorization-server-discovery`, `client-registration`, `security-considerations` — so checking one URL will miss clauses. The `/specification/draft/` copy currently tracks 2026-07-28 with no normative differences (only its internal cross-links differ). The spec is updated frequently; verify any `MUST/MAY` claim against the dated revision, never against `draft` — clauses like Dynamic Client Registration have been re-graded and re-classified between revisions.

**Transport applicability:** This whole feature is for **HTTP-based MCP transports** (Streamable HTTP, the JSON-RPC over HTTP profile). The spec explicitly notes that STDIO transports SHOULD NOT use OAuth and SHOULD pull credentials from the environment — if the project's MCP server is STDIO-only, skip this feature entirely and instead read secrets from `process.env`. Authorization at the MCP layer is OPTIONAL overall; this feature only applies when the user has decided they want it.

## Two Modes

A project can adopt one of two postures. Ask the user which one applies before generating code — the scaffolding differs.

**Mode A — Resource Server only.** The MCP server validates bearer tokens issued by an external authorization server that can issue access tokens for *your* resource URI (Okta, Auth0, Entra, Keycloak, …). Google and GitHub sign-in do not qualify: their access tokens are for their own APIs and fail the audience check below. If those are the only IdPs, use Mode B and let them sign the user in. Generate:

- `/.well-known/oauth-protected-resource` (PRM)
- Bearer middleware that validates tokens and rejects with the `WWW-Authenticate` header pointing at the PRM URL
- Resource-indicator (audience) check on every token

**Mode B — Self-hosted Authorization Server.** The MCP server issues its own tokens. Everything from Mode A, plus:

- `/.well-known/oauth-authorization-server` (ASM)
- Client ID Metadata Document (CIMD) resolution — the preferred way to identify a client you have never met
- `POST /oauth/register` (RFC 7591 Dynamic Client Registration — deprecated; scaffold only if today's clients still need it)
- `GET /oauth/authorize` (Authorization Code grant — PKCE required)
- `POST /oauth/authorize/decision` (the consent form's target)
- `POST /oauth/token` (code exchange + refresh)
- `POST /oauth/revoke` (RFC 7009), plus a "disconnect this app" action for the signed-in user
- Schema for `OAuthClient`, `OAuthConsentRequest`, `OAuthAuthorizationCode`, `OAuthAccessToken`, `OAuthRefreshToken`

Both modes share the same bearer middleware and the same PRM document. Mode B is a strict superset of Mode A.

## Schema Additions

Schema is only required for Mode B. Mode A relies on the upstream IdP's storage. Every datetime is an absolute instant (`timestamptz`), as in the core schema.

**OAuthClient**

| Field                  | Type     | Constraints                                              |
| ---------------------- | -------- | -------------------------------------------------------- |
| id                     | string   | primary key (`client_id`)                                |
| clientSecretHash       | string   | nullable (SHA-256; set iff `tokenEndpointAuthMethod` is not `none` — never read as the confidentiality flag) |
| name                   | string   | not null (`client_name`)                                 |
| redirectUris           | string   | not null (JSON array, exact-match)                       |
| grantTypes             | string   | not null (JSON array; typical: `["authorization_code","refresh_token"]`) |
| tokenEndpointAuthMethod| string   | not null (`none` for public, `client_secret_basic` for confidential) |
| scope                  | string   | nullable (space-separated default scopes)                |
| logoUri                | string   | nullable                                                 |
| clientUri              | string   | nullable                                                 |
| softwareId             | string   | nullable (DCR metadata)                                  |
| registrationSource     | string   | nullable (`dcr` \| `managed` \| `cimd`; NULL = legacy/unclassified — never infer it from the id's shape) |
| createdByUserId        | string   | nullable (foreign key -> User; null for self-registered) |
| metadataValidatedAt    | datetime | nullable (CIMD only: when the stored metadata last passed validation) |
| disabledAt             | datetime | nullable (operator kill switch — checked at `/oauth/authorize`, `/oauth/token`, and in the bearer middleware) |
| createdAt              | datetime | default now                                              |

**OAuthConsentRequest** — the validated authorization request, held while the consent screen is open. Deleted when it is decided.

| Field         | Type     | Constraints                                                        |
| ------------- | -------- | ------------------------------------------------------------------ |
| id            | string   | primary key (SHA-256 of the random id carried by the consent form) |
| clientId      | string   | foreign key -> OAuthClient, not null                               |
| userId        | string   | foreign key -> User, not null                                      |
| sessionId     | string   | not null (the session that opened the page; no foreign key)        |
| redirectUri   | string   | not null                                                           |
| scope         | string   | not null (space-separated; requested scopes)                       |
| resource      | string   | not null                                                           |
| state         | string   | nullable (returned to the client untouched)                        |
| codeChallenge | string   | not null (method is always `S256`)                                 |
| expiresAt     | datetime | not null (~10 minutes)                                             |

**OAuthAuthorizationCode** — also the root of the grant: every token descends from exactly one code row.

| Field               | Type     | Constraints                                                  |
| ------------------- | -------- | ------------------------------------------------------------ |
| id                  | string   | primary key (surrogate — the lineage root tokens point at)   |
| codeHash            | string   | unique, not null (SHA-256 of the crypto-random, single-use code) |
| clientId            | string   | foreign key -> OAuthClient, not null                         |
| userId              | string   | foreign key -> User, not null                                |
| sessionId           | string   | not null (the consenting session; plain column, **no foreign key**) |
| redirectUri         | string   | not null (as presented at `/oauth/authorize`; must match at exchange) |
| scope               | string   | not null (space-separated; granted scopes)                   |
| resource            | string   | not null (the MCP server's canonical resource URI)           |
| codeChallenge       | string   | not null (PKCE)                                              |
| codeChallengeMethod | string   | not null (must be `S256`)                                    |
| expiresAt           | datetime | not null (10 minute max)                                     |
| consumedAt          | datetime | nullable (set on exchange — must be null when redeemed)      |
| revokedAt           | datetime | nullable (the **whole grant** is revoked)                    |

Clean up whole rows only, and only when the code expired unredeemed or every token row of its family has already been purged. A redeemed row keeps `codeHash` and `codeChallenge` until then: they are what a late replay is matched against.

**OAuthAccessToken**

| Field               | Type     | Constraints                                              |
| ------------------- | -------- | -------------------------------------------------------- |
| id                  | string   | primary key                                              |
| tokenHash           | string   | unique, not null (SHA-256 of opaque token)               |
| clientId            | string   | foreign key -> OAuthClient, not null                     |
| userId              | string   | foreign key -> User, not null                            |
| authorizationCodeId | string   | not null, **indexed** (foreign key -> OAuthAuthorizationCode.id — the lineage root) |
| sessionId           | string   | nullable, indexed (the consenting session; plain column, **no foreign key**) |
| sessionBound        | boolean  | not null (true: dies with that session — see **Session binding**) |
| scope               | string   | not null (space-separated)                               |
| resource            | string   | not null (audience — the MCP server's canonical URI)     |
| expiresAt           | datetime | not null                                                 |
| revokedAt           | datetime | nullable                                                 |
| createdAt           | datetime | default now                                              |

**OAuthRefreshToken**

| Field               | Type     | Constraints                                            |
| ------------------- | -------- | ------------------------------------------------------ |
| id                  | string   | primary key                                            |
| tokenHash           | string   | unique, not null (SHA-256)                             |
| clientId            | string   | foreign key -> OAuthClient, not null                   |
| userId              | string   | foreign key -> User, not null                          |
| authorizationCodeId | string   | not null, **indexed** (foreign key -> OAuthAuthorizationCode.id — the lineage root, carried forward unchanged through rotation) |
| sessionId           | string   | nullable, indexed (the consenting session; plain column, **no foreign key**) |
| sessionBound        | boolean  | not null (see access token)                            |
| scope               | string   | not null                                               |
| resource            | string   | not null                                               |
| expiresAt           | datetime | not null                                               |
| consumedAt          | datetime | nullable (rotation — set on use, must be null at use)  |
| revokedAt           | datetime | nullable (set by grant revocation or session sign-out) |
| replacedById        | string   | nullable (forensic chain after rotation)               |
| createdAt           | datetime | default now                                            |

**`sessionId` must not be changed by the database.** With `ON DELETE SET NULL`, sign-out deletes the session, blanks the column, and turns "reject when that session is gone" into a skipped branch. With `ON DELETE CASCADE`, sign-out deletes grants meant to outlive the session and the code row their tokens reference. Hence no foreign key, and an explicit `sessionBound` flag that still fails closed when the id is missing.

## Discovery Endpoints

Both endpoints MUST be **unauthenticated** and served over HTTPS. `Cache-Control: max-age=3600` is reasonable. **Mount the well-known documents at the project root** — not nested under your auth router (e.g. `/api/auth/.well-known/...`) — because several MCP clients in the wild ignore the `WWW-Authenticate: resource_metadata=` hint and probe root paths directly. If your auth code lives at `/api/auth`, expose the same handlers at `/.well-known/oauth-protected-resource` and `/.well-known/oauth-authorization-server`. See `references/pitfalls/mcp-discovery-mounting.md`.

**GET `/.well-known/oauth-protected-resource`** (RFC 9728 — required in both modes; MCP servers **MUST** implement this)

```json
{
  "resource": "https://mcp.example.com",
  "authorization_servers": ["https://mcp.example.com"],
  "bearer_methods_supported": ["header"],
  "scopes_supported": ["mcp:read", "mcp:write"],
  "resource_documentation": "https://example.com/docs/mcp"
}
```

- `resource` MUST exactly match the canonical URL the MCP server identifies as (scheme + host + optional path). Tokens whose `aud` (or stored `resource`) does not match this value MUST be rejected.
- `authorization_servers` is required and MUST contain at least one entry. In Mode A these are the upstream IdPs; in Mode B it's the MCP server itself.
- If the MCP server is mounted under a path (e.g. `/mcp`), the canonical resource MUST include that path. Per-resource PRM lives at `/.well-known/oauth-protected-resource/mcp` (RFC 9728 §3.1).
- `scopes_supported` is a **convention**, not spec-mandated. The MCP spec mandates a *strategy* (least-privilege + step-up authorization), not a namespace. Project-specific scopes like `mcp:read`, `read:profile`, or `tools:filesystem` are all fine; what matters is that the values you advertise here match what `/authorize` will accept.
- Keep `offline_access` — and any other scope that governs credential lifetime rather than access to this resource — out of `scopes_supported` here and out of the `scope=` value on a `WWW-Authenticate` challenge; refresh-token issuance is the authorization server's decision, not a resource requirement. A client that receives no `scope=` on the 401 falls back to requesting *every* scope listed in PRM `scopes_supported`, so advertising `offline_access` turns each first-time consent into a grant of persistent offline access. The **AS** metadata below is the opposite case — a Mode B AS MAY list `offline_access` in its `/.well-known/oauth-authorization-server` `scopes_supported`, since that is exactly where a client checks before adding it to its own authorization request; the client MUST still treat a missing refresh token as a normal outcome.

**Authorization Server discovery** (Mode B) — the MCP spec requires the AS to publish **at least one of**:

- `/.well-known/oauth-authorization-server` (RFC 8414 Authorization Server Metadata)
- `/.well-known/openid-configuration` (OIDC Discovery 1.0)

MCP clients MUST support both. Picking RFC 8414 is the simpler choice when you're not running a full OIDC provider. Either way:

```json
{
  "issuer": "https://mcp.example.com",
  "authorization_endpoint": "https://mcp.example.com/oauth/authorize",
  "token_endpoint": "https://mcp.example.com/oauth/token",
  "registration_endpoint": "https://mcp.example.com/oauth/register",
  "client_id_metadata_document_supported": true,
  "revocation_endpoint": "https://mcp.example.com/oauth/revoke",
  "response_types_supported": ["code"],
  "grant_types_supported": ["authorization_code", "refresh_token"],
  "token_endpoint_auth_methods_supported": ["none", "client_secret_basic"],
  "code_challenge_methods_supported": ["S256"],
  "scopes_supported": ["mcp:read", "mcp:write"],
  "authorization_response_iss_parameter_supported": true
}
```

- `code_challenge_methods_supported` MUST contain only `S256`. Do not advertise `plain` — OAuth 2.1 removes it and the newer MCP-targeted libraries actively reject it.
- `client_id_metadata_document_supported: true` is how a client learns it can hand you an `https://` URL as its `client_id` instead of registering. Advertise it only if you actually implement the CIMD rules below — clients that see it will stop calling `registration_endpoint`.
- `grant_types_supported` MUST NOT include `password` or `implicit` — OAuth 2.1 removes them.
- `authorization_response_iss_parameter_supported: true` declares that you emit `iss` in authorization responses (RFC 9207) — defence against authorization-server mix-up, letting a client that talks to several ASes confirm the code came back from the one it expected. Emitting `iss` is still SHOULD, but if you do emit it you **MUST** advertise it here (2026-07-28 §Authorization Response Validation). The `iss` on your redirect must be **byte-identical** to the `issuer` above: clients compare with simple string comparison (RFC 3986 §6.2.1) and are forbidden from normalizing, so one stray trailing slash or `:443` makes every compliant client reject the callback.

## Bearer Middleware (both modes)

Apply to every MCP transport endpoint (typically `POST /mcp` for Streamable HTTP, plus any session/SSE endpoints).

**Wrap it as a single helper.** Both better-auth (`requireMcpAuth`, named `withMcpAuth` before 1.7) and the funda-app's hand-rolled equivalent settled on the same shape: one function that takes the route handler and returns a wrapped handler that runs the bearer check, answers every failure itself, and otherwise passes the principal on. Use this pattern — it keeps the 401 contract (especially `WWW-Authenticate`) in exactly one place and removes any temptation to forget the audience check in a new route.

```typescript
// Sketch — adapt to the project's framework
type Principal = { userId: string; clientId: string; scopes: string[]; resource: string };
export function withMcpAuth(
  handler: (req: Request, principal: Principal) => Promise<Response>,
) {
  return async (req: Request) => {
    const result = await validateBearer(req); // Principal, or a finished 401 / 403 / 503 response
    if (result instanceof Response) return result;
    return handler(req, result);
  };
}
```

**Serverless deployment note:** Frameworks like Next.js App Router build a fresh per-request `McpServer` and connect it to a stateless transport (e.g. `WebStandardStreamableHTTPServerTransport`). That's fine — auth state lives in the DB, not in the server object — but it means the bearer check happens *outside* the MCP server's own session model. Don't try to put auth inside `McpServer.connect()`; do it at the HTTP route boundary before the request reaches the SDK.

Algorithm:

1. Read the `Authorization: Bearer <token>` header (or `Authorization: DPoP <token>` if you implement the optional sender-constraining under **Best Practices**). No header, or a scheme you do not support → `401` with a challenge that carries **no** `error`. A token that was presented and fails any check below → `401` with `error="invalid_token"`. No fallback to query string or cookie for MCP endpoints.
2. In **Mode A**: validate the token against the upstream IdP — either by JWT signature verification against its JWKS, or by RFC 7662 introspection (cache positive results no longer than 60 seconds).
   - **Accept only access tokens.** The same keys usually sign ID tokens and session JWTs too, so signature + `iss` + `aud` does not prove you were handed an *access* token. Require the `typ: at+jwt` header (RFC 9068 §4), or, for an IdP that does not set it, a claim only its access tokens carry. See `references/pitfalls/mcp-token-audience.md`.
   - **Cache JWKS per issuer for ~5 minutes.** When a token names a `kid` the cached set lacks, refetch once — that is how a rotated key is picked up — but bound it: concurrent misses share one in-flight request, and an issuer is refetched at most every 30 s whatever the outcome, or anyone can send made-up `kid`s and make you fetch once per request. Time the fetch out (~5 s), and do not let a slow older response overwrite a newer key set. A `kid` missing from a set you fetched successfully is `401 invalid_token`. If the last fetch failed, answer `503`, including during the 30 s cooldown: the token was never judged, and a 401 would send every client back through authorization during an outage. You may keep verifying with the last good set for a short fixed window (better-auth: 10 minutes from its fetch); a key the issuer has withdrawn stays accepted for that long.
   - If you locate the JWKS by fetching the IdP's discovery document (`/.well-known/oauth-authorization-server` or `/.well-known/openid-configuration`), its `issuer` MUST be identical — simple string comparison, no normalization — to the issuer identifier you used to build the URL; reject the document outright on mismatch, before reading `jwks_uri` out of it (RFC 8414 §3.3). Whoever controls `jwks_uri` mints tokens this middleware will accept, so an unchecked discovery document is a full authentication bypass.
3. In **Mode B**: look the token up by its SHA-256, together with everything that can end it:
   ```sql
   SELECT t.user_id, t.client_id, t.scope, t.resource
   FROM oauth_access_token t
   JOIN oauth_client c             ON c.id = t.client_id
   JOIN oauth_authorization_code g ON g.id = t.authorization_code_id
   LEFT JOIN session s             ON s.id = t.session_id AND s.expires_at > now()
   WHERE t.token_hash = $1 AND t.expires_at > now() AND t.revoked_at IS NULL
     AND g.revoked_at IS NULL AND c.disabled_at IS NULL
     AND (NOT t.session_bound OR s.id IS NOT NULL);
   ```
   No row → `401`. The grant check covers a revocation whose token sweep has not finished; the client check makes `disabledAt` stop tokens already issued. Test `sessionBound`, never "does the row have a `sessionId`": a bound row that lost its id must fail, not skip the check. This is not session authentication (the endpoint still refuses cookies); the session is a liveness predicate on a credential minted from it. If sessions live in a KV store, do that lookup there.
4. **Audience check (mandatory):** the token's resource/audience MUST equal the MCP server's canonical `resource` URI from PRM. Reject otherwise — this prevents an access token issued for service X from being replayed against this MCP server. See `references/pitfalls/mcp-token-audience.md`.
5. Scope check: decide **implication, not membership**. If your scope model has any notion of a broader scope subsuming a narrower one (`admin` implies `read`, `files:write` implies `files:read`), resolve that hierarchy before deciding — a plain set-intersection 403s a token that is in fact sufficient, and MCP 2026-07-28 makes accounting for scope hierarchies a server **MUST**. Insufficient → `403` with an `insufficient_scope` challenge (see below). Derive the required scopes from the parsed body (`method`, `params.name`) — never from the `Mcp-Method` / `Mcp-Name` headers. A header-derived scope gate over a body-derived dispatch lets a read-scoped call execute a write tool; see the mirrored-header rule under **Implementation Rules**.
6. Attach the resolved user (and client, in Mode B) to the request context.

**WWW-Authenticate on 401** (RFC 9728 §5.1):

```
# no token sent (or an unsupported scheme): RFC 6750 §3.1 says the server SHOULD NOT send an error code
WWW-Authenticate: Bearer realm="mcp",
  resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource"

# a token was presented and rejected
WWW-Authenticate: Bearer realm="mcp",
  error="invalid_token",
  error_description="The access token is expired or invalid",
  resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource"
```

The `resource_metadata` parameter is on **every** 401: it is what lets MCP clients discover the authorization server without configuration, and omitting it breaks Claude Desktop, mcp-inspector, and every other compliant client. If the endpoint answers cross-origin requests, also send `Access-Control-Expose-Headers: WWW-Authenticate`, or browser clients cannot read any of this. See `references/pitfalls/mcp-www-authenticate.md`.

**WWW-Authenticate on 403** (RFC 6750 §3.1) — only for a *recoverable* scope gap:

```http
HTTP/1.1 403 Forbidden
WWW-Authenticate: Bearer error="insufficient_scope",
  scope="files:write files:delete",
  resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource",
  error_description="File write permission required for this operation"
```

`scope` MUST list **every** scope this operation needs and the token does not satisfy, derived from the failed check — not a static configured hint. Challenging incrementally (one missing scope, then the next on the retry) costs a full browser round trip per scope. Do **not** pad it with scopes the token already holds: since 2026-07-28 the server reports only what the current operation requires, and accumulation is the client's job — a client stepping up re-authorizes with the union of what it previously requested and what you challenged, and one that sends the challenged scopes alone silently drops the permissions it already had. `resource_metadata` belongs on the 403 for the same reason it belongs on the 401.

A `403` that re-authorizing **cannot** fix — this user is simply not allowed to call this tool — gets a bare `403` with **no** `WWW-Authenticate` at all. Attaching a challenge to a plain permission denial walks the client into a consent loop for scopes it already holds, which trains users to approve authorization prompts reflexively. See `references/pitfalls/mcp-www-authenticate.md`.

## Mode B Endpoints

### Client ID Metadata Documents (CIMD)

The path the spec wants you on, and the named migration target for DCR: the client publishes its own metadata at an `https://` URL and uses that URL as its `client_id`. Nothing is stored before the first authorization, which is exactly why it works for clients you have never met. Advertise it with `client_id_metadata_document_supported: true`.

AS-side rules (the client-side ones are the client's problem):

- Treat a `client_id` as a metadata document URL only when it uses the `https` scheme **and** carries a path component (`https://app.example.com/client.json`). A bare origin is not a CIMD `client_id`. This shape test only classifies an id you have never seen; once an `OAuthClient` row exists for it, the stored `registrationSource` decides and the shape is ignored (see **Provenance is stored, never inferred** below).
- Fetch the document, then check that the `client_id` **inside** it equals the requested `client_id` byte-for-byte. Reject on mismatch — this is the check that stops one domain publishing another's identity.
- MUST validate the body is JSON and contains `client_id`, `client_name`, `redirect_uris`. Everything else (`logo_uri`, `client_uri`, `grant_types`, `token_endpoint_auth_method`) is optional and gets the same validation you apply on DCR — scheme rules, no fragments, the `application_type` policy — with one deliberate difference: an **omitted** `token_endpoint_auth_method` in a metadata document means `none`, and any `client_secret_*` value is rejected (the CIMD draft forbids shared-secret methods — a document is public, so there is nobody to hand a secret to). The RFC 7591 `client_secret_basic` default below applies to DCR only. A document naming `private_key_jwt` is rejected as unsupported by this spec, never silently downgraded to `none`.
- MUST validate the authorization request's `redirect_uri` against the document's `redirect_uris`, exactly as for a registered client.
- Cache the document honouring its HTTP cache headers, clamped by your own floor and ceiling, and revalidate with `ETag` / `If-None-Match`. Never cache a document that failed validation.
- **Refresh replaces, it does not merge.** An optional field the document no longer lists goes back to its default. Operator-owned columns (`disabledAt`, `registrationSource`, any consent setting) are never in the refresh `UPDATE`, so a client you switched off cannot switch itself back on. Two first requests for one client race on the primary key: on conflict, re-read the row.
- **Outage policy (optional, known clients only).** On a timeout or connection error after the name resolved, or a 500/502/503/504, you may serve the stored row for a bounded time — at most 24 h since `metadataValidatedAt`. A DNS failure, a 4xx, a redirect, or an invalid document fails closed: that is how an owner withdraws a client.

**The fetch is an SSRF sink, and strangers trigger it.** You are taking a URL from an unauthenticated caller and making your server retrieve it — the classic route to your own metadata service or internal admin endpoints. Start from the `safeGet` helper in `skills/security-best-practice/rules/input-validation.md` (extend it to return the cache headers and accept a `304`):

- `https` only, no redirects followed, JSON content type, few-KB body cap, and one ~5 s deadline covering DNS, connect, headers *and* body.
- Resolve **all** addresses, refuse if any is non-public, and pin the connection to that list with a custom lookup/dialer. Do not rewrite the URL to an IP: TLS then checks the certificate against the IP and fails, and the port and query are easily lost.
- Run the URL-shape and allowlist checks first, so refused ids cost nothing. Then allow one in-flight fetch per `client_id`, cap concurrency globally and per origin (reject, do not queue), and back off ~60 s after a failure.
- Any loopback exemption for local development is an explicit flag defaulted off, never a silent carve-out that ships to production.

**A metadata document proves control of a domain, not control of the callback.** Any app on the user's machine can present the legitimate client's metadata URL as its `client_id`, bind a loopback port that the genuine document already lists (your own RFC 8252 rule below ignores the port), and catch the code — while your server fetches the genuine document and your consent screen shows the genuine `client_name` and logo. CIMD cannot detect this on its own, so:

- The consent screen **MUST** display the actual `redirect_uri` hostname, not just `client_name` / `logo_uri`.
- **SHOULD** show a distinct warning when every `redirect_uri` in the document is loopback-only.
- **MAY** apply a domain allowlist (or domain-age / reputation checks) on the `client_id` host if your server is not meant to be open to every client on the internet.

**Provenance is stored, never inferred.** Once DCR, operator/managed registration, and CIMD all write to `OAuthClient`, decide which channel owns a row by reading the stored `registrationSource` — never by pattern-matching the identifier. "The `client_id` starts with `https://`, therefore it is self-published" is an attacker-controllable predicate: an operator-registered first-party client whose id happens to be a URL would have its `redirect_uris`, scopes, and consent settings rewritten by whoever serves that URL. Every write path asserts the existing row's `registrationSource` equals its own channel and refuses on mismatch — put it in the `WHERE` clause of the update, not in an `if` before it — and legacy or administrative rows stay `NULL` until an operator classifies them.

### POST /oauth/register (RFC 7591 — Dynamic Client Registration)

**Status as of MCP 2026-07-28:** RFC 7591 DCR is **MAY**, and as of this revision it is formally **Deprecated**: it stays in the spec for backwards compatibility, new implementations SHOULD NOT adopt it, and it becomes eligible for removal in the first revision released on or after **2027-07-28**. The migration path the spec names is **Client ID Metadata Documents** (above). Until CIMD adoption is broad, scaffold DCR as the fallback so existing clients (Claude Desktop, mcp-inspector) keep working.

- Public endpoint, rate-limited (depends on **Rate Limiting** feature — gate at e.g. 10 registrations / hour / IP). Consider gating with an initial access token (RFC 7591 §3) once you're past the bootstrap phase.
- Request body (subset of RFC 7591):
  ```json
  {
    "client_name": "Claude Desktop",
    "redirect_uris": ["http://127.0.0.1:33418/callback", "com.example.desktop:/oauth"],
    "grant_types": ["authorization_code", "refresh_token"],
    "token_endpoint_auth_method": "none",
    "application_type": "native",
    "scope": "mcp:read mcp:write"
  }
  ```
- **Validation rules:**
  - `redirect_uris` MUST be present and non-empty. Reject any entry containing a fragment (`#…` — RFC 6749 §3.1.2 forbids fragments), any entry carrying userinfo credentials (`https://user:pass@rp.example.com/cb`), any host with a trailing dot (`localhost.`, `localhost..` — the DNS-root spelling of the same name, which slips past a string compare against `localhost`), any LAN IP or `http://0.0.0.0`, and any reserved or dangerous scheme (`javascript:`, `data:`, `vbscript:`, `file:`, `ftp:`, `mailto:`).
  - `application_type` is the **sole** driver of redirect policy. Reject any value that is not `web` or `native`. MCP 2026-07-28 makes sending it a client MUST, but the clients that still need DCR are largely desktop tools that predate it: older Claude Code releases register `http://127.0.0.1:<port>/callback` with no `application_type`, and a flat `web` default locks them out (better-auth #11798). So when it is **absent**, treat the client as `native` if *any* `redirect_uri` is `http://` on one of the three loopback literals or uses a private-use scheme; otherwise default to `web`. A `web` client can register neither, so this admits nothing the `native` rules would refuse — every URI is still checked against them. Inference picks a redirect policy and nothing else: a value the client sent is never overridden, and `token_endpoint_auth_method` keeps its own default.
    - `web`: `https://` on a non-loopback host, and nothing else. No `http://`, and no loopback — `https://localhost:3005/cb` is a `web` rejection.
    - `native`: either `https://` on a non-loopback host (RFC 8252 §7.2 claimed URI — ordinary for desktop and mobile apps, not an anomaly), or `http://` on loopback with any port (§7.3), or a private-use scheme that is a well-formed reverse-domain name with no authority component (`com.example.app:/oauth` — not `myapp:/oauth`, which has no dot, and not `com.example.app://host/oauth`, which has an authority).
  - **The loopback allowance is three literal authorities, and it is tested against the raw request string.** `localhost`, `127.0.0.1`, `[::1]` — not "whatever the URL parser calls loopback". A parser widens that set far past the RFC: `new URL("http://127.1/cb").hostname` is `127.0.0.1`, and so are `http://0x7f.0.0.1/cb` and `http://2130706433/cb`; `http://127.42.7.9:49152/cb` keeps a hostname that is still inside `127.0.0.0/8`; `http://tenant.localhost/cb` resolves to loopback per RFC 6761. `/oauth/authorize` later compares against the raw string the client registered, so that string is what registration has to validate — extract the authority with a raw-text match (`/^http:\/\/([^/?#]*)/`, then take everything after the last `@`), lowercase it, strip a trailing `:<port>` (the bracketed `[::1]:49152` form too), and compare what remains against the three literal hosts — the port is ignored per RFC 8252 §7.3, which is what lets a desktop client bind whatever port it got. It is the mirror image of an SSRF egress check, which tests the *resolved* address: there you are blocking loopback and must catch every spelling, here you are permitting it and must accept only three.
  - **Confidentiality comes from exactly one stored field:** a client is confidential iff `tokenEndpointAuthMethod !== "none"`. Derive every downstream decision from that single read — whether registration issues a `client_secret`, whether `/oauth/token` demands one. Never keep a parallel `public` boolean, and never infer it from `clientSecretHash IS NULL`. Two fields encoding one fact drift, and the permissive reading wins: a client registered `client_secret_basic` whose secret row is missing silently degrades into a public client that skips authentication entirely. Application type and authentication method are orthogonal axes — a `native` client may register `client_secret_basic`, a `web` client may register `none`; never let one field imply the other. When `token_endpoint_auth_method` is `none` (the common case for desktop MCP clients), issue no `client_secret`; PKCE alone authenticates. When it is **omitted**, the RFC 7591 §2 default is `client_secret_basic`: register a confidential client and issue a secret. Do not downgrade to `none` "because the registration was unauthenticated" — a client that then sends a secret is silently skipping authentication rather than failing (better-auth 1.7 fixed exactly this default). Clients that never read `token_endpoint_auth_method` back from the registration response and authenticate through the body now get `invalid_client`; that is the RFC-correct answer, not a bug to paper over. Reject any value outside `none` and `client_secret_basic` — the two this spec advertises in `token_endpoint_auth_methods_supported`; add `client_secret_post` only if you also advertise it and enforce it as its own channel below.
  - Reject unknown `grant_types`. Only `authorization_code` and `refresh_token` are allowed.
  - Server-issued columns are never read from the body. Build the row from an explicit allow-list of registerable metadata — never spread the request — and ignore any member naming a field the server owns: `client_id` (the `id` column), `client_secret`/`clientSecretHash`, `client_id_issued_at`/`createdAt`, `registrationSource`, `disabledAt`, and `createdByUserId`. RFC 7591 §3.2.1 makes those the authorization server's to issue; a self-registering client that can set `createdByUserId` plants its client in another user's account. If you later add an opaque "extra metadata" column, strip the reserved names from its contents too, in **both** spellings — the internal column name and the wire name — because your serializer maps between them and an attacker will send whichever one you forgot.
- Response (**201 Created** — RFC 7591 §3.2.1; not 200):
  ```json
  {
    "client_id": "...",
    "client_secret": "...optional, only if confidential...",
    "client_secret_expires_at": 0,
    "client_id_issued_at": 1716406200,
    "redirect_uris": [...],
    "grant_types": [...],
    "token_endpoint_auth_method": "client_secret_basic"
  }
  ```
  `client_secret_expires_at` is required whenever a secret is issued (`0` = never expires); a `none` client gets neither field. Echo back all registered metadata, defaulted values included.
- Rejections are `400` with `{"error":"invalid_redirect_uri"}` for a bad `redirect_uris` entry and `{"error":"invalid_client_metadata"}` for anything else (RFC 7591 §3.2.2).
- Persist `clientSecretHash = SHA256(client_secret)` — never the plaintext secret.

### GET /oauth/authorize

- Query params: `response_type=code`, `client_id`, `redirect_uri`, `scope`, `state`, `code_challenge`, `code_challenge_method=S256`, `resource` (the MCP server's canonical URI per RFC 8707).
- **Validation order — short-circuit on first failure, and do NOT redirect on errors that occur before `redirect_uri` is validated** (otherwise an attacker can use you as an open redirect):
  1. Look up `client_id` → 400 if unknown or if `disabledAt` is set.
  2. `redirect_uri` MUST match one of the client's registered URIs **byte-for-byte** (no normalization, no scheme coercion, no trailing-slash forgiveness) → 400 if not. The one exception is an `http://` URI on the three loopback literals, compared with the port removed from both sides (RFC 8252 §7.3 requires this for the two IP literals; `localhost` is included because real MCP clients register it, though §8.3 advises against it).
  3. From here on, errors redirect to the now-verified `redirect_uri` with `error=`, `state`, and `iss`: a *missing* `response_type` is `invalid_request` and an unsupported one (`token`, `id_token`, …) is `unsupported_response_type` — both *on the redirect*, not a bare 400, because the client is known and its callback is verified (RFC 6749 §4.1.2.1). `code_challenge_method` MUST be `S256` (`invalid_request` otherwise), and `code_challenge` MUST be present.
  4. `resource` MUST be present and equal the MCP server's canonical resource URI → `error=invalid_target`.
  5. `scope` MUST be a subset of the authorization server's `scopes_supported` and, if the client registered a scope, of that too (NULL means no per-client limit, not an empty set) → `error=invalid_scope`. If the request omits `scope`, use the registered one, else a documented minimal default (RFC 6749 §3.3).
  6. Reject the OIDC `request` and `request_uri` parameters explicitly — `error=request_not_supported` / `request_uri_not_supported` (OIDC Core §3.1.2.6) — rather than ignoring them. A client that sends a request object believes the parameters inside it are the signed, authoritative ones; an AS that silently reads the plain query parameters instead is honouring a request the client never made. If you also serve `/.well-known/openid-configuration`, advertise `request_parameter_supported: false` and `request_uri_parameter_supported: false` — the OIDC Discovery default for the latter is `true`.
- If the user is not signed in, redirect to the project's existing sign-in flow with a `?next=` back to `/oauth/authorize?…`. The MCP server reuses the user's session — this is the whole point of having auth scaffolded by this skill. An account with no proven primary identifier gets an error page: a grant is a durable credential, like a passkey. If its refresh tokens may outlive the session, approving also needs a recent sign-in (**Enrolling an authenticator needs a proven identifier and a recent sign-in** in `SKILL.md`): signing out the other browsers does not end a grant.
- Then store the validated request as an `OAuthConsentRequest` row and render the consent screen: client name, `redirect_uri` hostname, scopes, resource. The form carries only the row's random id and the choice. Skip the screen only for a first-party client an operator registered (`registrationSource = managed`) or a remembered consent that covers these scopes and this `resource`, and never when the redirect is loopback or a private-use scheme, where any app on the machine can pose as the client (RFC 8252 §8.6). A skipped screen goes straight to step 5 below, using the request just validated.

### POST /oauth/authorize/decision (the consent form)

**The decision is a second request: trust nothing it posts back except the choice.** Trusting `redirect_uri`, `scope`, or `client_id` from the form undoes everything the `GET` validated.

1. CSRF gate (next paragraph). The choice must be exactly `approve` or `deny`; anything else is a 400 that touches nothing.
2. Read the session from the store, then claim the row once: `DELETE FROM oauth_consent_request WHERE id = $1 AND user_id = $2 AND session_id = $3 AND expires_at > now() RETURNING *`. No row → your own error page.
3. **Re-run validation steps 1, 2, 4, and 5 on the claimed row**: the client may have been disabled, or its URI removed, while the page was open. Approved scopes must be a subset of the stored ones.
4. **Deny redirects too, so it gets the same check.** Send `error=access_denied` with `state` and `iss` to the re-validated `redirect_uri`. If steps 1–2 no longer pass, for either choice, render your own error page: a deny handler that redirects to an unchecked `redirect_uri` is an open redirect (better-auth #12385).
5. On approve, open a transaction, lock the user row (`FOR SHARE`), refuse an inactive account, and read the consenting session again (gone: your own error page). A password reset or ban that committed since step 2 has already revoked the user's codes and would miss the one inserted now. Then generate a 32-byte crypto-random `code` and insert an `OAuthAuthorizationCode` row from the claimed values: `codeHash = SHA256(code)` (never the code itself), the approved scopes, the consenting `sessionId`, and a short TTL (10 minutes is the OAuth 2.1 ceiling; 60 seconds is common in production and better). Commit, then answer `303 See Other` to `redirect_uri` with `code`, `state`, and `iss=https://mcp.example.com`. Set the status explicitly, on the deny redirect too: `NextResponse.redirect()` defaults to `307`, which makes the browser re-POST the consent form to the client's callback (RFC 9700 §4.12).

**This form's page URL carries `code_challenge` and `state`, and its approval is an HTML form navigation.** Those two facts fight each other: the query argues for `Referrer-Policy: no-referrer`, and `no-referrer` makes the browser send `Origin: null` on the form POST (Fetch nulls the Origin of a non-CORS non-`GET` request under that policy). A CSRF gate that compares `Origin` against an allow-list then 403s every approval — the flow dies at the last click, for every MCP client at once, and `fetch()`-based smoke tests never reproduce it. Accept `Sec-Fetch-Site: same-origin` at that gate, or serve the page `same-origin` policy instead (still no Referer cross-origin, Origin intact). See `skills/security-best-practice/rules/csrf-protection.md`. **The page's CSP has the same trap:** browsers apply `form-action` to the redirect that follows the POST as well, so the usual `form-action 'self'` blocks the hop to the client after Approve or Deny. Omit that one directive on this page and keep the rest.

### Client authentication (every `/oauth/token` grant, and `/oauth/revoke`)

- Load the client by `client_id`. Unknown, or `disabledAt` set → `invalid_client`. The `grant_type` must be in its registered `grantTypes` → `unauthorized_client`: a client registered only for `authorization_code` must not obtain tokens through any other grant.
- If the client is confidential (`tokenEndpointAuthMethod !== "none"` — that one field, not the presence of `clientSecretHash`), authenticate it **through the method it registered and no other**: `client_secret_basic` reads the `Authorization: Basic` header, and a secret arriving in the form body instead is `invalid_client`, not a second chance (if you also support `client_secret_post`, the same rule holds in reverse). Compare `SHA256(presented_secret)` to `clientSecretHash` with a constant-time comparison. A confidential client whose stored hash is missing is a broken row, not a public client: fail closed.
- Treat an empty credential value as omitted, and reject any request presenting more than one client-authentication method (a Basic header *and* a body `client_secret`, or a secret *and* a `client_assertion`) — RFC 6749 §2.3 forbids it, and accepting both lets the caller choose which credential you check.
- Status codes follow the method the client *used* (RFC 6749 §5.2): a failed Basic authentication is `401` with `WWW-Authenticate: Basic realm="oauth"` and the body `{"error":"invalid_client"}`; a failed body authentication is `400 invalid_client`. Basic credentials are form-urlencoded *before* base64 (RFC 6749 §2.3.1) — percent-decode both halves after decoding, and if a body `client_id` is also present it must equal the Basic username.

### POST /oauth/token — authorization code

Body (form-encoded): `grant_type=authorization_code`, `code`, `redirect_uri`, `client_id`, `code_verifier`, optional `resource`.

**The order is part of the contract: read, check, consume, issue.**

1. Authenticate the client (above).
2. Look the row up by `codeHash = SHA256(code)` **without consuming it**. No row → `invalid_grant`.
3. Check the request against the row: `clientId` and `redirectUri` equal; `BASE64URL(SHA256(code_verifier)) == codeChallenge`; `resource`, if repeated, equal (`invalid_target`); the DPoP proof if used. The only write allowed here is recording the proof's `jti`. A failure is `invalid_grant` unless noted, and it **leaves the code usable and revokes nothing**.
4. Open a transaction and lock the row (`SELECT … WHERE id = $1 FOR UPDATE`); decide the rest on the locked row. `revokedAt` set → `invalid_grant`. `consumedAt` set → a replay by a caller who has proved it is the client: revoke the grant (see **Revoking a grant**) and answer `invalid_grant`, even if the code has since expired, because its tokens may not have.
5. `expiresAt` must be in the future and the consenting session still alive → otherwise `invalid_grant`.
6. Consume: `UPDATE … SET consumed_at = now() WHERE id = $1 AND consumed_at IS NULL AND revoked_at IS NULL`, exactly one row. Zero rows → re-read and go to step 4.
7. Insert the tokens **in the same transaction**, then commit.

Consume first instead, and anyone who saw the code but lacks the `code_verifier` (the leak PKCE exists for) can burn it with one bad request and turn the real client's exchange into a "replay" (better-auth #12499). Revoke on an unproven replay, and a leaked, already-spent code plus a public `client_id` is an unauthenticated logout button (OAuth 2.1 §7.5.3; better-auth 1.8 beta).

- Issue an `OAuthAccessToken` (15–60 min TTL: short enough that expiry does most of the revoking) and, if `refresh_token` is in the client's `grantTypes`, an `OAuthRefreshToken` (30–90 days). Both store SHA-256 hashes — never the plaintext.
- Stamp `userId`, `clientId`, `scope`, `resource`, `sessionId`, and **`authorizationCodeId`** (the code row's `id`, never the code itself) from the code row onto both, and set `sessionBound` per **Session binding**.
- Response:
  ```json
  {
    "access_token": "...",
    "token_type": "Bearer",
    "expires_in": 3600,
    "refresh_token": "...",
    "scope": "mcp:read mcp:write"
  }
  ```

### POST /oauth/token — refresh

Body: `grant_type=refresh_token`, `refresh_token`, `client_id`, optional `scope`, optional `resource`. Same order: a caller who cannot prove possession gets an error, never a family revocation.

1. Authenticate the client — a stolen refresh token alone must not be enough to act as a confidential client.
2. Look the row up by `tokenHash` without consuming it. No row, or a `clientId` other than the authenticated client → `invalid_grant`. Not `invalid_client`: client authentication succeeded, so it is the presented grant that is invalid.
3. `scope`, if sent, must be a subset of the original (`invalid_scope`); `resource`, if sent, must equal the original (`invalid_target`) — no audience change on refresh. If the token is DPoP-bound, verify the proof and its key now (better-auth #13091 moved this ahead of reuse detection).
4. `sessionBound` and the session is gone or expired → `invalid_grant`, **without** revoking the family: sign-out is not theft.
5. Open a transaction, lock the **code row** named by `authorizationCodeId` (`FOR UPDATE`), then re-read the refresh row. `revokedAt` set on either → `invalid_grant`: revocation outranks rotation state.
6. `consumedAt` set → reuse. Revoke the grant and answer `invalid_grant` — or, inside the optional window below, replay the response.
7. `expiresAt` past → `invalid_grant`.
8. **Rotate**: `UPDATE … SET consumed_at = now() WHERE id = $1 AND consumed_at IS NULL AND revoked_at IS NULL` (exactly one row; zero → step 5), insert the new pair, set `replacedById`, commit. The new pair copies `authorizationCodeId` (the family key — rotation never restarts it) and `resource`; the new refresh token also copies `sessionBound`. Copy `sessionId` only while that session is alive (see **Session binding**).

**Optional reuse window for racing native clients.** Strict rotation is the default, and the right one. But desktop MCP clients are the population that hits the honest-retry case: two processes (or one client that lost the response to a network blip) present the same old refresh token seconds apart, and strict handling revokes the family and sends the user back through consent. If that is your traffic, implement the *replay-the-response* variant, not a relaxation: at rotation, store on the consumed row (two extra nullable columns) the token response you returned, encrypted, and a fingerprint of the request.

- A second presentation within a short window (better-auth's MCP plugin defaults to 30 s; keep it under a minute) **from the same client, for the same scopes and `resource`, and — if tokens are sender-constrained — the same DPoP key** gets that identical cached response back with `expires_in` recomputed. Never mint a second pair.
- Replay only when the replacement is itself still unconsumed and unrevoked. That failing, or a mismatched retry inside the window, is `invalid_grant` *without* revoking the family; a presentation after the window is reuse and revokes it.
- Delete the cached response the moment the window closes (a sweep, or on next touch) — do not keep encrypted plaintext tokens for the weeks-long life of the row.
- Be honest about the cost: inside the window a thief holding the old token, presenting the same `client_id`/scopes/`resource` (trivial for a public client), receives the live pair and no family revocation fires — strict rotation would have burned both. Sender-constraining the fingerprint (DPoP, below) is what closes that blind spot.

### Revoking a grant

One function, used by code replay, refresh reuse, `/oauth/revoke` on a refresh token, and disconnecting an app. In one transaction, the code row first:

```sql
UPDATE oauth_authorization_code SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL;
UPDATE oauth_refresh_token SET revoked_at = now() WHERE authorization_code_id = $1 AND revoked_at IS NULL;
UPDATE oauth_access_token  SET revoked_at = now() WHERE authorization_code_id = $1 AND revoked_at IS NULL;
```

- **Issue and revoke take the same lock.** The first statement blocks on the row a concurrent exchange or rotation holds, so the sweep then sees the tokens that request inserted; a request arriving later finds `revokedAt` set. The two token updates alone cannot reach tokens a concurrent request has not inserted yet, and those would outlive the revocation (better-auth 1.8 beta, #12581).
- **Commit, then return the error.** On the replay and reuse paths, throwing `invalid_grant` inside the transaction rolls the revocation back.
- Soft-revoke, never `DELETE` — the family rows are the theft-signal trail.
- No row locks in your store? Revocation commits `revokedAt` first and sweeps after. Issuance inserts, then re-reads `revokedAt` from the primary (not a replica); if it is set, it revokes what it just inserted and returns `invalid_grant`.

**Disconnecting an app is a grant revocation, not a row delete.** A session-only "connected apps" route runs the same three updates with `WHERE user_id = $1 AND client_id = $2`, *including codes not yet redeemed*. Otherwise a code approved just before the click still turns into tokens, and a refresh token keeps renewing itself for as long as the client uses it (better-auth 1.8 beta, #12737 and #12736). If you remember consent to skip the screen, delete that record in the same transaction, and re-check at code redemption that it still covers the code's scopes and `resource`. If the transaction fails, report failure; do not show "disconnected".

### POST /oauth/revoke (RFC 7009)

- Body: `token`, optional `token_type_hint` (`access_token` or `refresh_token`), `client_id`. Authenticate the client as above (there is no `grant_type` to check). A token issued to a different client is never revoked.
- Look up by SHA-256 hash. A refresh token revokes its whole grant (above) — RFC 7009 §2.1's "all access tokens based on the same authorization grant", and the grant's other refresh tokens with them. An access token revokes only itself.
- Return 200 even if the token was unknown — per RFC 7009, to avoid leaking which tokens exist. A store error is a 5xx, never a 200: the client would discard a token that still works.
- If you chose JWT access tokens (see **JWT vs opaque tokens** below), this spec assumes no `jti` denylist, so a JWT that still verifies against your own keys cannot be revoked server-side and there is no row to flag. Answer `400 unsupported_token_type` (RFC 7009 §2.2.1) rather than a `200` that pretends something happened, so the client learns nothing was revoked and revokes the refresh token instead; an expired or foreign JWT is just an unknown token and gets the usual 200 no-op. (If you do run a `jti` denylist, insert and return 200 — and accept that the middleware now hits the store on every request, which was the reason not to choose JWTs.) Refresh tokens and opaque access tokens revoke normally.

## Implementation Rules

- **Write all OAuth code by hand.** Do not use `oauth4webapi`, `node-oauth2-server`, `oidc-provider`, `Authlib`, etc. — the same hand-rolled philosophy as the rest of this skill. The flow is small enough to read in one sitting.
- **Tokens are hashed at rest.** Store `SHA256(token)` only. The plaintext goes back to the client once. Same rule as API keys. The one bounded exception is the optional refresh replay window: an *encrypted* copy of a token response, deleted when the window closes.
- **Token-endpoint status codes: `400` unless client authentication itself failed.** RFC 6749 §5.2 reserves `401` for `invalid_client` when the client tried to authenticate via the `Authorization` header (and that response carries its own `WWW-Authenticate`). Every other `/oauth/token` failure is `400` with the appropriate `error` code, and a replayed code is `invalid_grant`, never `invalid_client`. A `401` on a grant failure tells a compliant client to retry *client authentication* instead of restarting the authorization flow, so the user loops instead of recovering.
- **Session binding.** By default, access tokens die with the session that authorized them. The check is `sessionBound && !liveSession(sessionId)` → reject, made at *use* time by the bearer middleware and the refresh grant. The sign-out path should also set `revokedAt` on that session's bound tokens (`WHERE session_id = $1 AND session_bound`), in the transaction that deletes the session and before that delete, refresh tokens first: a password reset takes tokens and then sessions, and in the other order the two deadlock. But that write is the part that gets skipped (a missed hook, a queued background job, a cache-backed session store); the lookup cannot be. Without it, sign-out looks like it worked while the integration's token keeps being served until its own TTL.
- **Refresh tokens: decide explicitly whether they outlive the session.** OIDC Back-Channel Logout §2.7 draws the line at consent: refresh tokens the user did not grant as offline access are revoked when the session ends; ones they did are preserved. Pick one and write it down:
  - *Bound* (`sessionBound = true` on both tokens): the tighter posture and the default for a first-party MCP server, but the MCP client must re-authorize every time the user signs out of the web app — a real cost for a desktop agent.
  - *Outliving* (`sessionBound = false` on the refresh token): **its access tokens must outlive the session too.** While the session lives, access tokens may still be bound to it. Once it has ended, issue the new access token with `sessionBound = false` and no `sessionId` on either token. Copy the dead id forward as bound, and `/oauth/token` keeps returning 200 for tokens the bearer middleware always rejects (better-auth #12723).
- **A new password revokes every grant, whatever you decided about sign-out.** `revokeAccess` (**What a new password ends** in `SKILL.md`: password reset, password change, ban and credential strip) runs the three updates from **Revoking a grant** with `WHERE user_id = $1`: authorization codes first (unredeemed ones included), then refresh tokens, then access tokens. A grant made during a compromise may not be attached to any session that is deleted, and the user may have no live session at all (better-auth 1.8 beta, #12738).
- **Clients need a kill switch.** Anyone can register or self-publish a client here, so setting `disabledAt` must stop the tokens it already holds, not just new sign-ins — hence the check in the bearer query as well as at `/oauth/authorize` and `/oauth/token`.
- **Repeated form parameters are rejected.** On `POST /oauth/token` and `POST /oauth/revoke`, `client_id`, `client_secret`, `code`, `code_verifier`, `refresh_token`, `token`, and `grant_type` are single-valued — a repeat is `400 invalid_request`. RFC 8707 `resource` is the one field here that MAY repeat. Mechanism and parser caveats: `skills/security-best-practice/rules/input-validation.md`.
- **Never log or echo tokens, codes, or `code_verifier`.** Tokens go in logs in only one form: their SHA-256 prefix for correlation.
- **Credential-bearing responses are `no-store`.** `/oauth/token` and `/oauth/register` MUST send `Cache-Control: no-store` and `Pragma: no-cache` — RFC 6749 §5.1 requires it for any response carrying tokens, credentials, or other sensitive information, which covers the freshly minted `client_secret` too — on the `invalid_grant` / `invalid_client` error responses as well as on success. Give `/oauth/revoke` and any introspection, userinfo, or device-authorization endpoint you add the same header (a device flow also needs the approval-page rules in `references/pitfalls/nullable-owner-gate.md`). Attach the headers where the route is declared, not at each `return`, and assert them in a test: a framework's dispatch or serialization layer will silently swallow a status code and headers set at the call site, which is how a freshly minted `client_secret` ends up in a corporate proxy's cache. The two `.well-known` documents are the only cacheable responses here (`max-age=3600`, above).
- **The MCP endpoint never accepts session cookies.** The spec is explicit: bearer header only, which also keeps CSRF surface off the MCP transport. The OAuth UI endpoints (`/oauth/authorize`, the consent form, the sign-in page) do use the project's session cookie. That's fine; they're not the MCP transport.
- **Origin header validation on the MCP transport.** For Streamable HTTP, reject requests whose `Origin` header is not in an allowlist — defends against DNS rebinding attacks from a victim's browser. Same rule as any localhost-bound dev server.
- **Mirrored headers are a routing hint, never an authorization input.** Protocol revision `2026-07-28` requires clients to mirror body fields into HTTP headers — `Mcp-Method` ← `method`, `Mcp-Name` ← `params.name`/`params.uri`, `Mcp-Param-{Name}` ← tool arguments annotated `x-mcp-header`, `MCP-Protocol-Version` ← `_meta."io.modelcontextprotocol/protocolVersion"` — so gateways can route, rate-limit, and observe without parsing the body. The body stays the source of truth: any component that processes the body **MUST** compare every mirrored header to its body value and reject a mismatch with `400` plus JSON-RPC error `-32020` (`HeaderMismatch`). Decode `=?base64?…?=` sentinel values before comparing (the markers are lowercase and case-sensitive), and compare integers numerically (`42` == `42.0`). A gateway that enforces policy on these headers must also check that `MCP-Protocol-Version` names a revision that mandates this validation — if it is absent or older, nothing downstream is comparing, so reject rather than trust the header. This is the request-smuggling / JWT-header-vs-payload defect class: two parsers, two answers, one authorization check.
- **HTTPS on every AS endpoint, no exceptions.** The MCP spec requires all authorization-server endpoints to be served over HTTPS, and redirect URIs to be HTTPS or loopback (the private-use schemes accepted for `native` clients above are RFC 8252's addition, for clients that need them). Plaintext HTTP for `/oauth/authorize`, `/oauth/token`, `/oauth/register`, or the discovery documents is non-compliant.
- **Token passthrough is forbidden, not discouraged.** Per the MCP spec: MCP servers **MUST NOT** accept tokens that weren't explicitly issued for them, and **MUST NOT** forward their incoming bearer to upstream APIs. If your MCP tool calls another service, mint a new credential for that service (or use the user's separately-stored credentials). See `references/pitfalls/mcp-token-passthrough.md`.

## Dependencies on Other Features

- **Rate Limiting** (`references/features/rate-limiting.md`) — strongly recommended on `/oauth/register`, `/oauth/authorize` (an unknown CIMD `client_id` makes your server fetch a URL), and `/oauth/token` (count failures: a wrong verifier no longer burns the code). Public DCR endpoints are a favorite spam target.
- **KV Cache** (`references/features/kv-cache.md`) — handy for caching upstream JWKS (Mode A) and CIMD documents.
- The core User **and Session** tables from the base scaffold. The OAuth UI reuses the project's session (cookie) to identify the consenting user; the bearer middleware reads the session row to decide whether a bound token is still alive.

## Best Practices (Industry Consensus)

- **OAuth 2.1, not 2.0.** OAuth 2.1 (draft) consolidates the security errata: PKCE everywhere, no implicit grant, no password grant, exact redirect URI matching, refresh token rotation. The MCP authorization spec explicitly profiles OAuth 2.1.
- **Protected Resource Metadata (RFC 9728) is what lets MCP clients self-configure.** The 401 → `resource_metadata` URL → discover `authorization_servers` → fetch ASM/OIDC → register (or use CIMD) → authorize → exchange code → call MCP. Every link in that chain has to be there for Claude Desktop or mcp-inspector to connect with zero manual config.
- **Client registration: pre-registered first, then CIMD, then DCR.** The current MCP spec ranks them in that order. CIMD has been the `SHOULD` since 2025-11-25; DCR is `MAY` and deprecated (dates above). Build CIMD as the path you intend to keep, scaffold DCR only for clients that still need it, and gate it behind a registration token.
- **`iss` in authorization responses (RFC 9207).** Emission is still SHOULD (a future revision is expected to make it MUST), but as of the 2026-07-28 spec clients **MUST** validate `iss` before redeeming the code. Emit it on every authorization redirect, errors and denials included. Cost: 30 seconds. Benefit: mix-up attack defense — and a callback that compliant clients will still accept.
- **Public clients (PKCE-only) are the norm.** Desktop and CLI MCP clients can't keep a secret. Don't pretend otherwise — let them register as `token_endpoint_auth_method=none` and rely on PKCE, which is why PKCE has no opt-out here for any client.
- **JWT vs opaque tokens.** Opaque tokens (this spec) trade slightly more DB load at the resource for instant revocation and no JWKS infrastructure. JWTs would let the MCP server validate without a DB hit but require JWKS rotation and give up instant revocation (a `jti` denylist buys it back at the price of the DB hit you were avoiding). For a self-hosted single-deployment MCP server, opaque is the right default. If you do choose JWT: set `typ: at+jwt` (RFC 9068 §2.1) **and require it in the verifier** — deploy the issuer first, since tokens issued before the change fail until they expire; embed `aud` matching the canonical resource URI and verify it on every request; keep the TTL short and put the session id in `sid` on session-bound tokens (omit it on unbound ones) for the same liveness lookup — with no `jti` denylist, that check plus the TTL *is* revocation, which is why `/oauth/revoke` answers `unsupported_token_type` for a live JWT, and why `disabledAt` and a grant's `revokedAt` reach a JWT only at its next refresh unless the middleware looks them up too; emit `jti`; and treat the protocol claim names as **server-owned** — `iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti` (RFC 7519), `client_id`, `scope`, `auth_time`, `acr`, `amr` (RFC 9068 §2.2), `cnf` (RFC 7800 / RFC 9449), `sid` (OIDC), and for ID tokens also `nonce`, `at_hash`, `c_hash`, `azp`. Any hook that lets application code add claims strips those names (log it) instead of letting a "custom claim" override the audience or expiry the server just computed; namespaced custom claims (`https://example.com/org`) are the escape hatch.
- **Sender-constrained tokens (DPoP, RFC 9449) — optional hardening.** Everything above issues *bearer* tokens: whoever holds one can use it. DPoP binds the token to a key the client holds, so a token copied out of a desktop client's storage or a proxy log is useless without the private key. The MCP 2026-07-28 spec does not mention DPoP and still mandates that clients send `Authorization: Bearer` — a DPoP profile for MCP (SEP-1932) is proposed but unmerged — while better-auth 1.7's MCP package accepts DPoP-bound tokens; so treat it as a **per-client opt-in**, never a resource-wide requirement: bind a token only when the token request itself carries a `DPoP` proof header (RFC 9449 §5) or the client registered `dpop_bound_access_tokens: true`, and do not set `dpop_bound_access_tokens_required` on the PRM, which would lock out every compliant MCP client. If you implement it, the resource-server checks are all-or-nothing: (1) the request carries `Authorization: DPoP <token>` and exactly **one** `DPoP` header holding a JWT with `typ: dpop+jwt`, an asymmetric `alg` from the `dpop_signing_alg_values_supported` you advertise in **both** the AS metadata (RFC 9449 §5.1) and the PRM (RFC 9728 §2) — never `none`, never HMAC — and the public key in the `jwk` header, which must carry no private material; (2) its signature verifies with that key; (3) `htm` equals the request method and `htu` equals the request URL *without* query or fragment — your configured public origin plus the request path (RFC 3986-normalized before comparison), not the URL a proxy handed you (`references/pitfalls/oauth-redirect-request-url.md`); (4) `iat` is within a short window (~5 min) and `jti` has not been seen before — the replay store must be **shared** across instances (database-backed; an in-memory set is single-instance only), and if you cannot provide one, reject DPoP requests rather than skipping the check (a server-issued `nonce` is the RFC's optional alternative to a wide `iat` window; relying on `iat` + `jti` is fine); (5) `ath` equals the base64url SHA-256 of the presented access token; (6) the token's confirmation — `cnf.jkt` in a JWT, or the stored thumbprint on an opaque row — equals the RFC 7638 SHA-256 JWK thumbprint of the proof's `jwk` (not a hash of the serialized JSON). A bad proof is `401 invalid_dpop_proof`; a bound token presented as plain `Bearer`, or a thumbprint mismatch, is `401 invalid_token`; the `WWW-Authenticate` challenge on 401 names `DPoP algs="…"` alongside `Bearer`. On the AS side, the token endpoint validates the same proof shape (no `ath`) **before** it consumes a code or runs refresh-reuse detection, answers a bad proof with `400 invalid_dpop_proof`, stamps the thumbprint onto the access token, refresh token and family, and returns `token_type: DPoP` (not `Bearer`) — the client picks its scheme from that field. Refresh rotation then demands a proof from the same key: RFC 9449 makes that a MUST for public clients only, and this spec (like upstream) binds confidential clients' refresh tokens too, at the cost of a re-authorization on key rotation. Do not build DPoP halfway — an `htu` check that trusts `request.url` behind a TLS terminator, or a `jti` cache per instance, are exactly the two deployment caveats better-auth's own upgrade guide calls out.
