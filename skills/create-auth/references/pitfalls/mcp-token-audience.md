# Pitfall: MCP bearer tokens MUST be audience-bound

Every access token presented to the MCP server has to carry — and the server has to verify — the canonical resource URI of *this* MCP server (RFC 8707 Resource Indicators). Skipping this check is the confused-deputy bug the MCP authorization spec is specifically written to prevent. The spec wording is unambiguous: MCP servers **MUST NOT** accept tokens that were not explicitly issued for them.

## The drift pattern (seen in production)

The most common version of this bug isn't "no resource handling at all." It's **half** the work done: the schema grows a `resource` column on the access token, the `/oauth/token` endpoint stamps it correctly from the authorization code, but the bearer middleware on the MCP route never reads it back. Issuance is audience-bound; validation is not. Tokens issued for `https://example.com/api/something-else` are happily accepted at `/api/mcp`.

When you add the `resource` column, grep for every place that reads it. If the bearer middleware is not in the results, the column is decoration and the audit log will tell a misleading story.

## The attack

Say `auth.example.com` is your OAuth authorization server and it issues tokens for three resources: `https://mcp.example.com`, `https://api.example.com`, and `https://files.example.com`. A malicious app obtains a user's access token for `api.example.com` through legitimate means (the user installed it). Without an audience check, the attacker can replay that same token against `mcp.example.com` and get full MCP tool access — even though the user never granted MCP scopes to the attacker.

The fix is to bind each token to a specific resource at issue time, and have every resource server verify the binding on every request.

## The rule

The token's `resource` (Mode B, opaque) or `aud` claim (Mode A, JWT) MUST exactly equal the MCP server's canonical resource URI — the same value advertised in `/.well-known/oauth-protected-resource`. No prefix matching, no host-only matching.

```typescript
// BAD — accepts any token signed by our IdP
const { claims } = await verifyJwt(token, jwks);
if (!claims.sub) return 401;
// proceeds to serve MCP requests with attacker's API token

// GOOD — an ACCESS token, from OUR issuer, for THIS MCP server
// verifyJwt: signature with a pinned algorithm list, `iss` equal, `exp` present and in the future
const { header, claims } = await verifyJwt(token, jwks, { issuer: ISSUER, algorithms: ["RS256"] });
const typ = String(header.typ ?? "").toLowerCase().replace(/^application\//, "");
if (typ !== "at+jwt") return 401; // <-- not an ID token, not a session JWT
if (!claims.sub || typeof claims.client_id !== "string" || !claims.client_id) return 401;
const expectedResource = "https://mcp.example.com"; // matches PRM "resource"
const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
if (!aud.includes(expectedResource)) return 401;
```

**Right issuer, right audience, wrong kind of token.** One JWKS usually signs session JWTs, ID tokens, and access tokens alike, so signature + `iss` + `aud` does not prove you were handed an *access* token; better-auth's MCP verifier accepted session JWTs until 1.7.12 (#11934). Require `typ` to be `at+jwt` or `application/at+jwt`, compared case-insensitively (RFC 9068 §4), and reject everything else. If an external IdP does not set that `typ`, require a claim that only its access tokens carry (`client_id` or `azp` — but check first: many IdPs put `azp` in ID tokens too) and write down which one. When you issue the JWTs yourself, deploy the issuer change before the verifier, since older tokens fail until they expire. Test it: present a valid ID token and a valid session JWT to `/mcp`; both must be 401.

For opaque tokens (Mode B):

```typescript
// joins the grant, client, and session too: see step 3 of the bearer middleware in features/mcp-server.md
const row = await findLiveAccessToken(sha256(token));
if (!row) return 401; // unknown, expired, revoked, client disabled, or its session ended
if (row.resource !== CANONICAL_RESOURCE) return 401; // <-- the audience check
```

## At issue time

The authorize endpoint MUST require a `resource` parameter and the token endpoint MUST stamp that exact value onto the access token (and refresh token). Refresh MUST NOT allow changing `resource`. If a client wants a token for a different resource, it does a new authorize flow.

```typescript
// In POST /oauth/token (authorization_code grant), in the transaction that consumed the code
const accessToken = await tx.oauthAccessToken.create({
  data: {
    id: crypto.randomUUID(),
    tokenHash: sha256(plaintext),
    userId: code.userId,
    clientId: code.clientId,
    authorizationCodeId: code.id,
    sessionId: code.sessionId,
    sessionBound: true,
    scope: code.scope,
    resource: code.resource, // <-- stamped from authorize, NOT from token request
    expiresAt: addMinutes(new Date(), 60),
  },
});
```

If the authorize request didn't include `resource`, reject it with `error=invalid_target` (RFC 8707 §2) — do not default to "all resources" or to the issuer URL.
