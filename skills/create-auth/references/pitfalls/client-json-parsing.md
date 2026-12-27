# Pitfall: Client-side session check must handle non-JSON responses, and sign out only on a 401

The `AuthProvider`'s session refresh should parse the response body defensively — read as text first, then try `JSON.parse` — so that a server error returning non-JSON text doesn't crash the entire app on page load.

Failing to parse is not being signed out, either. Only a `401` says the session is dead. A 5xx, a proxy's HTML error page or a network failure says nothing about it, and clearing the token there signs everybody out during an outage while their sessions stay live on the server.

```typescript
// BAD — crashes if server returns non-JSON (e.g. raw error string)
const res = await fetch("/api/auth/session", { headers });
if (res.ok) {
  const data = await res.json(); // throws on non-JSON
  setUser(data.user);
}

// GOOD — safe parsing; only a 401 drops the token
const res = await fetch("/api/auth/session", { headers }).catch(() => null);
if (res?.status === 401) {
  clearToken();
  setUser(null);
} else if (res?.ok) {
  try {
    setUser(JSON.parse(await res.text()).user);
  } catch {
    setError("Could not load your session"); // keep the token and let the user retry
  }
} else {
  setError("Could not load your session");
}
```

The same applies to the other calls: sign-out clears local state only when `res.ok` (on a 5xx the session is still live, so keep the token and offer a retry), and sign-up returns `{ status: "check_email" }` with no user or token, so the form shows "check your inbox" instead of reading `data.token`.
