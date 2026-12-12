// Token sign-in check for the login screen. Served at /ui/login-token.js.
// No DOM, no globals. Imported by bun test and by index.html.

/**
 * Ask the server whether it accepts `token`, before the page stores it.
 * Returns { ok: true }, or { ok: false, error } with the text to show.
 *
 * Only a 2xx signs in. 401 is a bad token. 403 is a token the server knows
 * and refuses (suspended AppRole, source IP not permitted): its reason is
 * passed on. Anything else did not verify the token, so it is an error too.
 *
 * The token is passed in, never read from page state: the login screen runs
 * before the page has a token of its own.
 */
export async function checkLoginToken(token, fetchImpl = fetch) {
  let res;
  try {
    res = await fetchImpl("/v1/audit?limit=1", { headers: { Authorization: `Bearer ${token}` } });
  } catch {
    return { ok: false, error: "Server unreachable" };
  }
  if (res.ok) return { ok: true };
  if (res.status === 401) return { ok: false, error: "Invalid token" };
  const data = await res.json().catch(() => null);
  const reason = data && typeof data.error === "string" && data.error ? data.error : `Server answered ${res.status}`;
  return { ok: false, error: reason };
}

if (typeof window !== "undefined") {
  window.LoginToken = { checkLoginToken };
}
