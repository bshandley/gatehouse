import { describe, test, expect } from "bun:test";
import { checkLoginToken } from "../src/ui/login-token.js";

type Call = { url: string; authorization: string | undefined };

function fakeFetch(status: number, body: unknown = {}, calls: Call[] = []) {
  return async (url: string, init?: { headers?: Record<string, string> }) => {
    calls.push({ url, authorization: init?.headers?.Authorization });
    return new Response(typeof body === "string" ? body : JSON.stringify(body), { status });
  };
}

describe("checkLoginToken", () => {
  test("sends the token it was given, not one from page state", async () => {
    const calls: Call[] = [];
    await checkLoginToken("pasted-token", fakeFetch(200, { entries: [] }, calls));
    expect(calls).toEqual([{ url: "/v1/audit?limit=1", authorization: "Bearer pasted-token" }]);
  });

  test("200 signs in", async () => {
    expect(await checkLoginToken("t", fakeFetch(200, { entries: [] }))).toEqual({ ok: true });
  });

  test("401 is an invalid token", async () => {
    expect(await checkLoginToken("t", fakeFetch(401, { error: "Invalid or expired token" }))).toEqual({
      ok: false,
      error: "Invalid token",
    });
  });

  test("403 does not sign in and passes on the server's reason", async () => {
    expect(await checkLoginToken("t", fakeFetch(403, { error: "AppRole is suspended" }))).toEqual({
      ok: false,
      error: "AppRole is suspended",
    });
  });

  test("a 5xx does not sign in, with or without a JSON body", async () => {
    expect(await checkLoginToken("t", fakeFetch(503, "<html>Bad Gateway</html>"))).toEqual({
      ok: false,
      error: "Server answered 503",
    });
    expect(await checkLoginToken("t", fakeFetch(500, { error: "" }))).toEqual({
      ok: false,
      error: "Server answered 500",
    });
  });

  test("a failed request is unreachable", async () => {
    const down = async () => {
      throw new TypeError("fetch failed");
    };
    expect(await checkLoginToken("t", down)).toEqual({ ok: false, error: "Server unreachable" });
  });
});
