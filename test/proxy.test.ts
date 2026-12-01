import { describe, test, expect, beforeEach, afterEach, mock } from "bun:test";
import { Database } from "bun:sqlite";
import { Hono } from "hono";
import { initDB } from "../src/db/init";
import { SecretsEngine } from "../src/secrets/engine";
import { PolicyEngine } from "../src/policy/engine";
import { AuditLog } from "../src/audit/logger";
import { proxyRouter } from "../src/api/proxy";
import { mkdtempSync, rmSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { defaultAnyHost } from "./helpers/anyHost";

describe("Proxy Router", () => {
  let db: Database;
  let secrets: SecretsEngine;
  let policies: PolicyEngine;
  let audit: AuditLog;
  let app: Hono;
  let dir: string;
  let configDir: string;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "gatehouse-proxy-test-"));
    configDir = join(dir, "config", "policies");
    mkdirSync(configDir, { recursive: true });

    db = initDB(dir);
    secrets = defaultAnyHost(new SecretsEngine(db, Buffer.from("a".repeat(64), "hex")));
    policies = new PolicyEngine(join(dir, "config"), db);
    audit = new AuditLog(db);

    // Create a test policy with proxy capability
    policies.savePolicy("proxy-agent", [
      { paths: ["api-keys/*"], capabilities: ["proxy"] },
      { paths: ["db/*"], capabilities: ["read"] }, // read but NOT proxy
    ]);

    // Seed some secrets
    secrets.put("api-keys/example", "sk-test-openai-key-123");
    secrets.put("api-keys/example2", "sk-ant-test-key-456");
    secrets.put("db/example", "postgres://user:pass@localhost:5432/db");

    // Set up metadata with domain allowlist
    secrets.put("api-keys/example", "sk-test-openai-key-123", {
      allowed_domains: "api.openai.com,openai.com",
    });

    app = new Hono();

    // Simulate auth middleware
    app.use("*", async (c, next) => {
      c.set("requestId", "test-req-id");
      c.set("sourceIp", "127.0.0.1");
      // Default to proxy-agent policy; tests can override via header
      const policyHeader = c.req.header("X-Test-Policies");
      const policies = policyHeader
        ? JSON.parse(policyHeader)
        : ["proxy-agent"];
      c.set("auth", {
        identity: "test-agent",
        policies,
      });
      await next();
    });

    app.route("/v1/proxy", proxyRouter(secrets, policies, audit, undefined, db));
  });

  afterEach(() => {
    db.close();
    rmSync(dir, { recursive: true, force: true });
  });

  // Validation tests

  test("rejects missing url", async () => {
    const res = await app.request("/v1/proxy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ method: "GET" }),
    });
    expect(res.status).toBe(400);
    const body = await res.json();
    expect(body.error).toContain("url is required");
  });

  test("rejects missing method", async () => {
    const res = await app.request("/v1/proxy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: "https://example.com" }),
    });
    expect(res.status).toBe(400);
    const body = await res.json();
    expect(body.error).toContain("method is required");
  });

  test("rejects unsupported method", async () => {
    const res = await app.request("/v1/proxy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: "https://example.com/{{secret:api-keys/example}}",
        method: "CONNECT",
      }),
    });
    expect(res.status).toBe(400);
    const body = await res.json();
    expect(body.error).toContain("Unsupported method");
  });

  test("rejects request with no secret references", async () => {
    const res = await app.request("/v1/proxy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: "https://example.com/api",
        method: "GET",
      }),
    });
    expect(res.status).toBe(400);
    const body = await res.json();
    expect(body.error).toContain("No secret references found");
  });

  test("rejects invalid JSON body", async () => {
    const res = await app.request("/v1/proxy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "not json",
    });
    expect(res.status).toBe(400);
  });

  // Policy enforcement tests

  // Since 0.25.0 (BRA-168 review): a {{secret:...}} template naming a path
  // the caller cannot proxy is literal text, exactly like one naming no
  // secret. A 403 here revealed that the path existed. No value is ever
  // substituted for it.
  async function captureUpstream(run: () => Promise<Response>) {
    const savedFetch = globalThis.fetch;
    const sent: { url: string; headers: Headers; body: string | null }[] = [];
    globalThis.fetch = (async (input: any, init?: any) => {
      sent.push({ url: String(input), headers: new Headers(init?.headers), body: init?.body ? String(init.body) : null });
      return new Response("{}", { status: 200, headers: { "content-type": "application/json" } });
    }) as unknown as typeof fetch;
    try {
      const res = await run();
      return { res, sent };
    } finally {
      globalThis.fetch = savedFetch;
    }
  }

  test("a template naming a secret without proxy capability, alone, is no reference (400)", async () => {
    const res = await app.request("/v1/proxy", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Test-Policies": JSON.stringify(["proxy-agent"]) },
      body: JSON.stringify({ url: "https://db.example.com", method: "GET", headers: { Authorization: "{{secret:db/example}}" } }),
    });
    expect(res.status).toBe(400);
    expect((await res.json()).error).toContain("No secret references found");
  });

  test("an existing secret without proxy capability answers like a missing one", async () => {
    const send = (path: string) =>
      app.request("/v1/proxy", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Test-Policies": JSON.stringify(["proxy-agent"]) },
        body: JSON.stringify({ url: "https://example.com", method: "GET", headers: { Authorization: `{{secret:${path}}}` } }),
      });
    const real = await send("db/example");
    const missing = await send("db/does-not-exist");
    expect(real.status).toBe(missing.status);
    const a = await real.json();
    const b = await missing.json();
    delete a.request_id;
    delete b.request_id;
    expect(a).toEqual(b);
  });

  test("allows proxy with admin policy", async () => {
    // Admin policy has proxy capability on *
    const res = await app.request("/v1/proxy", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Test-Policies": JSON.stringify(["admin"]),
      },
      body: JSON.stringify({
        url: "https://api.openai.com/v1/models",
        method: "GET",
        headers: {
          Authorization: "Bearer {{secret:api-keys/example}}",
        },
      }),
    });
    // Should not be 403 - it'll either succeed or fail on the upstream call
    expect(res.status).not.toBe(403);
  });

  // Secret resolution tests

  test("returns 404 for nonexistent secret referenced via auto_inject", async () => {
    // Explicit references (inject / auto_inject) must resolve to a real
    // secret -- if the path doesn't exist, fail loudly with 404. Template
    // references to nonexistent paths are treated as literal text instead
    // (covered by a separate test below).
    policies.savePolicy("proxy-agent", [
      { paths: ["api-keys/*"], capabilities: ["proxy"] },
      { paths: ["missing/*"], capabilities: ["proxy"] },
    ]);

    const res = await app.request("/v1/proxy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: "https://example.com",
        method: "GET",
        auto_inject: ["missing/key"],
      }),
    });
    expect(res.status).toBe(404);
    const body = await res.json();
    expect(body.error).toContain("Secret not found");
  });

  // Domain allowlist tests

  test("blocks request to disallowed domain", async () => {
    const res = await app.request("/v1/proxy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: "https://evil.com/steal",
        method: "GET",
        headers: {
          Authorization: "Bearer {{secret:api-keys/example}}",
        },
      }),
    });
    expect(res.status).toBe(403);
    const body = await res.json();
    expect(body.error).toContain("not in the allowed domains");
  });

  test("host:port entry allows that port and blocks others", async () => {
    secrets.put("api-keys/example", "sk-test-openai-key-123", { allowed_domains: "127.0.0.1:59999" });
    const call = (port: number) =>
      app.request("/v1/proxy", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          url: `http://127.0.0.1:${port}/x`,
          method: "GET",
          timeout: 1000,
          headers: { Authorization: "Bearer {{secret:api-keys/example}}" },
        }),
      });

    const wrongPort = await call(59998);
    expect(wrongPort.status).toBe(403);
    expect((await wrongPort.json()).error).toContain("not in the allowed domains");

    // Nothing listens on 59999, so the forward fails, but not at the allowlist.
    const rightPort = await call(59999);
    const body = await rightPort.json();
    expect(String(body.error ?? "")).not.toContain("not in the allowed domains");
  });

  test("allows request to permitted domain", async () => {
    // This will actually try to call api.openai.com and likely fail/timeout,
    // but it should NOT return 403
    const res = await app.request("/v1/proxy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: "https://api.openai.com/v1/models",
        method: "GET",
        headers: {
          Authorization: "Bearer {{secret:api-keys/example}}",
        },
        timeout: 2000,
      }),
    });
    // Could be 200 (unlikely without real key), 502, or 504 - but NOT 403
    expect(res.status).not.toBe(403);
  });

  test("allows any domain when allowed_domains is * (fixture default)", async () => {
    // The fixture secret has allowed_domains "*" (test/helpers/anyHost.ts).
    const res = await app.request("/v1/proxy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: "https://any-domain.example.com/api",
        method: "GET",
        headers: {
          Authorization: "Bearer {{secret:api-keys/example2}}",
        },
        timeout: 2000,
      }),
    });
    // Should not be 403
    expect(res.status).not.toBe(403);
  });

  // Audit logging tests

  test("logs proxy attempts to audit log", async () => {
    // This will try to hit the network and probably fail, but should still audit
    await app.request("/v1/proxy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: "https://api.openai.com/v1/models",
        method: "GET",
        headers: {
          Authorization: "Bearer {{secret:api-keys/example}}",
        },
        timeout: 2000,
      }),
    });

    const logs = audit.query({ action: "proxy.forward" });
    expect(logs.length).toBeGreaterThan(0);
    expect(logs[0].identity).toBe("test-agent");
    expect(logs[0].action).toBe("proxy.forward");
  });

  test("logs policy denial to audit log (explicit reference without proxy)", async () => {
    await app.request("/v1/proxy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: "https://example.com", method: "GET", inject: { Authorization: "db/example" } }),
    });

    const logs = audit.query({ action: "proxy.forward" });
    const denial = logs.find((l) => !l.success);
    expect(denial).toBeDefined();
    expect(denial!.metadata.reason).toBe("policy_denied");
  });

  test("logs domain block to audit log", async () => {
    await app.request("/v1/proxy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: "https://evil.com/exfil",
        method: "GET",
        headers: {
          Authorization: "Bearer {{secret:api-keys/example}}",
        },
      }),
    });

    const logs = audit.query({ action: "proxy.forward" });
    const blocked = logs.find(
      (l) => !l.success && l.metadata.reason === "domain_blocked"
    );
    expect(blocked).toBeDefined();
  });

  // Multiple secret refs

  test("resolves multiple secret references", async () => {
    // Both secrets need proxy capability
    policies.savePolicy("proxy-agent", [
      { path: "api-keys/*", capabilities: ["proxy"] },
    ]);

    // Remove domain restriction from openai for this test
    secrets.put("api-keys/example", "sk-test-openai-key-123");

    const res = await app.request("/v1/proxy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: "https://example.com/api",
        method: "POST",
        headers: {
          "X-OpenAI-Key": "{{secret:api-keys/example}}",
          "X-Anthropic-Key": "{{secret:api-keys/example2}}",
        },
        timeout: 2000,
      }),
    });
    // Should resolve both secrets - not a 404 or 403
    expect(res.status).not.toBe(403);
    expect(res.status).not.toBe(404);
  });

  // Secret ref in body

  test("resolves secret references in string body", async () => {
    secrets.put("api-keys/example", "sk-test-openai-key-123");

    const res = await app.request("/v1/proxy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: "https://example.com/api",
        method: "POST",
        headers: { "Content-Type": "text/plain" },
        body: "key={{secret:api-keys/example}}",
        timeout: 2000,
      }),
    });
    expect(res.status).not.toBe(400);
    expect(res.status).not.toBe(404);
  });

  test("resolves secret references in JSON body", async () => {
    secrets.put("api-keys/example", "sk-test-openai-key-123");

    const res = await app.request("/v1/proxy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: "https://example.com/api",
        method: "POST",
        body: { apiKey: "{{secret:api-keys/example}}" },
        timeout: 2000,
      }),
    });
    expect(res.status).not.toBe(400);
    expect(res.status).not.toBe(404);
  });

  // Inject shorthand

  test("inject shorthand resolves secrets into headers", async () => {
    // Remove domain restriction for this test
    secrets.put("api-keys/example", "sk-test-openai-key-123");

    const res = await app.request("/v1/proxy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: "https://api.openai.com/v1/models",
        method: "GET",
        inject: {
          Authorization: "api-keys/example",
        },
        timeout: 2000,
      }),
    });
    // Should not be 400 (no refs) or 403 (policy denied)
    expect(res.status).not.toBe(400);
    expect(res.status).not.toBe(403);
  });

  test("inject shorthand auto-prefixes Bearer for Authorization", async () => {
    secrets.put("api-keys/example", "sk-test-openai-key-123");

    const res = await app.request("/v1/proxy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: "https://api.openai.com/v1/models",
        method: "GET",
        inject: {
          Authorization: "api-keys/example",
        },
        timeout: 2000,
      }),
    });
    // If it reached the upstream, it sent "Bearer sk-test-openai-key-123"
    expect(res.status).not.toBe(400);
  });

  test("inject shorthand does NOT double-prefix Bearer", async () => {
    // Store a value that already has Bearer prefix
    secrets.put("api-keys/prefixed", "Bearer sk-already-prefixed");
    policies.savePolicy("proxy-agent", [
      { path: "api-keys/*", capabilities: ["proxy"] },
    ]);

    const res = await app.request("/v1/proxy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: "https://example.com/api",
        method: "GET",
        inject: {
          Authorization: "api-keys/prefixed",
        },
        timeout: 2000,
      }),
    });
    expect(res.status).not.toBe(400);
  });

  test("inject shorthand checks policy", async () => {
    const res = await app.request("/v1/proxy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: "https://example.com",
        method: "GET",
        inject: {
          Authorization: "db/example",
        },
      }),
    });
    expect(res.status).toBe(403);
  });

  test("inject shorthand checks domain allowlist", async () => {
    // openai key has allowed_domains: api.openai.com,openai.com
    const res = await app.request("/v1/proxy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: "https://evil.com/steal",
        method: "GET",
        inject: {
          Authorization: "api-keys/example",
        },
      }),
    });
    expect(res.status).toBe(403);
    const body = await res.json();
    expect(body.error).toContain("not in the allowed domains");
  });

  test("inject and template can be combined", async () => {
    secrets.put("api-keys/example", "sk-test-openai-key-123");

    const res = await app.request("/v1/proxy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: "https://example.com/api",
        method: "POST",
        inject: {
          Authorization: "api-keys/example",
        },
        headers: {
          "X-Custom": "{{secret:api-keys/example2}}",
        },
        timeout: 2000,
      }),
    });
    expect(res.status).not.toBe(400);
    expect(res.status).not.toBe(404);
  });

  // Auto-inject tests

  test("auto_inject uses metadata.header_name to set header", async () => {
    // Set up a secret with header_name metadata
    secrets.put("api-keys/example2", "sk-ant-test-key-456", {
      header_name: "x-api-key",
      allowed_domains: "api.anthropic.com",
    });

    const res = await app.request("/v1/proxy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        method: "GET",
        url: "https://api.anthropic.com/v1/models",
        auto_inject: ["api-keys/example2"],
      }),
    });
    // Will fail to connect to external API in tests, but should not be 400
    expect(res.status).not.toBe(400);
  });

  test("auto_inject defaults to Authorization: Bearer when header_name is absent", async () => {
    // api-keys/example has allowed_domains but no header_name
    const res = await app.request("/v1/proxy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        method: "GET",
        url: "https://api.openai.com/v1/models",
        auto_inject: ["api-keys/example"],
      }),
    });
    // No more 400 for missing header_name; call goes through to upstream.
    expect(res.status).not.toBe(400);
  });

  test("resolveAutoInject defaults and overrides", async () => {
    const { resolveAutoInject } = await import("../src/api/proxy");
    // Default: Authorization + Bearer when no metadata
    expect(resolveAutoInject("raw-token", null)).toEqual({
      headerName: "Authorization",
      headerValue: "Bearer raw-token",
    });
    // Existing scheme is preserved
    expect(resolveAutoInject("Bearer already", null)).toEqual({
      headerName: "Authorization",
      headerValue: "Bearer already",
    });
    // Custom header_name, no auth_scheme → no prefix
    expect(
      resolveAutoInject("k123", { metadata: { header_name: "X-API-Key" } })
    ).toEqual({ headerName: "X-API-Key", headerValue: "k123" });
    // Custom header with explicit scheme
    expect(
      resolveAutoInject("k123", {
        metadata: { header_name: "X-Auth", auth_scheme: "Token" },
      })
    ).toEqual({ headerName: "X-Auth", headerValue: "Token k123" });
    // Explicit empty auth_scheme disables the default Bearer prefix on Authorization
    expect(
      resolveAutoInject("raw", { metadata: { auth_scheme: "" } })
    ).toEqual({ headerName: "Authorization", headerValue: "raw" });
  });

  // Private network allow tests

  test("private network blocked when GATEHOUSE_PROXY_ALLOW_PRIVATE=false", async () => {
    const prev = process.env.GATEHOUSE_PROXY_ALLOW_PRIVATE;
    process.env.GATEHOUSE_PROXY_ALLOW_PRIVATE = "false";
    try {
      secrets.put("api-keys/internal", "internal-key", {});
      policies.savePolicy("proxy-agent", [
        { paths: ["api-keys/*"], capabilities: ["proxy"] },
      ]);

      const res = await app.request("/v1/proxy", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          method: "GET",
          url: "http://192.168.1.100/api",
          inject: { Authorization: "api-keys/internal" },
        }),
      });
      expect(res.status).toBe(403);
      const body = await res.json();
      expect(body.error).toContain("private");
    } finally {
      if (prev === undefined) delete process.env.GATEHOUSE_PROXY_ALLOW_PRIVATE;
      else process.env.GATEHOUSE_PROXY_ALLOW_PRIVATE = prev;
    }
  });

  test("private network forced-blocked via per-secret allow_private=false", async () => {
    secrets.put("api-keys/locked", "locked-key", { allow_private: "false" });
    policies.savePolicy("proxy-agent", [
      { paths: ["api-keys/*"], capabilities: ["proxy"] },
    ]);

    const res = await app.request("/v1/proxy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        method: "GET",
        url: "http://192.168.1.100/api",
        inject: { Authorization: "api-keys/locked" },
      }),
    });
    expect(res.status).toBe(403);
    const body = await res.json();
    expect(body.error).toContain("allow_private=false");
  });

  test("private network allowed by default (homelab)", async () => {
    secrets.put("api-keys/default", "default-key", {});
    policies.savePolicy("proxy-agent", [
      { paths: ["api-keys/*"], capabilities: ["proxy"] },
    ]);

    const res = await app.request("/v1/proxy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        method: "GET",
        url: "http://192.168.1.100/api",
        inject: { Authorization: "api-keys/default" },
        timeout: 500,
      }),
    });
    expect(res.status).not.toBe(403);
    expect([502, 504]).toContain(res.status);
  });

  test("private network allowed via secret metadata allow_private=true", async () => {
    secrets.put("api-keys/homelab", "homelab-token", {
      allow_private: "true",
    });
    policies.savePolicy("proxy-agent", [
      { paths: ["api-keys/*"], capabilities: ["proxy"] },
    ]);

    const res = await app.request("/v1/proxy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        method: "GET",
        url: "http://192.168.1.100/api",
        inject: { Authorization: "api-keys/homelab" },
        timeout: 500, // short timeout - host won't exist in test env
      }),
    });
    // Should pass SSRF check (502/504 from connection failure, NOT 403)
    expect(res.status).not.toBe(403);
    expect([502, 504]).toContain(res.status);
  });

  // --- Body-scan literal-passthrough behavior (regression for the
  //     "Forbidden: no proxy capability on path" false positive triggered
  //     by source code or docs that contain literal {{secret:...}} strings).
  test("literal {{secret:...}} in body is treated as text when path doesn't exist", async () => {
    // No `path` secret exists. The body's literal `{{secret:path}}` is just
    // documentation text being uploaded somewhere; it must not gate the
    // proxy on a phantom secret named "path".
    const res = await app.request("/v1/proxy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        method: "POST",
        url: "https://api.openai.com/v1/models",
        auto_inject: ["api-keys/example"],
        body: 'Here is some docs talking about {{secret:path}} as an example.',
        timeout: 500,
      }),
    });
    expect(res.status).not.toBe(403);
  });

  test("literal {{secret:...}} pointing at a real secret without proxy policy is sent as text, never the value", async () => {
    // db/example exists; the proxy-agent policy grants `read` on it but not
    // `proxy`. The placeholder must reach the upstream unsubstituted.
    const { res, sent } = await captureUpstream(() =>
      app.request("/v1/proxy", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          method: "POST",
          url: "https://api.openai.com/v1/models",
          auto_inject: ["api-keys/example"],
          body: "Trying to exfiltrate {{secret:db/example}}",
        }),
      })
    );
    expect(res.status).toBe(200);
    expect(sent).toHaveLength(1);
    expect(sent[0].body).toContain("{{secret:db/example}}");
    expect(sent[0].body).not.toContain(secrets.get("db/example")!);
  });

  test("explicit auto_inject of a non-existent path still 404 (no silent passthrough)", async () => {
    // Explicit references are commitments -- if the path doesn't exist, fail
    // loudly. This is the dual of the body-literal case: body is best-effort,
    // auto_inject / inject are not.
    const res = await app.request("/v1/proxy", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Test-Policies": JSON.stringify(["admin"]),
      },
      body: JSON.stringify({
        method: "GET",
        url: "https://api.openai.com/v1/models",
        auto_inject: ["api-keys/does-not-exist"],
        timeout: 500,
      }),
    });
    expect(res.status).toBe(404);
  });

  // --- Path prefix allowlist tests
  test("allows request when URL path matches an allowed_path_prefix", async () => {
    secrets.put("api-keys/scoped", "scoped-key", {
      allowed_path_prefixes: "/v1/models/,/v1/chat/",
    });
    policies.savePolicy("proxy-agent", [
      { paths: ["api-keys/*"], capabilities: ["proxy"] },
    ]);

    const res = await app.request("/v1/proxy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        method: "GET",
        url: "https://api.openai.com/v1/models",
        inject: { Authorization: "api-keys/scoped" },
        timeout: 500,
      }),
    });
    expect(res.status).not.toBe(403);
  });

  test("denies request when URL path is outside allowed_path_prefixes", async () => {
    secrets.put("api-keys/scoped", "scoped-key", {
      allowed_path_prefixes: "/v1/models/",
    });
    policies.savePolicy("proxy-agent", [
      { paths: ["api-keys/*"], capabilities: ["proxy"] },
    ]);

    const res = await app.request("/v1/proxy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        method: "GET",
        url: "https://api.openai.com/v1/files",
        inject: { Authorization: "api-keys/scoped" },
        timeout: 500,
      }),
    });
    expect(res.status).toBe(403);
    const body = await res.json();
    expect(body.error).toContain("allowed_path_prefixes");
  });

  test("path prefix matches at boundary (no false-extension match)", async () => {
    // Prefix "/repos/bshandley/gatehouse" must NOT match "/repos/bshandley/gatehouse-evil"
    secrets.put("api-keys/repo-scoped", "scoped-key", {
      allowed_path_prefixes: "/repos/bshandley/gatehouse",
    });
    policies.savePolicy("proxy-agent", [
      { paths: ["api-keys/*"], capabilities: ["proxy"] },
    ]);

    const res = await app.request("/v1/proxy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        method: "GET",
        url: "https://api.github.com/repos/bshandley/gatehouse-evil/contents",
        inject: { Authorization: "api-keys/repo-scoped" },
        timeout: 500,
      }),
    });
    expect(res.status).toBe(403);
  });

  test("path prefix matches the bare prefix exactly (without trailing slash)", async () => {
    secrets.put("api-keys/repo-scoped2", "scoped-key", {
      allowed_path_prefixes: "/repos/bshandley/gatehouse",
    });
    policies.savePolicy("proxy-agent", [
      { paths: ["api-keys/*"], capabilities: ["proxy"] },
    ]);

    const res = await app.request("/v1/proxy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        method: "GET",
        url: "https://api.github.com/repos/bshandley/gatehouse",
        inject: { Authorization: "api-keys/repo-scoped2" },
        timeout: 500,
      }),
    });
    expect(res.status).not.toBe(403);
  });

  test("no allowed_path_prefixes => no path restriction (regression)", async () => {
    secrets.put("api-keys/unrestricted", "key", {});
    policies.savePolicy("proxy-agent", [
      { paths: ["api-keys/*"], capabilities: ["proxy"] },
    ]);

    const res = await app.request("/v1/proxy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        method: "GET",
        url: "https://api.openai.com/anywhere",
        inject: { Authorization: "api-keys/unrestricted" },
        timeout: 500,
      }),
    });
    expect(res.status).not.toBe(403);
  });

  test("audit log includes target_path for proxy.forward events", async () => {
    secrets.put("api-keys/audit-test", "k", {});
    policies.savePolicy("proxy-agent", [
      { paths: ["api-keys/*"], capabilities: ["proxy"] },
    ]);

    await app.request("/v1/proxy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        method: "GET",
        url: "https://api.openai.com/v1/some/path?ignored=query",
        inject: { Authorization: "api-keys/audit-test" },
        timeout: 500,
      }),
    });

    const row = db
      .query("SELECT metadata FROM audit_log WHERE action = 'proxy.forward' ORDER BY id DESC LIMIT 1")
      .get() as { metadata: string };
    const meta = JSON.parse(row.metadata);
    expect(meta.target_path).toBe("/v1/some/path");
  });

  test("proxy.forward success row carries redaction_count when upstream echoes a secret", async () => {
    // Seed a secret whose value the fake upstream will echo back so the
    // scrubber redacts exactly one occurrence.
    const SECRET_VAL = "sk-test-echo-secret-1234567890";
    secrets.put("api-keys/echo", SECRET_VAL, {
      allowed_domains: "api.openai.com",
    });
    policies.savePolicy("proxy-agent", [
      { paths: ["api-keys/*"], capabilities: ["proxy"] },
    ]);

    const savedFetch = globalThis.fetch;
    globalThis.fetch = (async () =>
      new Response(`{"you_sent":"${SECRET_VAL}"}`, {
        status: 200,
        headers: { "content-type": "application/json" },
      })) as typeof fetch;
    try {
      const res = await app.request("/v1/proxy", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          method: "GET",
          url: "https://api.openai.com/v1/models",
          headers: { Authorization: "Bearer {{secret:api-keys/echo}}" },
          timeout: 2000,
        }),
      });
      expect(res.status).toBe(200);
    } finally {
      globalThis.fetch = savedFetch;
    }

    const rows = audit.query({ action: "proxy.forward", limit: 10 });
    const success = rows.find((r) => r.success);
    expect(success).toBeDefined();
    expect(success!.metadata.redaction_count).toBe("1");
  });
});
