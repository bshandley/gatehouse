// BRA-164: allowed_placements restricts where a secret may be injected, so a
// proxy-only agent cannot put it in a URL or body that a transforming
// upstream would hand back.
import { describe, test, expect, beforeEach, afterEach } from "bun:test";
import { Database } from "bun:sqlite";
import { Hono } from "hono";
import { initDB } from "../src/db/init";
import { SecretsEngine } from "../src/secrets/engine";
import { PolicyEngine } from "../src/policy/engine";
import { AuditLog } from "../src/audit/logger";
import { LeaseManager } from "../src/lease/manager";
import { RateLimiter } from "../src/rateLimits/limiter";
import { proxyRouter } from "../src/api/proxy";
import { createMCPHandler } from "../src/mcp/server";
import { authorizeProxyCall, type ProxyCall } from "../src/proxy/pipeline";
import { validateSecretMetadata } from "../src/secrets/metadataValidation";
import { _resetProxyLimitsCacheForTests } from "../src/settings/proxyLimits";
import type { AuthContext } from "../src/auth/middleware";
import { mkdtempSync, mkdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

const auth = { identity: "approle:placer", policies: ["proxy-agent"], source: "approle", role_id: "r-place" } as AuthContext;

describe("allowed_placements validation", () => {
  test("accepts header, url, body in any combination and normalises", () => {
    const r = validateSecretMetadata({ allowed_placements: "header,body" });
    expect(r).toEqual({ ok: true, metadata: { allowed_placements: "header, body" } });
  });
  test("rejects an unknown placement", () => {
    const r = validateSecretMetadata({ allowed_placements: "header, cookie" });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.error).toContain("allowed_placements");
  });
});

describe("allowed_placements enforcement", () => {
  let db: Database;
  let dir: string;
  let secrets: SecretsEngine;
  let policies: PolicyEngine;
  let audit: AuditLog;
  let leases: LeaseManager;
  let rateLimiter: RateLimiter;
  let savedFetch: typeof fetch;
  let fetched: { url: string; headers: Headers; body: string | null }[];

  beforeEach(() => {
    _resetProxyLimitsCacheForTests();
    dir = mkdtempSync(join(tmpdir(), "gatehouse-placements-"));
    mkdirSync(join(dir, "config", "policies"), { recursive: true });
    db = initDB(dir);
    secrets = new SecretsEngine(db, Buffer.from("f".repeat(64), "hex"));
    policies = new PolicyEngine(join(dir, "config"), db);
    audit = new AuditLog(db);
    leases = new LeaseManager(db, secrets, audit);
    rateLimiter = new RateLimiter();
    policies.savePolicy("proxy-agent", [{ paths: ["api-keys/*"], capabilities: ["proxy"] }]);
    secrets.put("api-keys/example", "sk-header-only-value", { allowed_placements: "header", allowed_domains: "api.example.com" });
    secrets.put("api-keys/example2", "sk-anywhere-value", { allowed_domains: "api.example.com" });
    savedFetch = globalThis.fetch;
    fetched = [];
    globalThis.fetch = (async (input: any, init?: any) => {
      fetched.push({ url: String(input), headers: new Headers(init?.headers), body: init?.body ? String(init.body) : null });
      return new Response("{}", { status: 200, headers: { "content-type": "application/json" } });
    }) as unknown as typeof fetch;
  });

  afterEach(() => {
    globalThis.fetch = savedFetch;
    leases.stopReaper();
    db.close();
    rmSync(dir, { recursive: true, force: true });
  });

  function restApp() {
    const app = new Hono();
    app.use("*", async (c, next) => {
      c.set("requestId", "req");
      c.set("sourceIp", "127.0.0.1");
      c.set("auth", auth);
      await next();
    });
    app.route("/v1/proxy", proxyRouter(secrets, policies, audit, undefined, db, rateLimiter, leases));
    return app;
  }
  const rest = (body: unknown) =>
    restApp().request("/v1/proxy", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const mcp = (args: Record<string, unknown>) =>
    createMCPHandler(secrets, leases, policies, audit, undefined, undefined, db, rateLimiter).handleToolCall("gatehouse_proxy", args, auth, "127.0.0.1");

  test("REST: a header-only secret in the body is refused before anything is sent", async () => {
    const res = await rest({ method: "POST", url: "https://api.example.com/echo", body: { k: "{{secret:api-keys/example}}" } });
    expect(res.status).toBe(403);
    expect((await res.json()).error).toContain("body");
    expect(fetched).toHaveLength(0);
    const row = db.query("SELECT metadata FROM audit_log WHERE action = 'proxy.forward'").get() as { metadata: string };
    expect(JSON.parse(row.metadata).reason).toBe("placement_blocked");
  });

  test("REST: a header-only secret in the URL is refused", async () => {
    const res = await rest({ method: "GET", url: "https://api.example.com/x?key={{secret:api-keys/example}}" });
    expect(res.status).toBe(403);
    expect(fetched).toHaveLength(0);
  });

  test("REST: a header-only secret in a header template, inject, or auto_inject is sent", async () => {
    expect((await rest({ method: "GET", url: "https://api.example.com/a", headers: { "X-Key": "{{secret:api-keys/example}}" } })).status).toBe(200);
    expect((await rest({ method: "GET", url: "https://api.example.com/b", inject: { Authorization: "api-keys/example" } })).status).toBe(200);
    expect((await rest({ method: "GET", url: "https://api.example.com/c", auto_inject: ["api-keys/example"] })).status).toBe(200);
    expect(fetched).toHaveLength(3);
  });

  test("REST: a secret without allowed_placements may still go anywhere", async () => {
    const res = await rest({ method: "POST", url: "https://api.example.com/x?k={{secret:api-keys/example2}}", body: "{{secret:api-keys/example2}}" });
    expect(res.status).toBe(200);
  });

  test("MCP: a header-only secret in the body is refused", async () => {
    const r = await mcp({ method: "POST", url: "https://api.example.com/echo", body: "{{secret:api-keys/example}}" });
    expect(r.isError).toBe(true);
    expect(r.content[0].text).toContain("body");
    expect(fetched).toHaveLength(0);
  });

  test("MCP: a header-only secret via auto_inject is sent", async () => {
    const r = await mcp({ method: "GET", url: "https://api.example.com/ok", auto_inject: ["api-keys/example"] });
    expect(r.isError).toBeFalsy();
    expect(fetched).toHaveLength(1);
  });

  test("pipeline: a call that does not declare placements is refused for a restricted secret", async () => {
    const call: ProxyCall = {
      auth,
      sourceIp: "127.0.0.1",
      secretPaths: ["api-keys/example"],
      auditUrl: "https://api.example.com/",
      resolveUrl: () => "https://api.example.com/",
      auditAction: "proxy.forward",
    };
    const r = await authorizeProxyCall({ secrets, policies, audit, db, rateLimiter, leases }, call);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.denial.code).toBe("placement_blocked");
  });

  test("pipeline: header placement is refused for a body-only secret (passthrough shape)", async () => {
    secrets.put("api-keys/example", "v", { allowed_placements: "body", allowed_domains: "api.example.com" });
    const call: ProxyCall = {
      auth,
      sourceIp: "127.0.0.1",
      secretPaths: ["api-keys/example"],
      placements: { "api-keys/example": ["header"] },
      auditUrl: "https://api.example.com/",
      resolveUrl: () => "https://api.example.com/",
      auditAction: "proxy.forward",
    };
    const r = await authorizeProxyCall({ secrets, policies, audit, db, rateLimiter, leases }, call);
    expect(r).toMatchObject({ ok: false, denial: { code: "placement_blocked", path: "api-keys/example", placement: "header" } });
  });
});
