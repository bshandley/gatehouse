// BRA-168: GET /v1/secrets?prefix= must not reveal whether hidden paths
// exist, and every list call (including the filtered-to-empty ones that used
// to 403) must be audited.
import { describe, test, expect, beforeEach, afterEach } from "bun:test";
import { Database } from "bun:sqlite";
import { Hono } from "hono";
import { initDB } from "../src/db/init";
import { SecretsEngine } from "../src/secrets/engine";
import { AuditLog } from "../src/audit/logger";
import { PolicyEngine } from "../src/policy/engine";
import { secretsRouter } from "../src/api/secrets";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

describe("secret list existence oracle (BRA-168)", () => {
  let dir: string;
  let db: Database;
  let app: Hono;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "gatehouse-list-oracle-"));
    db = initDB(dir);
    const engine = new SecretsEngine(db, Buffer.from("d".repeat(64), "hex"));
    const policies = new PolicyEngine(dir, db);
    policies.savePolicy("narrow", [{ path: "visible/*", capabilities: ["read"] }]);
    engine.put("visible/one", "v1", {});
    engine.put("hidden/two", "v2", {});
    app = new Hono();
    app.use("*", async (c, next) => {
      c.set("requestId", "req");
      c.set("sourceIp", "127.0.0.1");
      c.set("auth", { identity: "approle:probe", policies: ["narrow"] });
      await next();
    });
    app.route("/v1/secrets", secretsRouter(engine, policies, new AuditLog(db)));
  });

  afterEach(() => {
    db.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const list = async (prefix: string) => {
    const res = await app.request(`/v1/secrets?prefix=${encodeURIComponent(prefix)}`);
    return { status: res.status, body: await res.json() };
  };

  test("a prefix matching only hidden secrets looks the same as one matching nothing", async () => {
    const hidden = await list("hidden/");
    const absent = await list("nothing-here/");
    expect(hidden.status).toBe(200);
    expect(absent.status).toBe(200);
    expect(hidden.body).toEqual(absent.body);
    expect(hidden.body.secrets).toEqual([]);
  });

  test("visible secrets are still listed", async () => {
    const r = await list("visible/");
    expect(r.status).toBe(200);
    expect(r.body.secrets.map((s: any) => s.path)).toEqual(["visible/one"]);
  });

  test("every list call is audited with candidate and visible counts", async () => {
    await list("hidden/");
    await list("nothing-here/");
    const rows = db
      .query("SELECT path, metadata FROM audit_log WHERE action = 'secret.list' ORDER BY id")
      .all() as { path: string; metadata: string }[];
    expect(rows.map((r) => r.path)).toEqual(["hidden/", "nothing-here/"]);
    expect(JSON.parse(rows[0].metadata)).toMatchObject({ candidates: "1", visible: "0" });
    expect(JSON.parse(rows[1].metadata)).toMatchObject({ candidates: "0", visible: "0" });
  });
});

// Review follow-up to BRA-168: a {{secret:...}} template must not tell a
// caller without proxy on the path whether that secret exists.
import { proxyRouter } from "../src/api/proxy";
import { createMCPHandler } from "../src/mcp/server";
import { LeaseManager } from "../src/lease/manager";

describe("proxy template existence oracle (BRA-168)", () => {
  let dir: string;
  let db: Database;
  let engine: SecretsEngine;
  let policies: PolicyEngine;
  let audit: AuditLog;
  let leases: LeaseManager;
  const auth = { identity: "approle:probe", policies: ["proxy-some"], source: "approle", role_id: "r" } as any;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "gatehouse-proxy-oracle-"));
    db = initDB(dir);
    engine = new SecretsEngine(db, Buffer.from("d".repeat(64), "hex"));
    policies = new PolicyEngine(dir, db);
    policies.savePolicy("proxy-some", [{ path: "api-keys/*", capabilities: ["proxy"] }]);
    engine.put("hidden/real", "v", { allowed_domains: "*" });
    audit = new AuditLog(db);
    leases = new LeaseManager(db, engine, audit);
  });
  afterEach(() => {
    leases.stopReaper();
    db.close();
    rmSync(dir, { recursive: true, force: true });
  });

  test("REST: an existing hidden path and a missing one give the same answer", async () => {
    const app = new Hono();
    app.use("*", async (c, next) => { c.set("requestId", "req"); c.set("sourceIp", "127.0.0.1"); c.set("auth", auth); await next(); });
    app.route("/v1/proxy", proxyRouter(engine, policies, audit, undefined, db, undefined, leases));
    const probe = async (p: string) => {
      const res = await app.request("/v1/proxy", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ method: "GET", url: `https://x.example.com/{{secret:${p}}}` }),
      });
      const body = await res.json();
      delete body.request_id;
      return { status: res.status, body };
    };
    const real = await probe("hidden/real");
    const missing = await probe("hidden/missing");
    expect(real).toEqual(missing);
  });

  test("MCP: an existing hidden path and a missing one give the same answer", async () => {
    const h = createMCPHandler(engine, leases, policies, audit, undefined, undefined, db);
    const probe = async (p: string) =>
      JSON.stringify(await h.handleToolCall("gatehouse_proxy", { method: "GET", url: `https://x.example.com/{{secret:${p}}}` }, auth, "127.0.0.1"));
    expect(await probe("hidden/real")).toEqual(await probe("hidden/missing"));
  });
});

describe("ignored template refs are audited for the operator (BRA-168 review)", () => {
  test("REST: a template without proxy capability writes a template_ref_ignored row", async () => {
    const dir = mkdtempSync(join(tmpdir(), "gatehouse-ignored-ref-"));
    const db = initDB(dir);
    try {
      const engine = new SecretsEngine(db, Buffer.from("d".repeat(64), "hex"));
      const policies = new PolicyEngine(dir, db);
      const audit = new AuditLog(db);
      const app = new Hono();
      app.use("*", async (c, next) => { c.set("requestId", "req"); c.set("sourceIp", "127.0.0.1"); c.set("auth", { identity: "approle:probe", policies: [] }); await next(); });
      app.route("/v1/proxy", proxyRouter(engine, policies, audit, undefined, db));
      await app.request("/v1/proxy", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ method: "GET", url: "https://x.example.com/{{secret:hidden/a}}" }) });
      const row = db.query("SELECT path, metadata, success FROM audit_log WHERE action = 'proxy.forward'").get() as any;
      expect(row.path).toBe("hidden/a");
      expect(row.success).toBe(0);
      expect(JSON.parse(row.metadata).reason).toBe("template_ref_ignored");
    } finally {
      db.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
