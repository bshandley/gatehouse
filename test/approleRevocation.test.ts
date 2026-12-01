// BRA-166: suspending an AppRole or rotating its secret_id must cut off
// tokens already issued, and /refresh must not renew them.
import { describe, test, expect, beforeEach, afterEach } from "bun:test";
import { Database } from "bun:sqlite";
import { Hono } from "hono";
import { SignJWT } from "jose";
import { initDB } from "../src/db/init";
import { authRouter } from "../src/api/auth";
import { rotateRouter } from "../src/api/rotate";
import { onboardRouter } from "../src/api/onboard";
import { authMiddleware } from "../src/auth/middleware";
import { AuditLog } from "../src/audit/logger";
import { PolicyEngine } from "../src/policy/engine";
import type { GatehouseConfig } from "../src/config";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { deriveKey } from "../src/secrets/engine";

const KEY = Buffer.from("c".repeat(64), "hex");
const ROOT = "test-root-token-for-approle-revocation";
const JWT_SECRET = Buffer.from(deriveKey(KEY, "gatehouse-jwt")).toString("hex");

function buildApp(db: Database, dir: string) {
  const config: GatehouseConfig = { port: 3100, dataDir: "/tmp", configDir: "/tmp", masterKey: KEY, jwtSecret: JWT_SECRET };
  const audit = new AuditLog(db);
  const app = new Hono();
  app.use("*", async (c, next) => {
    c.set("requestId", crypto.randomUUID());
    c.set("sourceIp", c.req.header("x-forwarded-for") || "127.0.0.1");
    await next();
  });
  app.route("/v1/auth", authRouter(db, config, audit));
  app.route("/v1/onboard", onboardRouter(db, audit, new PolicyEngine(dir, db), config));
  app.route("/v1/rotate", rotateRouter(db, audit, config));
  app.use("/v1/*", authMiddleware(config, db));
  app.get("/v1/whoami", (c) => c.json({ identity: (c.get("auth") as any).identity }));
  return app;
}

let ipCounter = 0;
const nextIp = () => `10.88.${(++ipCounter >> 8) & 0xff}.${ipCounter & 0xff}`;

async function createRole(app: Hono, name: string) {
  const res = await app.request("/v1/auth/approle", {
    method: "POST",
    headers: { Authorization: `Bearer ${ROOT}`, "Content-Type": "application/json" },
    body: JSON.stringify({ display_name: name, policies: ["agent"] }),
  });
  expect(res.status).toBe(201);
  return (await res.json()) as { role_id: string; secret_id: string };
}

async function login(app: Hono, role_id: string, secret_id: string): Promise<string> {
  const res = await app.request("/v1/auth/approle/login", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Forwarded-For": nextIp() },
    body: JSON.stringify({ role_id, secret_id }),
  });
  expect(res.status).toBe(200);
  return (await res.json()).token;
}

const whoami = (app: Hono, token: string) => app.request("/v1/whoami", { headers: { Authorization: `Bearer ${token}` } });
const refresh = (app: Hono, token: string) =>
  app.request("/v1/auth/refresh", { method: "POST", headers: { Authorization: `Bearer ${token}`, "X-Forwarded-For": nextIp() } });
const suspend = (app: Hono, role_id: string, suspended: boolean) =>
  app.request(`/v1/auth/approle/${role_id}/suspend`, {
    method: "PATCH",
    headers: { Authorization: `Bearer ${ROOT}`, "Content-Type": "application/json" },
    body: JSON.stringify({ suspended }),
  });

describe("AppRole token revocation (BRA-166)", () => {
  let db: Database;
  let dir: string;
  let app: Hono;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "gatehouse-approle-rev-"));
    db = initDB(dir);
    process.env.GATEHOUSE_ROOT_TOKEN = ROOT;
    app = buildApp(db, dir);
  });
  afterEach(() => {
    db.close();
    rmSync(dir, { recursive: true, force: true });
    delete process.env.GATEHOUSE_ROOT_TOKEN;
  });

  test("a suspended role's live token is rejected on protected routes", async () => {
    const role = await createRole(app, "sus");
    const token = await login(app, role.role_id, role.secret_id);
    expect((await whoami(app, token)).status).toBe(200);
    expect((await suspend(app, role.role_id, true)).status).toBe(200);
    expect([401, 403]).toContain((await whoami(app, token)).status);
  });

  test("reinstating a suspended role does not revive tokens issued before the suspension", async () => {
    const role = await createRole(app, "reinstate");
    const token = await login(app, role.role_id, role.secret_id);
    await suspend(app, role.role_id, true);
    await suspend(app, role.role_id, false);
    expect((await whoami(app, token)).status).toBe(401);
    expect((await refresh(app, token)).status).toBe(401);
    const fresh = await login(app, role.role_id, role.secret_id);
    expect((await whoami(app, fresh)).status).toBe(200);
  });

  test("rotating secret_id cuts off the old token and refresh will not renew it", async () => {
    const role = await createRole(app, "rot");
    const token = await login(app, role.role_id, role.secret_id);
    const link = await app.request("/v1/rotate", {
      method: "POST",
      headers: { Authorization: `Bearer ${ROOT}`, "Content-Type": "application/json" },
      body: JSON.stringify({ role_id: role.role_id }),
    });
    expect(link.status).toBe(200);
    const { token: rotateToken } = await link.json();
    const ex = await app.request(`/v1/rotate/${rotateToken}/exchange`, { method: "POST" });
    expect(ex.status).toBe(200);
    const { secret_id: newSecret } = await ex.json();

    expect((await whoami(app, token)).status).toBe(401);
    expect((await refresh(app, token)).status).toBe(401);
    const fresh = await login(app, role.role_id, newSecret);
    expect((await whoami(app, fresh)).status).toBe(200);
  });

  test("a refreshed token carries the current generation and keeps working", async () => {
    const role = await createRole(app, "refresh-ok");
    const token = await login(app, role.role_id, role.secret_id);
    const res = await refresh(app, token);
    expect(res.status).toBe(200);
    const { token: renewed } = await res.json();
    expect((await whoami(app, renewed)).status).toBe(200);
  });

  test("onboard exchange issues a token that works, and cuts off earlier ones", async () => {
    const role = await createRole(app, "onb");
    const before = await login(app, role.role_id, role.secret_id);
    const link = await app.request("/v1/onboard", {
      method: "POST",
      headers: { Authorization: `Bearer ${ROOT}`, "Content-Type": "application/json" },
      body: JSON.stringify({ role_id: role.role_id }),
    });
    expect(link.status).toBe(200);
    const { token: onboardToken } = await link.json();
    const ex = await app.request(`/v1/onboard/${onboardToken}/exchange`, { method: "POST" });
    expect(ex.status).toBe(200);
    const body = await ex.json();
    expect((await whoami(app, body.token)).status).toBe(200);
    expect((await whoami(app, before)).status).toBe(401);
  });

  test("a deleted role's live token is rejected", async () => {
    const role = await createRole(app, "del");
    const token = await login(app, role.role_id, role.secret_id);
    const del = await app.request(`/v1/auth/approle/${role.role_id}`, { method: "DELETE", headers: { Authorization: `Bearer ${ROOT}` } });
    expect(del.status).toBe(200);
    expect((await whoami(app, token)).status).toBe(401);
  });

  test("a token issued before the upgrade (no gen claim) still works while the generation is 0", async () => {
    const role = await createRole(app, "legacy");
    const legacy = await new SignJWT({ sub: "approle:legacy", role_id: role.role_id, policies: ["agent"] })
      .setProtectedHeader({ alg: "HS256" })
      .setIssuer("gatehouse")
      .setIssuedAt()
      .setExpirationTime("1h")
      .sign(new TextEncoder().encode(JWT_SECRET));
    expect((await whoami(app, legacy)).status).toBe(200);
  });
});

describe("whoami agrees with the verifier (BRA-166)", () => {
  let db: Database;
  let dir: string;
  let app: Hono;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "gatehouse-approle-who-"));
    db = initDB(dir);
    process.env.GATEHOUSE_ROOT_TOKEN = ROOT;
    app = buildApp(db, dir);
  });
  afterEach(() => {
    db.close();
    rmSync(dir, { recursive: true, force: true });
    delete process.env.GATEHOUSE_ROOT_TOKEN;
  });

  test("GET /v1/auth/whoami rejects a suspended role's token", async () => {
    const role = await createRole(app, "who");
    const token = await login(app, role.role_id, role.secret_id);
    const ok = await app.request("/v1/auth/whoami", { headers: { Authorization: `Bearer ${token}` } });
    expect(ok.status).toBe(200);
    await suspend(app, role.role_id, true);
    const res = await app.request("/v1/auth/whoami", { headers: { Authorization: `Bearer ${token}` } });
    expect([401, 403]).toContain(res.status);
  });
});

describe("AppRole policy edits reach live tokens (BRA-166 review)", () => {
  let db: Database;
  let dir: string;
  let app: Hono;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "gatehouse-approle-pol-"));
    db = initDB(dir);
    process.env.GATEHOUSE_ROOT_TOKEN = ROOT;
    app = buildApp(db, dir);
    app.get("/v1/policies-seen", (c) => c.json({ policies: (c.get("auth") as any).policies }));
  });
  afterEach(() => {
    db.close();
    rmSync(dir, { recursive: true, force: true });
    delete process.env.GATEHOUSE_ROOT_TOKEN;
  });

  test("removing a policy from a role takes effect on its live token", async () => {
    const res = await app.request("/v1/auth/approle", {
      method: "POST",
      headers: { Authorization: `Bearer ${ROOT}`, "Content-Type": "application/json" },
      body: JSON.stringify({ display_name: "demote", policies: ["admin", "agent"] }),
    });
    const role = await res.json();
    const token = await login(app, role.role_id, role.secret_id);
    const before = await app.request("/v1/auth/users", { headers: { Authorization: `Bearer ${token}` } });
    expect(before.status).toBe(200);
    const upd = await app.request(`/v1/auth/approle/${role.role_id}`, {
      method: "PUT",
      headers: { Authorization: `Bearer ${ROOT}`, "Content-Type": "application/json" },
      body: JSON.stringify({ display_name: "demote", policies: ["agent"] }),
    });
    expect(upd.status).toBe(200);
    const after = await app.request("/v1/auth/users", { headers: { Authorization: `Bearer ${token}` } });
    expect(after.status).toBe(403);
    const seen = await app.request("/v1/policies-seen", { headers: { Authorization: `Bearer ${token}` } });
    expect((await seen.json()).policies).toEqual(["agent"]);
    const who = await app.request("/v1/auth/whoami", { headers: { Authorization: `Bearer ${token}` } });
    expect((await who.json()).policies).toEqual(["agent"]);
  });

  test("narrowing a role's IP allowlist takes effect on its live token", async () => {
    const role = await createRole(app, "narrow-ip");
    const token = await login(app, role.role_id, role.secret_id);
    expect((await whoami(app, token)).status).toBe(200);
    const upd = await app.request(`/v1/auth/approle/${role.role_id}`, {
      method: "PUT",
      headers: { Authorization: `Bearer ${ROOT}`, "Content-Type": "application/json" },
      body: JSON.stringify({ display_name: "narrow-ip", policies: ["agent"], ip_allowlist: ["192.0.2.0/24"] }),
    });
    expect(upd.status).toBe(200);
    expect((await whoami(app, token)).status).toBe(403);
  });
});
