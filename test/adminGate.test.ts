// BRA-37: the routers mounted before the auth middleware (/v1/auth,
// /v1/onboard, /v1/rotate) must reject a token the middleware would reject.
// A disabled or deleted admin's still-valid JWT must not keep admin there.
import { describe, test, expect, beforeEach, afterEach } from "bun:test";
import { Database } from "bun:sqlite";
import { Hono } from "hono";
import { initDB } from "../src/db/init";
import { authRouter } from "../src/api/auth";
import { onboardRouter } from "../src/api/onboard";
import { rotateRouter } from "../src/api/rotate";
import { authMiddleware } from "../src/auth/middleware";
import { AuditLog } from "../src/audit/logger";
import { PolicyEngine } from "../src/policy/engine";
import type { GatehouseConfig } from "../src/config";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { deriveKey } from "../src/secrets/engine";

const KEY = Buffer.from("b".repeat(64), "hex");
const ROOT = "test-root-token-for-admin-gate";
const JWT_SECRET = Buffer.from(deriveKey(KEY, "gatehouse-jwt")).toString("hex");

function buildApp(db: Database, dir: string) {
  const config: GatehouseConfig = { port: 3100, dataDir: "/tmp", configDir: "/tmp", masterKey: KEY, jwtSecret: JWT_SECRET };
  const audit = new AuditLog(db);
  const policies = new PolicyEngine(dir, db);
  const app = new Hono();
  app.use("*", async (c, next) => {
    c.set("requestId", crypto.randomUUID());
    c.set("sourceIp", c.req.header("x-forwarded-for") || "127.0.0.1");
    await next();
  });
  app.route("/v1/auth", authRouter(db, config, audit));
  app.route("/v1/onboard", onboardRouter(db, audit, policies, config));
  app.route("/v1/rotate", rotateRouter(db, audit, config));
  app.use("/v1/*", authMiddleware(config, db));
  return app;
}

let ipCounter = 0;
async function loginNewAdmin(app: Hono, username: string): Promise<string> {
  const created = await app.request("/v1/auth/users", {
    method: "POST",
    headers: { Authorization: `Bearer ${ROOT}`, "Content-Type": "application/json" },
    body: JSON.stringify({ username, password: "securepass123", display_name: username }),
  });
  expect(created.status).toBe(201);
  ipCounter++;
  const login = await app.request("/v1/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Forwarded-For": `10.77.0.${ipCounter}` },
    body: JSON.stringify({ username, password: "securepass123" }),
  });
  expect(login.status).toBe(200);
  return (await login.json()).token;
}

async function disable(app: Hono, username: string) {
  const res = await app.request(`/v1/auth/users/${username}`, {
    method: "PUT",
    headers: { Authorization: `Bearer ${ROOT}`, "Content-Type": "application/json" },
    body: JSON.stringify({ enabled: false }),
  });
  expect(res.status).toBe(200);
}

describe("admin gate on pre-middleware routers (BRA-37)", () => {
  let db: Database;
  let dir: string;
  let app: Hono;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "gatehouse-admingate-"));
    db = initDB(dir);
    process.env.GATEHOUSE_ROOT_TOKEN = ROOT;
    app = buildApp(db, dir);
  });
  afterEach(() => {
    db.close();
    rmSync(dir, { recursive: true, force: true });
    delete process.env.GATEHOUSE_ROOT_TOKEN;
  });

  const routes: Array<[string, string, string, unknown]> = [
    ["re-enable a user", "PUT", "/v1/auth/users/victim", { enabled: true }],
    ["create a user", "POST", "/v1/auth/users", { username: "mallory", password: "securepass123", display_name: "m" }],
    ["create an AppRole", "POST", "/v1/auth/approle", { display_name: "evil", policies: ["admin"] }],
    ["list users", "GET", "/v1/auth/users", undefined],
    ["create an onboard link", "POST", "/v1/onboard", { role_id: "x" }],
    ["create a rotate link", "POST", "/v1/rotate", { role_id: "x" }],
  ];

  for (const [what, method, path, body] of routes) {
    test(`a disabled admin's live token cannot ${what}`, async () => {
      const token = await loginNewAdmin(app, "victim");
      await disable(app, "victim");
      const res = await app.request(path, {
        method,
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
      expect([401, 403]).toContain(res.status);
    });
  }

  test("a deleted admin's live token cannot create a user", async () => {
    const token = await loginNewAdmin(app, "gone");
    const del = await app.request("/v1/auth/users/gone", { method: "DELETE", headers: { Authorization: `Bearer ${ROOT}` } });
    expect(del.status).toBe(200);
    const res = await app.request("/v1/auth/users", {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ username: "mallory2", password: "securepass123", display_name: "m" }),
    });
    expect([401, 403]).toContain(res.status);
  });

  test("an enabled admin's token still works on all three routers", async () => {
    const token = await loginNewAdmin(app, "ok-admin");
    const users = await app.request("/v1/auth/users", { headers: { Authorization: `Bearer ${token}` } });
    expect(users.status).toBe(200);
    const onboard = await app.request("/v1/onboard", { headers: { Authorization: `Bearer ${token}` } });
    expect(onboard.status).toBe(200);
    const rotate = await app.request("/v1/rotate", {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ role_id: "does-not-exist" }),
    });
    expect(rotate.status).not.toBe(403);
  });
});
