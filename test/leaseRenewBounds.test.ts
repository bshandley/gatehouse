// BRA-167: an approved lease cannot be renewed indefinitely, nor to a TTL
// larger than the one granted, and only by a caller who still holds access.
import { describe, test, expect, beforeEach, afterEach } from "bun:test";
import { Database } from "bun:sqlite";
import { Hono } from "hono";
import { initDB } from "../src/db/init";
import { SecretsEngine } from "../src/secrets/engine";
import { LeaseManager, MAX_LEASE_LIFETIME_SECONDS } from "../src/lease/manager";
import { AuditLog } from "../src/audit/logger";
import { PolicyEngine } from "../src/policy/engine";
import { leaseRouter } from "../src/api/lease";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

describe("lease renew bounds (BRA-167)", () => {
  let db: Database;
  let dir: string;
  let leases: LeaseManager;
  let app: Hono;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "gatehouse-lease-bounds-"));
    db = initDB(dir);
    const audit = new AuditLog(db);
    const secrets = new SecretsEngine(db, Buffer.from("e".repeat(64), "hex"));
    leases = new LeaseManager(db, secrets, audit);
    const policies = new PolicyEngine(join(dir, "config"), db);
    policies.savePolicy("agent", [{ paths: ["*"], capabilities: ["read", "lease"] }]);
    policies.savePolicy("nothing", [{ paths: ["other/*"], capabilities: ["read"] }]);
    secrets.put("secret/gated", "gated-value", { requires_approval: "true" });
    secrets.put("secret/open", "open-value");
    app = new Hono();
    app.use("*", async (c, next) => {
      c.set("requestId", "req");
      c.set("sourceIp", "127.0.0.1");
      const pol = c.req.header("X-Test-Policies");
      c.set("auth", { identity: c.req.header("X-Test-Identity") || "agent-a", policies: pol ? JSON.parse(pol) : ["agent"], source: "approle" });
      await next();
    });
    app.route("/v1/lease", leaseRouter(leases, policies, audit, undefined, secrets));
  });

  afterEach(() => {
    leases.stopReaper();
    db.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const renew = (id: string, body: unknown, headers: Record<string, string> = {}) =>
    app.request(`/v1/lease/${id}/renew`, { method: "POST", headers: { "Content-Type": "application/json", ...headers }, body: JSON.stringify(body) });

  test("renew cannot raise the TTL above the granted one", async () => {
    const lease = leases.checkout("secret/open", "agent-a", 300)!.lease;
    const res = await renew(lease.id, { ttl: 86400 });
    expect(res.status).toBe(400);
    expect((await res.json()).error).toContain("300");
    expect(leases.getLease(lease.id)!.ttl_seconds).toBe(300);
  });

  test("renew at or below the granted TTL works and keeps the granted TTL", async () => {
    const lease = leases.checkout("secret/open", "agent-a", 300)!.lease;
    const res = await renew(lease.id, { ttl: 120 });
    expect(res.status).toBe(200);
    const after = leases.getLease(lease.id)!;
    expect(after.ttl_seconds).toBe(300);
    const left = new Date(after.expires_at).getTime() - Date.now();
    expect(left).toBeGreaterThan(110_000);
    expect(left).toBeLessThanOrEqual(120_000);
  });

  test("renew without a TTL renews for the granted TTL", async () => {
    const lease = leases.checkout("secret/open", "agent-a", 200)!.lease;
    const res = await renew(lease.id, {});
    expect(res.status).toBe(200);
    const left = new Date(leases.getLease(lease.id)!.expires_at).getTime() - Date.now();
    expect(left).toBeGreaterThan(190_000);
  });

  test("an approved lease's expiry is clamped to its start plus the maximum lifetime", async () => {
    const req = leases.requestAccess("secret/gated", "agent-a", 3600, "testing the renew bounds on an approved lease");
    leases.approve(req.id, "admin");
    // Pretend it was approved almost a full lifetime ago.
    const start = new Date(Date.now() - (MAX_LEASE_LIFETIME_SECONDS - 60) * 1000).toISOString();
    db.query("UPDATE leases SET approved_at = ? WHERE id = ?").run(start, req.id);
    const res = await renew(req.id, { ttl: 3600 });
    expect(res.status).toBe(200);
    const exp = new Date(leases.getLease(req.id)!.expires_at).getTime();
    expect(exp).toBeLessThanOrEqual(new Date(start).getTime() + MAX_LEASE_LIFETIME_SECONDS * 1000);
  });

  test("a lease at its maximum lifetime cannot be renewed", async () => {
    const lease = leases.checkout("secret/open", "agent-a", 300)!.lease;
    const old = new Date(Date.now() - MAX_LEASE_LIFETIME_SECONDS * 1000 - 1000);
    // SQLite datetime('now') form, as created_at is stored.
    db.query("UPDATE leases SET created_at = ? WHERE id = ?").run(old.toISOString().replace("T", " ").slice(0, 19), lease.id);
    const res = await renew(lease.id, { ttl: 60 });
    expect(res.status).toBe(409);
    expect((await res.json()).error).toContain("maximum lifetime");
  });

  test("a caller who lost access to the path cannot renew", async () => {
    const lease = leases.checkout("secret/open", "agent-a", 300)!.lease;
    const res = await renew(lease.id, { ttl: 60 }, { "X-Test-Policies": JSON.stringify(["nothing"]) });
    expect(res.status).toBe(403);
  });
});
