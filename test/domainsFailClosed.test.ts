// BRA-165: a secret with no allowed_domains cannot be proxied. "*" opts into
// any host explicitly. Existing secrets are stamped with "*" once at upgrade.
import { describe, test, expect, beforeEach, afterEach } from "bun:test";
import { Database } from "bun:sqlite";
import { initDB, ALLOWED_DOMAINS_MIGRATION_KEY } from "../src/db/init";
import { SecretsEngine } from "../src/secrets/engine";
import { PolicyEngine } from "../src/policy/engine";
import { AuditLog } from "../src/audit/logger";
import { LeaseManager } from "../src/lease/manager";
import { RateLimiter } from "../src/rateLimits/limiter";
import { authorizeProxyCall, type ProxyCall, type ProxyDeps } from "../src/proxy/pipeline";
import { validateSecretMetadata } from "../src/secrets/metadataValidation";
import { hostAllowed } from "../src/security/domainAllowlist";
import type { AuthContext } from "../src/auth/middleware";
import { mkdtempSync, mkdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

const KEY = Buffer.from("1".repeat(64), "hex");
const auth = { identity: "approle:d", policies: ["proxy-agent"], source: "approle", role_id: "r-d" } as AuthContext;

function call(url: string, path: string, extra: Partial<ProxyCall> = {}): ProxyCall {
  return { auth, sourceIp: "127.0.0.1", secretPaths: [path], placements: { [path]: ["header"] }, auditUrl: url, resolveUrl: () => url, auditAction: "proxy.forward", ...extra };
}

describe("allowed_domains fails closed (BRA-165)", () => {
  let db: Database;
  let dir: string;
  let secrets: SecretsEngine;
  let deps: ProxyDeps;
  let leases: LeaseManager;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "gatehouse-domains-"));
    mkdirSync(join(dir, "config"), { recursive: true });
    db = initDB(dir);
    secrets = new SecretsEngine(db, KEY);
    const policies = new PolicyEngine(join(dir, "config"), db);
    policies.savePolicy("proxy-agent", [{ paths: ["api-keys/*"], capabilities: ["proxy"] }]);
    const audit = new AuditLog(db);
    leases = new LeaseManager(db, secrets, audit);
    deps = { secrets, policies, audit, db, rateLimiter: new RateLimiter(), leases };
  });
  afterEach(() => {
    leases.stopReaper();
    db.close();
    rmSync(dir, { recursive: true, force: true });
  });

  test("a secret without allowed_domains is refused", async () => {
    secrets.put("api-keys/example", "v", {});
    const r = await authorizeProxyCall(deps, call("https://attacker.example.net/log", "api-keys/example"));
    expect(r).toMatchObject({ ok: false, denial: { code: "domain_unset", path: "api-keys/example" } });
    const row = db.query("SELECT metadata FROM audit_log WHERE action = 'proxy.forward'").get() as { metadata: string };
    expect(JSON.parse(row.metadata).reason).toBe("domain_unset");
  });

  test("allowed_domains '*' allows any host", async () => {
    secrets.put("api-keys/example", "v", { allowed_domains: "*" });
    const r = await authorizeProxyCall(deps, call("https://anything.example.org/x", "api-keys/example"));
    expect(r.ok).toBe(true);
  });

  test("a passthrough call (host fixed by the operator's upstream_url) needs no allowed_domains", async () => {
    secrets.put("api-keys/example", "v", { passthrough_alias: "ex", upstream_url: "https://api.example.com" });
    const r = await authorizeProxyCall(deps, call("https://api.example.com/v1", "api-keys/example", { hostFixedByOperator: true }));
    expect(r.ok).toBe(true);
  });

  test("'*' is a valid allowed_domains entry and matches every host", () => {
    expect(validateSecretMetadata({ allowed_domains: "*" })).toEqual({ ok: true, metadata: { allowed_domains: "*" } });
    expect(hostAllowed("https://x.example.com/", ["*"]).allowed).toBe(true);
    expect(validateSecretMetadata({ allowed_domains: "*.*" }).ok).toBe(false);
  });
});

describe("allowed_domains upgrade migration (BRA-165)", () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "gatehouse-domains-mig-"));
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  const meta = (db: Database, path: string) =>
    JSON.parse((db.query("SELECT metadata FROM secrets WHERE path = ?").get(path) as { metadata: string }).metadata);

  test("stamps '*' on pre-existing secrets without allowed_domains, once", () => {
    let db = initDB(dir);
    const s = new SecretsEngine(db, KEY);
    s.put("old/open", "v", { description: "kept" });
    s.put("old/scoped", "v", { allowed_domains: "api.example.com" });
    s.put("old/empty", "v", { allowed_domains: "" });
    s.put("old/alias", "v", { passthrough_alias: "old", upstream_url: "https://api.example.com" });
    db.run("INSERT INTO secrets (path, encrypted_value, nonce, encrypted_dek, dek_nonce, metadata) VALUES ('old/bad', x'00', x'00', x'00', x'00', 'not json')");
    // Simulate a database from before 0.25.0.
    db.query("DELETE FROM settings WHERE key = ?").run(ALLOWED_DOMAINS_MIGRATION_KEY);
    const versionBefore = (db.query("SELECT version FROM secrets WHERE path = 'old/open'").get() as { version: number }).version;
    db.close();

    db = initDB(dir);
    expect(meta(db, "old/open")).toEqual({ description: "kept", allowed_domains: "*" });
    expect(meta(db, "old/scoped").allowed_domains).toBe("api.example.com");
    expect(meta(db, "old/empty").allowed_domains).toBe("*");
    expect(meta(db, "old/alias").allowed_domains).toBe("*");
    expect((db.query("SELECT metadata FROM secrets WHERE path = 'old/bad'").get() as { metadata: string }).metadata).toBe("not json");
    expect((db.query("SELECT version FROM secrets WHERE path = 'old/open'").get() as { version: number }).version).toBe(versionBefore);

    // A secret created after the upgrade stays unrestricted-by-omission, i.e. refused.
    new SecretsEngine(db, KEY).put("new/open", "v", {});
    db.close();
    db = initDB(dir);
    expect(meta(db, "new/open").allowed_domains).toBeUndefined();
    db.close();
  });

  test("a fresh install records the migration as done", () => {
    const db = initDB(dir);
    expect(db.query("SELECT 1 FROM settings WHERE key = ?").get(ALLOWED_DOMAINS_MIGRATION_KEY)).not.toBeNull();
    db.close();
  });
});

describe("allowed_domains migration covers archived versions (BRA-165 review)", () => {
  test("a pre-upgrade archived version is stamped, so rollback keeps proxying", () => {
    const dir = mkdtempSync(join(tmpdir(), "gatehouse-domains-ver-"));
    try {
      let db = initDB(dir);
      const s = new SecretsEngine(db, KEY);
      s.put("old/rolled", "v1", { description: "first" });
      s.put("old/rolled", "v2", { description: "second" });
      db.query("DELETE FROM settings WHERE key = ?").run(ALLOWED_DOMAINS_MIGRATION_KEY);
      db.close();
      db = initDB(dir);
      const archived = db.query("SELECT metadata FROM secret_versions WHERE path = 'old/rolled'").all() as { metadata: string }[];
      expect(archived.length).toBeGreaterThan(0);
      for (const a of archived) expect(JSON.parse(a.metadata).allowed_domains).toBe("*");
      db.close();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
