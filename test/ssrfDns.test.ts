// BRA-36: when the private-network block applies, a hostname is resolved and
// every address checked, so a public name pointing at a private address is
// refused. When private proxying is allowed, no lookup happens.
import { describe, test, expect, beforeEach, afterEach } from "bun:test";
import { Database } from "bun:sqlite";
import { initDB } from "../src/db/init";
import { SecretsEngine } from "../src/secrets/engine";
import { PolicyEngine } from "../src/policy/engine";
import { AuditLog } from "../src/audit/logger";
import { LeaseManager } from "../src/lease/manager";
import { RateLimiter } from "../src/rateLimits/limiter";
import { authorizeProxyCall, _setDefaultResolverForTests, type ProxyCall, type ProxyDeps } from "../src/proxy/pipeline";
import { proxyRouter } from "../src/api/proxy";
import { Hono } from "hono";
import type { AuthContext } from "../src/auth/middleware";
import { mkdtempSync, mkdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

const auth = { identity: "approle:s", policies: ["proxy-agent"], source: "approle", role_id: "r-s" } as AuthContext;
const call = (url: string): ProxyCall => ({
  auth,
  sourceIp: "127.0.0.1",
  secretPaths: ["api-keys/example"],
  placements: { "api-keys/example": ["header"] },
  auditUrl: url,
  resolveUrl: () => url,
  auditAction: "proxy.forward",
});

describe("DNS-aware private-network block (BRA-36)", () => {
  let db: Database;
  let dir: string;
  let secrets: SecretsEngine;
  let leases: LeaseManager;
  let deps: ProxyDeps;
  let lookups: string[];
  let answers: Record<string, string[] | Error>;
  const prev = process.env.GATEHOUSE_PROXY_ALLOW_PRIVATE;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "gatehouse-ssrf-dns-"));
    mkdirSync(join(dir, "config"), { recursive: true });
    db = initDB(dir);
    secrets = new SecretsEngine(db, Buffer.from("2".repeat(64), "hex"));
    const policies = new PolicyEngine(join(dir, "config"), db);
    policies.savePolicy("proxy-agent", [{ paths: ["api-keys/*"], capabilities: ["proxy"] }]);
    const audit = new AuditLog(db);
    leases = new LeaseManager(db, secrets, audit);
    secrets.put("api-keys/example", "v", { allowed_domains: "*" });
    lookups = [];
    answers = {
      "internal.attacker.example": ["10.0.0.5"],
      "metadata.attacker.example": ["203.0.113.9", "169.254.169.254"],
      "mapped.attacker.example": ["::ffff:10.0.0.1"],
      "api.example.com": ["93.184.216.34", "2606:2800:220:1::1"],
      "nxdomain.example": new Error("ENOTFOUND"),
    };
    deps = {
      secrets, policies, audit, db, rateLimiter: new RateLimiter(), leases,
      resolveHost: async (h: string) => {
        lookups.push(h);
        const a = answers[h];
        if (a instanceof Error) throw a;
        return a ?? [];
      },
    };
  });

  afterEach(() => {
    leases.stopReaper();
    db.close();
    rmSync(dir, { recursive: true, force: true });
    if (prev === undefined) delete process.env.GATEHOUSE_PROXY_ALLOW_PRIVATE;
    else process.env.GATEHOUSE_PROXY_ALLOW_PRIVATE = prev;
  });

  describe("with GATEHOUSE_PROXY_ALLOW_PRIVATE=false", () => {
    beforeEach(() => { process.env.GATEHOUSE_PROXY_ALLOW_PRIVATE = "false"; });

    for (const host of ["internal.attacker.example", "metadata.attacker.example", "mapped.attacker.example"]) {
      test(`a name resolving to a private address is refused: ${host}`, async () => {
        const r = await authorizeProxyCall(deps, call(`https://${host}/x`));
        expect(r).toMatchObject({ ok: false, denial: { code: "ssrf_blocked" } });
      });
    }

    test("a name resolving only to public addresses is allowed", async () => {
      const r = await authorizeProxyCall(deps, call("https://api.example.com/x"));
      expect(r.ok).toBe(true);
      expect(lookups).toEqual(["api.example.com"]);
    });

    test("a name that does not resolve is refused", async () => {
      const r = await authorizeProxyCall(deps, call("https://nxdomain.example/x"));
      expect(r).toMatchObject({ ok: false, denial: { code: "ssrf_blocked" } });
    });

    test("an IP literal is judged without a lookup", async () => {
      expect((await authorizeProxyCall(deps, call("https://93.184.216.34/x"))).ok).toBe(true);
      expect((await authorizeProxyCall(deps, call("https://10.1.2.3/x"))).ok).toBe(false);
      expect(lookups).toEqual([]);
    });

    test("a per-secret allow_private=true skips the lookup", async () => {
      secrets.put("api-keys/example", "v", { allowed_domains: "*", allow_private: "true" });
      expect((await authorizeProxyCall(deps, call("https://internal.attacker.example/x"))).ok).toBe(true);
      expect(lookups).toEqual([]);
    });
  });

  test("private proxying allowed globally (the default): no lookup, no block", async () => {
    delete process.env.GATEHOUSE_PROXY_ALLOW_PRIVATE;
    expect((await authorizeProxyCall(deps, call("https://internal.attacker.example/x"))).ok).toBe(true);
    expect(lookups).toEqual([]);
  });

  test("a secret with allow_private=false resolves and blocks even when allowed globally", async () => {
    delete process.env.GATEHOUSE_PROXY_ALLOW_PRIVATE;
    secrets.put("api-keys/example", "v", { allowed_domains: "*", allow_private: "false" });
    const r = await authorizeProxyCall(deps, call("https://internal.attacker.example/x"));
    expect(r).toMatchObject({ ok: false, denial: { code: "ssrf_blocked" } });
  });

  test("REST /v1/proxy refuses a name that resolves to a private address", async () => {
    process.env.GATEHOUSE_PROXY_ALLOW_PRIVATE = "false";
    _setDefaultResolverForTests(async () => ["10.0.0.5"]);
    const savedFetch = globalThis.fetch;
    let fetched = 0;
    globalThis.fetch = (async () => { fetched++; return new Response("{}"); }) as unknown as typeof fetch;
    try {
      const app = new Hono();
      app.use("*", async (c, next) => { c.set("requestId", "r"); c.set("sourceIp", "127.0.0.1"); c.set("auth", auth); await next(); });
      app.route("/v1/proxy", proxyRouter(deps.secrets, deps.policies, deps.audit, undefined, db, deps.rateLimiter, leases));
      const res = await app.request("/v1/proxy", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ method: "GET", url: "https://internal.attacker.example/x", auto_inject: ["api-keys/example"] }),
      });
      expect(res.status).toBe(403);
      expect((await res.json()).error).toContain("private address");
      expect(fetched).toBe(0);
    } finally {
      globalThis.fetch = savedFetch;
      _setDefaultResolverForTests(async () => ["93.184.216.34"]);
    }
  });
});

import { checkResolvedAddresses, DNS_TIMEOUT_MS } from "../src/proxy/pipeline";
describe("DNS lookup timeout (BRA-36 review)", () => {
  test("a lookup that never answers is refused after the timeout", async () => {
    const prevEnv = process.env.GATEHOUSE_PROXY_ALLOW_PRIVATE;
    process.env.GATEHOUSE_PROXY_ALLOW_PRIVATE = "false";
    const realSetTimeout = globalThis.setTimeout;
    // Fire the timeout immediately instead of waiting DNS_TIMEOUT_MS.
    globalThis.setTimeout = ((fn: () => void, ms: number) => realSetTimeout(fn, ms === DNS_TIMEOUT_MS ? 0 : ms)) as typeof setTimeout;
    try {
      const r = await checkResolvedAddresses("slow.example", ["p"], () => null, () => new Promise<string[]>(() => {}));
      expect(r.allowed).toBe(false);
    } finally {
      globalThis.setTimeout = realSetTimeout;
      if (prevEnv === undefined) delete process.env.GATEHOUSE_PROXY_ALLOW_PRIVATE;
      else process.env.GATEHOUSE_PROXY_ALLOW_PRIVATE = prevEnv;
    }
  });
});
