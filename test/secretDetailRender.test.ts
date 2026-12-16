import { describe, test, expect } from "bun:test";
import { encodePassthroughKey } from "../src/proxy/passthroughKey";
import {
  referenceChipHtml,
  postureChips,
  postureChipsHtml,
  relativeTime,
  formatActivityRow,
  formatLeaseRow,
  emptyStateStats,
  emptyStateStatsLine,
  treeAuthChip,
  hygieneFlags,
  hygieneBadgeHtml,
  countAnyHost,
  formatHygieneSummary,
  passthroughBaseUrl,
  passthroughSectionHtml,
  encodePassthroughKey as encodeKeyInBrowser,
} from "../src/ui/secret-detail-render.js";

describe("referenceChipHtml", () => {
  test("includes the {{secret:<path>}} text verbatim", () => {
    const html = referenceChipHtml("api-keys/example");
    expect(html).toContain("{{secret:api-keys/example}}");
    expect(html).toContain("detail-ref-chip");
  });

  test("HTML-escapes the path", () => {
    const html = referenceChipHtml('weird"path');
    expect(html).not.toContain('weird"path');
    expect(html).toContain("&quot;");
  });
});

describe("postureChips", () => {
  test("empty metadata produces no chips", () => {
    expect(postureChips({})).toEqual([]);
  });

  test("bearer auth + allowed_domains produces AUTH and SCOPE chips", () => {
    const chips = postureChips({ auth_scheme: "bearer", allowed_domains: "api.example.com" });
    expect(chips).toEqual([
      { label: "AUTH", value: "bearer", variant: "neutral" },
      { label: "SCOPE", value: "api.example.com", variant: "neutral" },
    ]);
  });

  test("header auth includes header_name in the AUTH value", () => {
    const chips = postureChips({ auth_scheme: "header", header_name: "X-API-Key", allowed_domains: "x" });
    expect(chips[0]).toEqual({ label: "AUTH", value: "header:X-API-Key", variant: "neutral" });
  });

  test("auth without allowed_domains adds inferred warning chip", () => {
    const chips = postureChips({ auth_scheme: "bearer" });
    expect(chips).toContainEqual({ label: "SCOPE", value: "no allowed_domains", variant: "warn" });
  });

  test("allowed_domains * is flagged as any host", () => {
    expect(postureChips({ allowed_domains: "*" })).toContainEqual({ label: "SCOPE", value: "any host", variant: "warn" });
  });

  test("a * separated by whitespace is any host, as the proxy reads it", () => {
    expect(postureChips({ allowed_domains: "api.example.com *" })).toContainEqual({ label: "SCOPE", value: "any host", variant: "warn" });
  });

  test("requires_approval=true is an accent chip", () => {
    const chips = postureChips({ requires_approval: "true" });
    expect(chips).toContainEqual({ label: "APPROVAL", value: "required", variant: "accent" });
  });

  test("requires_approval=false omits the chip", () => {
    expect(postureChips({ requires_approval: "false" })).toEqual([]);
  });

  test("allow_private=true is a warn chip", () => {
    const chips = postureChips({ allow_private: "true" });
    expect(chips).toContainEqual({ label: "PRIVATE", value: "private IPs ok", variant: "warn" });
  });

  test("tls_allow_insecure=true is a warn chip", () => {
    const chips = postureChips({ tls_allow_insecure: "true" });
    expect(chips).toContainEqual({ label: "TLS", value: "insecure TLS ok", variant: "warn" });
  });

  test("rate_limit_per_minute renders as Nrate per min", () => {
    const chips = postureChips({ rate_limit_per_minute: "60" });
    expect(chips).toContainEqual({ label: "RATE", value: "60 / min", variant: "neutral" });
  });

  test("auto-approval IP + TTL render as separate warn chips", () => {
    const chips = postureChips({ auto_approve_from_ip: "10.0.0.5", auto_approve_ttl_seconds: "3600" });
    expect(chips).toContainEqual({ label: "AUTO-IP", value: "10.0.0.5", variant: "warn" });
    expect(chips).toContainEqual({ label: "AUTO-TTL", value: "3600s", variant: "warn" });
  });

  test("path prefixes render as PATHS chip", () => {
    const chips = postureChips({ allowed_path_prefixes: "/v1/, /v2/" });
    expect(chips).toContainEqual({ label: "PATHS", value: "/v1/, /v2/", variant: "neutral" });
  });

  test("full posture produces correct ordering", () => {
    const chips = postureChips({
      auth_scheme: "bearer",
      allowed_domains: "api.example.com",
      allowed_path_prefixes: "/v1/",
      rate_limit_per_minute: "60",
      requires_approval: "true",
    });
    expect(chips.map(c => c.label)).toEqual(["AUTH", "SCOPE", "PATHS", "RATE", "APPROVAL"]);
  });
});

describe("postureChipsHtml", () => {
  test("returns empty string when no chips", () => {
    expect(postureChipsHtml({})).toBe("");
  });

  test("wraps chips in a posture-chips container with section heading", () => {
    const html = postureChipsHtml({ auth_scheme: "bearer", allowed_domains: "x" });
    expect(html).toContain("POSTURE");
    expect(html).toContain("posture-chips");
    expect(html).toContain("posture-chip");
    expect(html).toContain("AUTH");
    expect(html).toContain("bearer");
  });

  test("warn variant renders the is-warn class", () => {
    const html = postureChipsHtml({ allow_private: "true" });
    expect(html).toContain("is-warn");
  });

  test("accent variant renders the is-accent class", () => {
    const html = postureChipsHtml({ requires_approval: "true" });
    expect(html).toContain("is-accent");
  });
});

describe("relativeTime", () => {
  const now = Date.now();
  const iso = (offsetMs: number) => new Date(now - offsetMs).toISOString();

  test("returns empty string for falsy input", () => {
    expect(relativeTime("")).toBe("");
    expect(relativeTime(null as any)).toBe("");
    expect(relativeTime(undefined as any)).toBe("");
  });

  test("returns 'now' for very recent times", () => {
    expect(relativeTime(iso(500))).toBe("now");
  });

  test("returns Ns for seconds", () => {
    expect(relativeTime(iso(30_000))).toBe("30s ago");
  });

  test("returns Nm ago for minutes", () => {
    expect(relativeTime(iso(5 * 60_000))).toBe("5m ago");
  });

  test("returns Nh ago for hours", () => {
    expect(relativeTime(iso(3 * 3600_000))).toBe("3h ago");
  });

  test("returns Nd ago for days", () => {
    expect(relativeTime(iso(2 * 86_400_000))).toBe("2d ago");
  });

  test("returns Nw ago for weeks", () => {
    expect(relativeTime(iso(3 * 7 * 86_400_000))).toBe("3w ago");
  });

  test("returns Nmo ago for months", () => {
    expect(relativeTime(iso(3 * 30 * 86_400_000))).toBe("3mo ago");
  });
});

describe("formatActivityRow", () => {
  test("renders time, action, identity, ok tag", () => {
    const ts = new Date(Date.now() - 2 * 3600_000).toISOString();
    const html = formatActivityRow({ timestamp: ts, action: "secret.read", identity: "bradley", success: true });
    expect(html).toContain("2h ago");
    expect(html).toContain("secret.read");
    expect(html).toContain("bradley");
    expect(html).toContain("is-ok");
  });

  test("success=false renders is-fail tag", () => {
    const ts = new Date(Date.now() - 60_000).toISOString();
    const html = formatActivityRow({ timestamp: ts, action: "secret.read", identity: "bradley", success: false });
    expect(html).toContain("is-fail");
    expect(html).toContain("fail");
  });

  test("missing identity falls back to '-'", () => {
    const ts = new Date(Date.now() - 60_000).toISOString();
    const html = formatActivityRow({ timestamp: ts, action: "secret.read", identity: "", success: true });
    expect(html).toContain(">-<");
  });
});

describe("formatLeaseRow", () => {
  test("renders identity + expires", () => {
    const html = formatLeaseRow({ identity: "agent-alice", expires_at: "2026-05-15T14:00:00Z", status: "active" }, false);
    expect(html).toContain("agent-alice");
    expect(html).toContain("expires");
  });

  test("appends (gated) tag when requires_approval && status=approved", () => {
    const html = formatLeaseRow({ identity: "agent-bob", expires_at: "2026-05-15T14:00:00Z", status: "approved" }, true);
    expect(html).toContain("(gated)");
  });

  test("no (gated) tag when secret doesn't require approval", () => {
    const html = formatLeaseRow({ identity: "agent-bob", expires_at: "2026-05-15T14:00:00Z", status: "approved" }, false);
    expect(html).not.toContain("(gated)");
  });
});

describe("emptyStateStats", () => {
  const recent = new Date(Date.now() - 2 * 86_400_000).toISOString();
  const old = new Date(Date.now() - 30 * 86_400_000).toISOString();

  test("zero secrets", () => {
    expect(emptyStateStats([])).toEqual({ total: 0, gated: 0, touchedThisWeek: 0 });
  });

  test("counts gated + touched correctly", () => {
    const secrets = [
      { metadata: { requires_approval: "true" }, updated_at: recent },
      { metadata: {}, updated_at: recent },
      { metadata: { requires_approval: "true" }, updated_at: old },
      { metadata: {}, updated_at: old },
    ];
    expect(emptyStateStats(secrets)).toEqual({ total: 4, gated: 2, touchedThisWeek: 2 });
  });

  test("emptyStateStatsLine returns empty string when zero secrets", () => {
    expect(emptyStateStatsLine([])).toBe("");
  });

  test("emptyStateStatsLine renders the counts when non-empty", () => {
    const secrets = [{ metadata: {}, updated_at: recent }];
    const line = emptyStateStatsLine(secrets);
    expect(line).toContain("1 secrets");
    expect(line).toContain("0 require approval");
    expect(line).toContain("1 touched this week");
  });
});

describe("treeAuthChip", () => {
  test("returns empty string when auth_scheme is absent", () => {
    expect(treeAuthChip({})).toBe("");
    expect(treeAuthChip(undefined as any)).toBe("");
  });

  test("returns empty string when auth_scheme is 'none'", () => {
    expect(treeAuthChip({ auth_scheme: "none" })).toBe("");
  });

  test("renders bearer", () => {
    const html = treeAuthChip({ auth_scheme: "bearer" });
    expect(html).toContain("[bearer]");
    expect(html).toContain("tree-item-auth");
  });

  test("renders header:Name when scheme=header", () => {
    const html = treeAuthChip({ auth_scheme: "header", header_name: "X-API-Key" });
    expect(html).toContain("[header:X-API-Key]");
  });

  test("renders bare header when scheme=header but no header_name", () => {
    const html = treeAuthChip({ auth_scheme: "header" });
    expect(html).toContain("[header]");
  });
});

describe("hygieneFlags", () => {
  const daysAgo = (n) => new Date(Date.now() - n * 86_400_000).toISOString();

  test("fresh secret is neither stale nor old", () => {
    const f = hygieneFlags({ updated_at: daysAgo(1), created_at: daysAgo(1), last_accessed_at: daysAgo(1) });
    expect(f).toEqual({ stale: false, old: false });
  });

  test("unused over 90 days is stale (falls back to updated_at when never accessed)", () => {
    const f = hygieneFlags({ updated_at: daysAgo(100), created_at: daysAgo(100), last_accessed_at: null });
    expect(f.stale).toBe(true);
  });

  test("recent access keeps it non-stale even if updated long ago", () => {
    const f = hygieneFlags({ updated_at: daysAgo(400), created_at: daysAgo(400), last_accessed_at: daysAgo(2) });
    expect(f.stale).toBe(false);
  });

  test("updated over 18 months ago is old", () => {
    const f = hygieneFlags({ updated_at: daysAgo(560), created_at: daysAgo(560), last_accessed_at: daysAgo(1) });
    expect(f.old).toBe(true);
  });
});

describe("hygieneBadgeHtml", () => {
  const daysAgo = (n) => new Date(Date.now() - n * 86_400_000).toISOString();

  test("returns empty string for a healthy secret", () => {
    expect(hygieneBadgeHtml({ updated_at: daysAgo(1), created_at: daysAgo(1), last_accessed_at: daysAgo(1) })).toBe("");
  });

  test("renders a stale badge", () => {
    const html = hygieneBadgeHtml({ updated_at: daysAgo(100), created_at: daysAgo(100), last_accessed_at: null });
    expect(html).toContain("stale");
  });
});

describe("formatHygieneSummary", () => {
  test("empty string when nothing flagged", () => {
    expect(formatHygieneSummary({ stale_90d: 0, older_18mo: 0, total_secrets: 5 })).toBe("");
  });

  test("summarizes stale and old counts", () => {
    expect(formatHygieneSummary({ stale_90d: 3, older_18mo: 1, total_secrets: 42 })).toBe(
      "3 unused 90d, 1 over 18mo"
    );
  });

  test("shows only the nonzero bucket", () => {
    expect(formatHygieneSummary({ stale_90d: 2, older_18mo: 0, total_secrets: 9 })).toBe("2 unused 90d");
  });

  test("appends the any host count it is given", () => {
    expect(formatHygieneSummary({ stale_90d: 1, older_18mo: 0, total_secrets: 9 }, 4)).toBe(
      "1 unused 90d, 4 open to any host"
    );
    expect(formatHygieneSummary({ stale_90d: 0, older_18mo: 0, total_secrets: 9 }, 2)).toBe("2 open to any host");
    expect(formatHygieneSummary({ stale_90d: 0, older_18mo: 0, total_secrets: 9 }, 0)).toBe("");
  });
});

describe("countAnyHost", () => {
  test("counts list items with a * entry, and nothing else", () => {
    const secrets = [
      { path: "a", metadata: { allowed_domains: "*" } },
      { path: "b", metadata: { allowed_domains: "api.example.com, *" } },
      { path: "c", metadata: { allowed_domains: "*.example.com" } },
      { path: "d", metadata: { allowed_domains: "api.example.com", note: "rotate * monthly" } },
      { path: "e", metadata: {} },
      { path: "f" },
    ];
    expect(countAnyHost(secrets)).toBe(2);
    expect(countAnyHost([])).toBe(0);
    expect(countAnyHost(undefined)).toBe(0);
  });
});

describe("passthroughBaseUrl", () => {
  test("origin plus /p/<alias> when both keys are set", () => {
    expect(passthroughBaseUrl("https://vault.example.com", { passthrough_alias: "openai", upstream_url: "https://api.example.com" })).toBe(
      "https://vault.example.com/p/openai"
    );
  });

  test("null when either key is missing or empty", () => {
    expect(passthroughBaseUrl("https://vault.example.com", {})).toBeNull();
    expect(passthroughBaseUrl("https://vault.example.com", { passthrough_alias: "openai" })).toBeNull();
    expect(passthroughBaseUrl("https://vault.example.com", { upstream_url: "https://api.example.com" })).toBeNull();
    expect(passthroughBaseUrl("https://vault.example.com", { passthrough_alias: "", upstream_url: "" })).toBeNull();
    expect(passthroughBaseUrl("https://vault.example.com", undefined)).toBeNull();
  });
});

describe("passthroughSectionHtml", () => {
  const meta = { passthrough_alias: "openai", upstream_url: "https://api.example.com" };

  test("renders base URL, copy button, and the one-line hint", () => {
    const html = passthroughSectionHtml("https://vault.example.com", meta);
    expect(html).toContain("PASSTHROUGH");
    expect(html).toContain("https://vault.example.com/p/openai");
    expect(html).toContain("Copy");
    expect(html).toContain("Point an SDK's base URL here and use a Gatehouse credential as its API key.".replace("'", "&#39;"));
  });

  test("renders nothing without an alias", () => {
    expect(passthroughSectionHtml("https://vault.example.com", {})).toBe("");
  });

  test("escapes hostile values", () => {
    const html = passthroughSectionHtml("https://vault.example.com", {
      passthrough_alias: '"><img src=x onerror=alert(1)>',
      upstream_url: "https://api.example.com",
    });
    expect(html).not.toContain("<img");
  });
});

describe("encodePassthroughKey (browser)", () => {
  const inputs: Array<[string, string]> = [
    ["role-1", "plainsecret"],
    ["role-2", "a+b/c:d=e"],
    ["r\u00f4le-\u00e9", "s\u00e9cret-\u2603-\u{1F511}"],
    ["role-4", "x:y:z"],
  ];
  for (const [r, s] of inputs) {
    test(`matches the server for ${JSON.stringify([r, s])}`, () => {
      expect(encodeKeyInBrowser(r, s)).toBe(encodePassthroughKey(r, s));
    });
  }

  test("has the gatehouse_pt_ prefix and no padding or unsafe characters", () => {
    const k = encodeKeyInBrowser("role", "a+b/c:d");
    expect(k.startsWith("gatehouse_pt_")).toBe(true);
    expect(k.slice("gatehouse_pt_".length)).toMatch(/^[A-Za-z0-9_-]+$/);
  });
});
