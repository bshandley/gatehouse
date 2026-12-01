/**
 * Shared proxy pipeline. Every surface that forwards a request with secrets
 * injected (REST /v1/proxy, the MCP gatehouse_proxy tool, passthrough) runs
 * its controls through here so there is exactly one copy of them:
 *
 *   authorizeProxyCall: policy, allowed_placements, rate-limit and approval
 *     gates, secret resolution, allowed_domains, allowed_path_prefixes, private-network
 *     policy, protocol check. Writes the denial audit rows.
 *   recordProxyCall: counts an attempted upstream call against rate limits.
 *   recordProxyOutcome: writes the success or failure audit row and records
 *     the learned pattern.
 *
 * Denials carry codes and data, never message text: each caller formats its
 * own response so existing REST and MCP messages stay as they are.
 */

import type { Database } from "bun:sqlite";
import type { SecretsEngine } from "../secrets/engine";
import type { PolicyEngine } from "../policy/engine";
import type { AuditLog } from "../audit/logger";
import type { PatternEngine } from "../patterns/engine";
import type { RateLimiter } from "../rateLimits/limiter";
import type { LeaseManager } from "../lease/manager";
import type { AuthContext } from "../auth/middleware";
import { enforceProxyGates, type GatesBlocked } from "../api/proxyGates";
import { isPrivateHost, pathMatchesAnyPrefix } from "../security/ssrf";
import { splitList } from "../ui/list-validate.js";
import { hostAllowed } from "../security/domainAllowlist";
import { lookup } from "node:dns/promises";
import { isIP } from "node:net";

export interface ProxyDeps {
  secrets: SecretsEngine;
  policies: PolicyEngine;
  audit: AuditLog;
  db?: Database;
  rateLimiter?: RateLimiter;
  leases?: LeaseManager;
  patterns?: PatternEngine;
  /**
   * Resolves a hostname to its addresses for the private-network check.
   * Defaults to the system resolver; tests inject a fake.
   */
  resolveHost?: (hostname: string) => Promise<string[]>;
}

async function systemResolve(hostname: string): Promise<string[]> {
  const addrs = await lookup(hostname, { all: true, verbatim: true });
  return addrs.map((a) => a.address);
}

let defaultResolve: (hostname: string) => Promise<string[]> = systemResolve;

/**
 * Test hook: replaces the resolver used when ProxyDeps.resolveHost is not
 * given (the REST, MCP and passthrough surfaces). The test preload sets one
 * that needs no network. Pass undefined to restore the system resolver.
 */
export function _setDefaultResolverForTests(fn?: (hostname: string) => Promise<string[]>): void {
  defaultResolve = fn ?? systemResolve;
}

export interface ProxyCall {
  auth: AuthContext;
  sourceIp: string;
  requestId?: string;
  secretPaths: string[];
  /** URL as the caller wrote it, before substitution. Goes in audit metadata. */
  auditUrl: string;
  /** Upstream URL given the secrets resolved so far. */
  resolveUrl: (resolved: Map<string, string>) => string;
  auditAction: "proxy.forward" | "proxy.forward.mcp";
  /**
   * Where each secret is injected in this call. Checked against the secret's
   * allowed_placements. A secret that restricts placements is refused when
   * the call does not declare where it goes.
   */
  placements?: Record<string, Placement[]>;
  /**
   * True when the upstream host is fixed by operator config the caller cannot
   * change (a passthrough alias's upstream_url). Such a call does not need
   * allowed_domains; every other call does (BRA-165).
   */
  hostFixedByOperator?: boolean;
  /** Merged into the metadata of every audit row this call writes. */
  auditExtra?: Record<string, string>;
}

export type Placement = "header" | "url" | "body";

export type ProxyDenial =
  | { code: "policy_denied"; path: string }
  | { code: "placement_blocked"; path: string; placement: Placement | "undeclared" }
  | { code: "gate_blocked"; gate: GatesBlocked }
  | { code: "gates_unavailable"; path: string }
  | { code: "secret_not_found"; path: string }
  | { code: "domain_blocked"; path: string; hostname: string }
  | { code: "domain_unset"; path: string }
  | { code: "path_prefix_blocked"; path: string; resolvedPath: string }
  | { code: "ssrf_blocked"; reason: string }
  | { code: "bad_protocol"; protocol: string }
  | { code: "invalid_url" };

export type ProxyAuthorization =
  | { ok: true; resolved: Map<string, string>; upstreamUrl: string;
      leaseIds: Record<string, string>; roleId: string; tlsInsecure: boolean }
  | { ok: false; denial: ProxyDenial };

export interface ProxyOutcome {
  method: string;
  /** Set when the upstream answered. */
  status?: number;
  redactionCount?: number;
  /**
   * Set when the call failed after authorization (timeout, network, cap).
   * With `status` also set (a streamed response cut after its status was
   * sent), it is recorded as `reason` on the outcome row.
   */
  failureReason?: string;
  /**
   * Failure row carries only target_url and target_path, no method or
   * reason. The MCP tool's historical failure row; REST leaves it unset.
   */
  bareFailureRow?: boolean;
  /** Passed to patterns.record when present. */
  pattern?: { url: string; requestHeaderNames: string[]; requestBody?: unknown; responseBody?: unknown };
}

/**
 * Whether private network proxying is globally allowed. Default true:
 * Gatehouse's primary audience is homelabbers whose services live on
 * private IPs, so the proxy is useless out of the box if these are
 * blocked. Set GATEHOUSE_PROXY_ALLOW_PRIVATE=false to re-enable SSRF
 * blocking (e.g. when exposing Gatehouse on the public internet).
 */
export function allowPrivateGlobally(): boolean {
  const v = (process.env.GATEHOUSE_PROXY_ALLOW_PRIVATE ?? "").toLowerCase();
  return v !== "false";
}

/**
 * Shared SSRF decision. Returns { allowed: true } when the call may proceed,
 * or { allowed: false, reason } when it must be blocked. Both the per-secret
 * override (metadata.allow_private=true) and per-secret force-block
 * (metadata.allow_private=false) are honored.
 */
export function checkPrivateNetworkPolicy(
  hostname: string,
  secretPaths: string[],
  getMeta: (path: string) => { metadata?: Record<string, string> } | null
): { allowed: true } | { allowed: false; reason: string } {
  if (!isPrivateHost(hostname)) return { allowed: true };
  const blocks = secretPaths.some(
    (p) => getMeta(p)?.metadata?.allow_private === "false"
  );
  if (blocks) {
    return {
      allowed: false,
      reason: "This secret has metadata allow_private=false and cannot proxy to private networks. Remove that key or set allow_private=true to allow.",
    };
  }
  const allows = secretPaths.some(
    (p) => getMeta(p)?.metadata?.allow_private === "true"
  );
  if (allowPrivateGlobally() || allows) return { allowed: true };
  return {
    allowed: false,
    reason: "Private network proxying is disabled on this Gatehouse (GATEHOUSE_PROXY_ALLOW_PRIVATE=false). Set metadata allow_private=true on the secret to override, or enable globally.",
  };
}

/**
 * Whether the private-network block applies to this call: a secret with
 * allow_private=false forces it; otherwise it applies when private proxying
 * is off globally and no secret sets allow_private=true. Mirrors
 * checkPrivateNetworkPolicy.
 */
function privateBlockApplies(
  secretPaths: string[],
  getMeta: (path: string) => { metadata?: Record<string, string> } | null
): boolean {
  if (secretPaths.some((p) => getMeta(p)?.metadata?.allow_private === "false")) return true;
  if (secretPaths.some((p) => getMeta(p)?.metadata?.allow_private === "true")) return false;
  return !allowPrivateGlobally();
}

/** A lookup slower than this is treated as a failed lookup (refused). */
export const DNS_TIMEOUT_MS = 5_000;

/**
 * DNS half of the SSRF check. Only runs when the block applies and the host
 * is a name, not an IP literal (literals are judged by isPrivateHost). Any
 * private address, or a failed lookup, refuses the call.
 *
 * Residual risk: fetch performs its own lookup afterwards. Bun's DNS cache
 * makes that usually the same answer, but a rebinding attacker with a very
 * short TTL could still race it. The connection is not pinned.
 */
export async function checkResolvedAddresses(
  hostname: string,
  secretPaths: string[],
  getMeta: (path: string) => { metadata?: Record<string, string> } | null,
  resolve: (hostname: string) => Promise<string[]>
): Promise<{ allowed: true } | { allowed: false; reason: string }> {
  if (!privateBlockApplies(secretPaths, getMeta)) return { allowed: true };
  const bare = hostname.replace(/^\[|\]$/g, "");
  if (isIP(bare) !== 0) return { allowed: true };
  let addrs: string[];
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    addrs = await Promise.race([
      resolve(bare),
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error("DNS lookup timed out")), DNS_TIMEOUT_MS);
      }),
    ]);
  } catch {
    return { allowed: false, reason: `Could not resolve ${hostname}; private network proxying is blocked, so unresolvable hosts are refused.` };
  } finally {
    clearTimeout(timer);
  }
  if (addrs.length === 0) {
    return { allowed: false, reason: `Could not resolve ${hostname}; private network proxying is blocked, so unresolvable hosts are refused.` };
  }
  if (addrs.some((a) => isPrivateHost(a))) {
    return { allowed: false, reason: `${hostname} resolves to a private address, and private network proxying is blocked for this secret.` };
  }
  return { allowed: true };
}

/** Pathname of the caller-written URL, or "" when it does not parse. */
function auditTargetPath(call: ProxyCall): string {
  try { return new URL(call.auditUrl).pathname; } catch { return ""; }
}

function withExtra(call: ProxyCall, metadata: Record<string, string>): Record<string, string> {
  // Extra first: Gatehouse's own keys (reason, target_*, status, ...) always win.
  return call.auditExtra ? { ...call.auditExtra, ...metadata } : metadata;
}

/** Same predicates enforceProxyGates uses for per-secret limits and approval. */
function secretNeedsGate(meta: { metadata?: Record<string, string> } | null): boolean {
  if (meta?.metadata?.requires_approval === "true") return true;
  const raw = meta?.metadata?.rate_limit_per_minute;
  const perMinute = raw ? parseInt(raw, 10) : NaN;
  return Number.isFinite(perMinute) && perMinute > 0;
}

function deny(denial: ProxyDenial): ProxyAuthorization {
  return { ok: false, denial };
}

export async function authorizeProxyCall(deps: ProxyDeps, call: ProxyCall): Promise<ProxyAuthorization> {
  const { secrets, policies, audit } = deps;
  const { auth, sourceIp, secretPaths } = call;
  const targetPath = auditTargetPath(call);

  // 1. Policy: proxy capability on every referenced secret.
  for (const path of secretPaths) {
    if (!policies.check(auth.policies, path, "proxy")) {
      audit.log({
        identity: auth.identity,
        action: call.auditAction,
        path,
        source_ip: sourceIp,
        metadata: withExtra(call, { target_url: call.auditUrl, target_path: targetPath, reason: "policy_denied" }),
        success: false,
      });
      return deny({ code: "policy_denied", path });
    }
  }

  // 1b. Placement: a secret restricted by allowed_placements may only be
  // injected where the metadata says (BRA-164). Checked before any value is
  // resolved, gates are counted, or anything is sent.
  for (const path of secretPaths) {
    const raw = secrets.getMeta(path)?.metadata?.allowed_placements;
    if (!raw) continue;
    const allowed = new Set(splitList(raw));
    if (allowed.size === 0) continue;
    const used = call.placements?.[path];
    const bad: Placement | "undeclared" | undefined = used ? used.find((p) => !allowed.has(p)) : "undeclared";
    if (bad) {
      audit.log({
        identity: auth.identity,
        action: call.auditAction,
        path,
        source_ip: sourceIp,
        metadata: withExtra(call, {
          target_url: call.auditUrl,
          target_path: targetPath,
          reason: "placement_blocked",
          placement: bad,
          allowed_placements: raw,
        }),
        success: false,
      });
      return deny({ code: "placement_blocked", path, placement: bad });
    }
  }

  // 2. Gates: per-AppRole rate limits, per-secret rate limits, approval.
  // Denials come back already audited. Without a limiter, lease manager,
  // and db the gates cannot run: fail closed if any referenced secret needs
  // one, otherwise skip (AppRole-level limits are then not evaluated).
  let roleId = "";
  let leaseIds: Record<string, string> = {};
  if (!(deps.rateLimiter && deps.leases && deps.db)) {
    const gated = secretPaths.find((p) => secretNeedsGate(secrets.getMeta(p)));
    if (gated !== undefined) {
      audit.log({
        identity: auth.identity,
        action: call.auditAction,
        path: gated,
        source_ip: sourceIp,
        metadata: withExtra(call, { target_url: call.auditUrl, target_path: targetPath, reason: "gates_unavailable" }),
        success: false,
      });
      return deny({ code: "gates_unavailable", path: gated });
    }
  } else {
    const gate = enforceProxyGates({
      auth,
      secretPaths,
      sourceIp,
      db: deps.db,
      rateLimiter: deps.rateLimiter,
      leases: deps.leases,
      secrets,
      audit,
      requestId: call.requestId,
      auditExtra: call.auditExtra,
    });
    if (!gate.allowed) return deny({ code: "gate_blocked", gate });
    roleId = gate.roleId;
    leaseIds = gate.leaseIds;
  }

  // 3. Per secret: resolve the value, then check allowed_domains and
  // allowed_path_prefixes against the URL as resolved so far.
  const resolved = new Map<string, string>();
  for (const path of secretPaths) {
    const value = secrets.get(path);
    if (!value) return deny({ code: "secret_not_found", path });
    resolved.set(path, value);

    const resolvedUrl = call.resolveUrl(resolved);
    let parsedResolvedUrl: URL | null = null;
    try { parsedResolvedUrl = new URL(resolvedUrl); } catch { /* invalid URL caught below */ }

    const meta = secrets.getMeta(path);
    const domainList: string[] = meta?.metadata?.allowed_domains ? splitList(meta.metadata.allowed_domains) : [];
    // Fail closed: a secret with no allowed_domains is not proxyable. "*"
    // opts into any host explicitly (BRA-165).
    if (domainList.length === 0 && !call.hostFixedByOperator) {
      audit.log({
        identity: auth.identity,
        action: call.auditAction,
        path,
        source_ip: sourceIp,
        metadata: withExtra(call, { target_url: call.auditUrl, target_path: targetPath, reason: "domain_unset" }),
        success: false,
      });
      return deny({ code: "domain_unset", path });
    }
    if (meta?.metadata?.allowed_domains) {
      const domains: string[] = domainList;
      if (domains.length > 0) {
        const { allowed, hostname } = hostAllowed(resolvedUrl, domains);
        if (!allowed) {
          audit.log({
            identity: auth.identity,
            action: call.auditAction,
            path,
            source_ip: sourceIp,
            metadata: withExtra(call, {
              target_url: call.auditUrl,
              target_path: targetPath,
              hostname,
              reason: "domain_blocked",
              allowed_domains: meta.metadata.allowed_domains,
            }),
            success: false,
          });
          return deny({ code: "domain_blocked", path, hostname });
        }
      }
    }

    if (meta?.metadata?.allowed_path_prefixes) {
      const prefixes: string[] = splitList(meta.metadata.allowed_path_prefixes);
      if (prefixes.length > 0) {
        const resolvedPath = parsedResolvedUrl?.pathname ?? targetPath;
        if (!pathMatchesAnyPrefix(resolvedPath, prefixes)) {
          audit.log({
            identity: auth.identity,
            action: call.auditAction,
            path,
            source_ip: sourceIp,
            metadata: withExtra(call, {
              target_url: call.auditUrl,
              target_path: targetPath,
              reason: "path_prefix_blocked",
              allowed_path_prefixes: meta.metadata.allowed_path_prefixes,
            }),
            success: false,
          });
          return deny({ code: "path_prefix_blocked", path, resolvedPath });
        }
      }
    }
  }

  // 4. Private-network policy, then 5. protocol, on the fully resolved URL.
  const upstreamUrl = call.resolveUrl(resolved);
  let parsedUpstream: URL;
  try {
    parsedUpstream = new URL(upstreamUrl);
  } catch {
    return deny({ code: "invalid_url" });
  }
  let ssrf = checkPrivateNetworkPolicy(parsedUpstream.hostname, secretPaths, (p) => secrets.getMeta(p));
  if (ssrf.allowed) {
    // The literal hostname passed. When the private-network block applies,
    // a DNS name is resolved and every address checked, so a public name
    // that points at a private address is refused too (BRA-36).
    ssrf = await checkResolvedAddresses(parsedUpstream.hostname, secretPaths, (p) => secrets.getMeta(p), deps.resolveHost ?? defaultResolve);
  }
  if (!ssrf.allowed) {
    audit.log({
      identity: auth.identity,
      action: call.auditAction,
      path: secretPaths.join(","),
      source_ip: sourceIp,
      metadata: withExtra(call, { target_host: parsedUpstream.hostname, target_path: targetPath, reason: "ssrf_blocked" }),
      success: false,
    });
    return deny({ code: "ssrf_blocked", reason: ssrf.reason });
  }
  if (!["http:", "https:"].includes(parsedUpstream.protocol)) {
    return deny({ code: "bad_protocol", protocol: parsedUpstream.protocol });
  }

  const tlsInsecure = secretPaths.some(
    (p) => secrets.getMeta(p)?.metadata?.tls_allow_insecure === "true"
  );

  return { ok: true, resolved, upstreamUrl, leaseIds, roleId, tlsInsecure };
}

/**
 * Counts the call against AppRole and per-secret rate-limit buckets. Call
 * once, when the upstream fetch has been attempted: upstream 4xx/5xx,
 * timeouts, and oversized bodies all count. Pre-forward denials do not.
 */
export function recordProxyCall(deps: ProxyDeps, call: ProxyCall, authz: { roleId: string }): void {
  if (deps.rateLimiter) deps.rateLimiter.recordCall(authz.roleId, call.secretPaths);
}

/**
 * Writes the success or failure audit row and records the pattern. The
 * resolved upstream URL is used only for its hostname: it may carry secret
 * values in its path, so it is never logged.
 */
export function recordProxyOutcome(
  deps: ProxyDeps,
  call: ProxyCall,
  authz: { leaseIds: Record<string, string>; upstreamUrl: string },
  outcome: ProxyOutcome
): void {
  const { auth, sourceIp, secretPaths } = call;
  const targetPath = auditTargetPath(call);

  if (outcome.status === undefined) {
    deps.audit.log({
      identity: auth.identity,
      action: call.auditAction,
      path: secretPaths.join(","),
      source_ip: sourceIp,
      metadata: withExtra(call, outcome.bareFailureRow
        ? { target_url: call.auditUrl, target_path: targetPath }
        : {
            target_url: call.auditUrl,
            target_path: targetPath,
            method: outcome.method,
            reason: outcome.failureReason ?? "unknown",
          }),
      success: false,
    });
    return;
  }

  const meta: Record<string, string> = {
    target_host: new URL(authz.upstreamUrl).hostname,
    target_path: targetPath,
    target_url: call.auditUrl,
    method: outcome.method,
    status: String(outcome.status),
  };
  const leaseIdsList = Object.values(authz.leaseIds);
  if (leaseIdsList.length > 0) meta.lease_id = leaseIdsList.join(",");
  meta.redaction_count = String(outcome.redactionCount ?? 0);
  if (outcome.failureReason) meta.reason = outcome.failureReason;
  // Surface the authorizing lease_id as the top-level audit column when
  // exactly one approval lease gated this call, so the audit UI can filter by
  // lease without parsing metadata. Multi-lease calls keep the comma-joined
  // list in metadata only.
  const topLeaseId = leaseIdsList.length === 1 ? leaseIdsList[0] : undefined;
  deps.audit.log({
    identity: auth.identity,
    action: call.auditAction,
    path: secretPaths.join(","),
    source_ip: sourceIp,
    ...(topLeaseId ? { lease_id: topLeaseId } : {}),
    metadata: withExtra(call, meta),
    // A status with a reason is a response that was cut (byte_cap,
    // idle_timeout, upstream_error, client_abort): not a success. Only
    // passthrough passes both; /v1/proxy and MCP rows are unchanged.
    ...(outcome.failureReason ? { success: false } : {}),
  });

  if (deps.patterns && outcome.pattern) {
    try {
      deps.patterns.record({
        secret_paths: secretPaths,
        method: outcome.method,
        url: outcome.pattern.url,
        request_headers: outcome.pattern.requestHeaderNames,
        request_body: outcome.pattern.requestBody,
        response_status: outcome.status,
        response_body: outcome.pattern.responseBody,
        identity: auth.identity,
      });
    } catch {
      // Pattern recording must never fail a proxy call
    }
  }
}
