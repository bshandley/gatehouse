import { Hono } from "hono";
import type { SecretsEngine } from "../secrets/engine";
import type { PolicyEngine } from "../policy/engine";
import { ALL_CAPABILITIES } from "../policy/engine";
import type { AuditLog } from "../audit/logger";
import type { AuthContext } from "../auth/middleware";
import type { PatternEngine } from "../patterns/engine";
import type { DynamicSecretsManager } from "../dynamic/manager";
import { validateSecretMetadata } from "../secrets/metadataValidation";
import { AliasConflictError } from "../secrets/engine";
import { aliasConflictMessage, aliasConflictFromError } from "../secrets/aliasConflict";

const PATH_REGEX = /^[a-zA-Z0-9/_-]+$/;
class BulkConflict extends Error {
  constructor(public readonly path: string) {
    super("alias conflict");
  }
}

const MAX_METADATA_VALUE_SIZE = 1024; // 1KB per value

function validatePath(path: string): string | null {
  if (!path || path.length === 0) return "Path is required";
  if (path.length > 256) return "Path must be under 256 characters";
  if (!PATH_REGEX.test(path)) return "Path must match ^[a-zA-Z0-9/_-]+$";
  return null;
}

/**
 * Parse a .env-style block into key/value pairs.
 * Supports KEY=value, quoted values, blank lines, # comments, and "export KEY=value".
 */
function parseEnvBlock(text: string): { entries: Record<string, string>; errors: string[] } {
  const entries: Record<string, string> = {};
  const errors: string[] = [];
  const lines = text.split(/\r?\n/);
  lines.forEach((raw, i) => {
    let line = raw.trim();
    if (!line || line.startsWith("#")) return;
    if (line.startsWith("export ")) line = line.slice(7).trim();
    const eq = line.indexOf("=");
    if (eq <= 0) {
      errors.push(`line ${i + 1}: missing '=' or empty key`);
      return;
    }
    const key = line.slice(0, eq).trim();
    let val = line.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) {
      errors.push(`line ${i + 1}: invalid key "${key}"`);
      return;
    }
    entries[key] = val;
  });
  return { entries, errors };
}

/** ENV_VAR_NAME → env-var-name (lowercase, underscores to dashes) */
function envKeyToSegment(k: string): string {
  return k.toLowerCase().replace(/_/g, "-");
}

export function bulkSecretsRouter(
  secrets: SecretsEngine,
  policies: PolicyEngine,
  audit: AuditLog
) {
  const router = new Hono();

  // POST /v1/secrets-bulk
  // Body: { prefix?: string, env_text?: string, secrets?: Array<{path,value,metadata?}>, dry_run?: bool }
  router.post("/", async (c) => {
    const auth = c.get("auth") as AuthContext;

    let body: {
      prefix?: string;
      env_text?: string;
      secrets?: Array<{ path: string; value: string; metadata?: Record<string, string> }>;
      dry_run?: boolean;
    };
    try {
      body = await c.req.json();
    } catch {
      return c.json({ error: "Invalid JSON body", request_id: c.get("requestId") }, 400);
    }

    const prefix = (body.prefix || "").replace(/^\/+|\/+$/g, "");
    const items: Array<{ path: string; value: string; metadata?: Record<string, string> }> = [];

    if (body.env_text) {
      const { entries, errors } = parseEnvBlock(body.env_text);
      if (errors.length) {
        return c.json({ error: "env parse errors", details: errors, request_id: c.get("requestId") }, 400);
      }
      for (const [k, v] of Object.entries(entries)) {
        const seg = envKeyToSegment(k);
        const fullPath = prefix ? `${prefix}/${seg}` : seg;
        items.push({ path: fullPath, value: v, metadata: { source: "env_import", env_key: k } });
      }
    }

    if (Array.isArray(body.secrets)) {
      for (const s of body.secrets) {
        if (!s.path || typeof s.value !== "string") {
          return c.json({ error: "each secret needs {path, value}", request_id: c.get("requestId") }, 400);
        }
        const fullPath = prefix ? `${prefix}/${s.path.replace(/^\/+/, "")}` : s.path;
        items.push({ path: fullPath, value: s.value, metadata: s.metadata });
      }
    }

    if (items.length === 0) {
      return c.json({ error: "no secrets to import (provide env_text or secrets)", request_id: c.get("requestId") }, 400);
    }

    // Validate every path + policy up front so we don't half-import.
    for (const it of items) {
      const perr = validatePath(it.path);
      if (perr) {
        return c.json({ error: `${it.path}: ${perr}`, request_id: c.get("requestId") }, 400);
      }
      if (!policies.check(auth.policies, it.path, "write")) {
        return c.json({ error: `${it.path}: write forbidden`, request_id: c.get("requestId") }, 403);
      }
      const checked = validateSecretMetadata(it.metadata);
      if (!checked.ok) {
        return c.json({ error: `${it.path}: ${checked.error}`, request_id: c.get("requestId") }, 400);
      }
      it.metadata = checked.metadata;
    }

    // Aliases must be unique inside the batch and against stored secrets.
    // Nothing is imported on conflict.
    const batchAliases = new Map<string, string>();
    for (const it of items) {
      const alias = it.metadata?.passthrough_alias;
      if (!alias) continue;
      const earlier = batchAliases.get(alias);
      if (earlier !== undefined && earlier !== it.path) {
        const named = policies.check(auth.policies, earlier, "list") ? ` by "${earlier}"` : "";
        return c.json(
          { error: `${it.path}: passthrough_alias is already in use${named}`, request_id: c.get("requestId") },
          409
        );
      }
      batchAliases.set(alias, it.path);
      const msg = aliasConflictMessage(secrets, policies, auth.policies, alias, it.path);
      if (msg) return c.json({ error: `${it.path}: ${msg}`, request_id: c.get("requestId") }, 409);
    }

    if (body.dry_run) {
      return c.json({ dry_run: true, would_import: items.map((i) => i.path) });
    }

    const imported: string[] = [];
    try {
      // One transaction: a failure on the Nth item leaves nothing written.
      secrets.transaction(() => {
        for (const it of items) {
          try {
            secrets.put(it.path, it.value, it.metadata || {});
          } catch (err) {
            if (err instanceof AliasConflictError) {
              throw new BulkConflict(it.path);
            }
            throw err;
          }
          imported.push(it.path);
        }
      });
    } catch (err) {
      if (err instanceof BulkConflict) {
        return c.json({ error: `${err.path}: passthrough_alias is already in use`, request_id: c.get("requestId") }, 409);
      }
      throw err;
    }

    audit.log({
      identity: auth.identity,
      action: "secret.bulk_import",
      source_ip: c.get("sourceIp"),
      metadata: { count: String(imported.length) },
    });

    return c.json({ imported_count: imported.length, paths: imported }, 201);
  });

  return router;
}

export function secretsRouter(
  secrets: SecretsEngine,
  policies: PolicyEngine,
  audit: AuditLog,
  patterns?: PatternEngine,
  dynamic?: DynamicSecretsManager
) {
  const router = new Hono();

  // List secrets (metadata only, no values).
  // Returns every secret (static + dynamic) the caller can use via any
  // capability. Static entries carry kind: "static", dynamic configs carry
  // kind: "dynamic" + provider_type. Agents filter by caps or kind.
  router.get("/", (c) => {
    const auth = c.get("auth") as AuthContext;
    const prefix = c.req.query("prefix") || "";

    const USABLE_CAPS = ["list", "read", "proxy", "lease"] as const;
    const capsFor = (path: string) =>
      ALL_CAPABILITIES.filter((cap) => policies.check(auth.policies, path, cap));

    const allStatic = secrets.list(prefix);
    const staticWithCaps = allStatic.map((s) => ({ s, caps: capsFor(s.path) }));
    const staticResults = staticWithCaps.filter(({ caps }) =>
      USABLE_CAPS.some((cap) => caps.includes(cap))
    );

    const allDynamic = dynamic ? dynamic.listConfigs(prefix) : [];
    const dynamicWithCaps = allDynamic.map((d) => ({ d, caps: capsFor(d.path) }));
    const dynamicResults = dynamicWithCaps.filter(
      ({ caps }) => caps.includes("lease") || caps.includes("admin")
    );

    // Never distinguish "everything was filtered out" from "nothing matched":
    // a 403 there let a caller walk prefixes to enumerate hidden paths
    // (BRA-168). Every call is audited; candidates vs visible makes that
    // kind of probing visible to the operator.
    const totalCandidates = allStatic.length + allDynamic.length;
    const totalVisible = staticResults.length + dynamicResults.length;
    audit.log({
      identity: auth.identity,
      action: "secret.list",
      path: prefix || "*",
      source_ip: c.get("sourceIp"),
      metadata: { candidates: String(totalCandidates), visible: String(totalVisible) },
    });

    const summary = patterns?.summaryByPath();
    const staticEnriched = staticResults.map(({ s, caps }) => {
      const hit = summary?.get(s.path);
      return {
        ...s,
        kind: "static" as const,
        caps,
        pattern_count: hit?.count ?? 0,
        ...(hit ? { top_pattern: hit.top } : {}),
      };
    });
    const dynamicEnriched = dynamicResults.map(({ d, caps }) => ({
      path: d.path,
      kind: "dynamic" as const,
      provider_type: d.provider_type,
      metadata: d.metadata,
      updated_at: d.updated_at,
      caps,
    }));

    const merged = [...staticEnriched, ...dynamicEnriched].sort((a, b) =>
      a.path < b.path ? -1 : a.path > b.path ? 1 : 0
    );

    return c.json({ secrets: merged });
  });

  // Get secret value or metadata.
  // Route /:path{.+}/value does not work reliably in Hono when the path contains
  // slashes (the greedy .+ consumes the /value suffix). Handle both in one route
  // by detecting the /value suffix on the raw path parameter.
  router.get("/:path{.+}", (c) => {
    const auth = c.get("auth") as AuthContext;
    const rawPath = c.req.param("path");

    const isValueRequest = rawPath.endsWith("/value");
    const isVersionsRequest = rawPath.endsWith("/versions");
    const versionMatch = rawPath.match(/^(.+)\/versions\/(\d+)$/);
    let path = rawPath;
    if (isValueRequest) path = rawPath.slice(0, -6);
    else if (isVersionsRequest) path = rawPath.slice(0, -9);
    else if (versionMatch) path = versionMatch[1]!;

    const pathError = validatePath(path);
    if (pathError) {
      return c.json({ error: pathError, request_id: c.get("requestId") }, 400);
    }

    // Metadata-only reads (no /value, /versions, or /versions/N) are gated on
    // any usable capability - proxy/lease/list callers need to see metadata
    // like header_name and allowed_domains to construct requests, without
    // that being grantable as a value read. Raw value reads still require
    // `read` specifically.
    const needsReadCap = isValueRequest || isVersionsRequest || !!versionMatch;
    const allowed = needsReadCap
      ? policies.check(auth.policies, path, "read")
      : policies.check(auth.policies, path, "read") ||
        policies.check(auth.policies, path, "proxy") ||
        policies.check(auth.policies, path, "lease") ||
        policies.check(auth.policies, path, "list");
    if (!allowed) {
      audit.log({
        identity: auth.identity,
        action: isValueRequest ? "secret.reveal_value" : "secret.read_metadata",
        path,
        success: false,
        source_ip: c.get("sourceIp"),
      });
      return c.json({ error: "Forbidden", request_id: c.get("requestId") }, 403);
    }

    if (isValueRequest) {
      const value = secrets.get(path);
      if (value === null) {
        return c.json({ error: "Not found", request_id: c.get("requestId") }, 404);
      }

      audit.log({
        identity: auth.identity,
        action: "secret.reveal_value",
        path,
        source_ip: c.get("sourceIp"),
      });
      secrets.markAccessed(path);

      // Return raw value for exec-based secret providers (e.g. OpenClaw)
      if (c.req.header("Accept") === "text/plain") {
        return c.text(value);
      }
      return c.json({ path, value });
    }

    if (isVersionsRequest) {
      if (!secrets.exists(path)) {
        return c.json({ error: "Not found", request_id: c.get("requestId") }, 404);
      }
      return c.json({ versions: secrets.listVersions(path) });
    }

    if (versionMatch) {
      const v = parseInt(versionMatch[2]!, 10);
      const value = secrets.getVersion(path, v);
      if (value === null) {
        return c.json({ error: "Version not found", request_id: c.get("requestId") }, 404);
      }
      audit.log({
        identity: auth.identity,
        action: "secret.reveal_value",
        path,
        metadata: { version: String(v) },
        source_ip: c.get("sourceIp"),
      });
      secrets.markAccessed(path);
      if (c.req.header("Accept") === "text/plain") return c.text(value);
      return c.json({ path, version: v, value });
    }

    // Metadata only (no value)
    const meta = secrets.getMeta(path);
    if (!meta) {
      return c.json({ error: "Not found", request_id: c.get("requestId") }, 404);
    }
    audit.log({
      identity: auth.identity,
      action: "secret.read_metadata",
      path,
      source_ip: c.get("sourceIp"),
    });
    return c.json(meta);
  });

  // Create or update a secret (or rollback to a prior version)
  router.post("/:path{.+}", async (c) => {
    const auth = c.get("auth") as AuthContext;
    const rawPath = c.req.param("path");

    const isRollback = rawPath.endsWith("/rollback");
    const path = isRollback ? rawPath.slice(0, -9) : rawPath;

    const pathError = validatePath(path);
    if (pathError) {
      return c.json({ error: pathError, request_id: c.get("requestId") }, 400);
    }

    if (!policies.check(auth.policies, path, "write")) {
      audit.log({ identity: auth.identity, action: "secret.write", path, success: false });
      return c.json({ error: "Forbidden", request_id: c.get("requestId") }, 403);
    }

    if (isRollback) {
      let rbBody: { version?: number };
      try {
        rbBody = await c.req.json();
      } catch {
        return c.json({ error: "Invalid JSON body", request_id: c.get("requestId") }, 400);
      }
      const v = rbBody.version;
      if (typeof v !== "number" || v < 1) {
        return c.json({ error: "version (positive integer) is required", request_id: c.get("requestId") }, 400);
      }
      // Archived metadata may predate passthrough validation; never restore it unchecked.
      const archivedMeta = secrets.getVersionMetadata(path, v);
      if (archivedMeta) {
        const vm = validateSecretMetadata(archivedMeta);
        if (!vm.ok) {
          return c.json({ error: `version ${v}: ${vm.error}`, request_id: c.get("requestId") }, 400);
        }
      }
      let result;
      try {
        result = secrets.rollback(path, v);
      } catch (err) {
        if (err instanceof AliasConflictError) {
          const msg = aliasConflictFromError(secrets, policies, auth.policies, err.alias, path);
          return c.json({ error: msg, request_id: c.get("requestId") }, 409);
        }
        throw err;
      }
      if (!result) {
        return c.json({ error: "Version not found", request_id: c.get("requestId") }, 404);
      }
      audit.log({
        identity: auth.identity,
        action: "secret.rollback",
        path,
        metadata: { rolled_back_to: String(v), new_version: String(result.version) },
        source_ip: c.get("sourceIp"),
      });
      return c.json(result);
    }

    let body: { value: string; metadata?: Record<string, string> };
    try {
      body = await c.req.json();
    } catch {
      return c.json({ error: "Invalid JSON body", request_id: c.get("requestId") }, 400);
    }

    if (!body.value || typeof body.value !== "string") {
      return c.json({ error: "Missing 'value' field", request_id: c.get("requestId") }, 400);
    }

    // Validate metadata
    if (body.metadata) {
      if (typeof body.metadata !== "object" || Array.isArray(body.metadata)) {
        return c.json({ error: "metadata must be an object", request_id: c.get("requestId") }, 400);
      }
      for (const [k, v] of Object.entries(body.metadata)) {
        if (typeof v !== "string") {
          return c.json({ error: `metadata value for "${k}" must be a string`, request_id: c.get("requestId") }, 400);
        }
        if (v.length > MAX_METADATA_VALUE_SIZE) {
          return c.json({ error: `metadata value for "${k}" exceeds 1KB limit`, request_id: c.get("requestId") }, 400);
        }
      }
    }

    const checked = validateSecretMetadata(body.metadata);
    if (!checked.ok) {
      return c.json({ error: checked.error, request_id: c.get("requestId") }, 400);
    }

    const conflict = aliasConflictMessage(secrets, policies, auth.policies, checked.metadata?.passthrough_alias, path);
    if (conflict) return c.json({ error: conflict, request_id: c.get("requestId") }, 409);

    let result;
    try {
      result = secrets.put(path, body.value, checked.metadata);
    } catch (err) {
      if (err instanceof AliasConflictError) {
        const msg = aliasConflictFromError(secrets, policies, auth.policies, err.alias, path);
        return c.json({ error: msg, request_id: c.get("requestId") }, 409);
      }
      throw err;
    }

    audit.log({
      identity: auth.identity,
      action: "secret.write",
      path,
      source_ip: c.get("sourceIp"),
    });

    return c.json(result, 201);
  });

  // Update only the metadata of an existing secret (no value rotation).
  router.patch("/:path{.+}", async (c) => {
    const auth = c.get("auth") as AuthContext;
    const path = c.req.param("path");

    const pathError = validatePath(path);
    if (pathError) {
      return c.json({ error: pathError, request_id: c.get("requestId") }, 400);
    }

    if (!policies.check(auth.policies, path, "write")) {
      audit.log({ identity: auth.identity, action: "secret.metadata_update", path, success: false });
      return c.json({ error: "Forbidden", request_id: c.get("requestId") }, 403);
    }

    let body: { metadata?: Record<string, string> };
    try {
      body = await c.req.json();
    } catch {
      return c.json({ error: "Invalid JSON body", request_id: c.get("requestId") }, 400);
    }

    const metadata = body.metadata;
    if (!metadata || typeof metadata !== "object" || Array.isArray(metadata)) {
      return c.json({ error: "metadata (object) is required", request_id: c.get("requestId") }, 400);
    }
    for (const [k, v] of Object.entries(metadata)) {
      if (typeof v !== "string") {
        return c.json({ error: `metadata value for "${k}" must be a string`, request_id: c.get("requestId") }, 400);
      }
      if (v.length > MAX_METADATA_VALUE_SIZE) {
        return c.json({ error: `metadata value for "${k}" exceeds 1KB limit`, request_id: c.get("requestId") }, 400);
      }
    }

    const checked = validateSecretMetadata(metadata);
    if (!checked.ok) {
      return c.json({ error: checked.error, request_id: c.get("requestId") }, 400);
    }

    const conflict = aliasConflictMessage(secrets, policies, auth.policies, checked.metadata.passthrough_alias, path);
    if (conflict) return c.json({ error: conflict, request_id: c.get("requestId") }, 409);

    let result;
    try {
      result = secrets.setMetadata(path, checked.metadata);
    } catch (err) {
      if (err instanceof AliasConflictError) {
        const msg = aliasConflictFromError(secrets, policies, auth.policies, err.alias, path);
        return c.json({ error: msg, request_id: c.get("requestId") }, 409);
      }
      throw err;
    }
    if (!result) {
      return c.json({ error: "Not found", request_id: c.get("requestId") }, 404);
    }

    audit.log({
      identity: auth.identity,
      action: "secret.metadata_update",
      path,
      source_ip: c.get("sourceIp"),
    });

    return c.json(result);
  });

  // Delete a secret
  router.delete("/:path{.+}", (c) => {
    const auth = c.get("auth") as AuthContext;
    const path = c.req.param("path");

    const pathError = validatePath(path);
    if (pathError) {
      return c.json({ error: pathError, request_id: c.get("requestId") }, 400);
    }

    if (!policies.check(auth.policies, path, "delete")) {
      audit.log({ identity: auth.identity, action: "secret.delete", path, success: false });
      return c.json({ error: "Forbidden", request_id: c.get("requestId") }, 403);
    }

    const deleted = secrets.delete(path);
    if (!deleted) {
      return c.json({ error: "Not found", request_id: c.get("requestId") }, 404);
    }

    audit.log({
      identity: auth.identity,
      action: "secret.delete",
      path,
      source_ip: c.get("sourceIp"),
    });

    return c.json({ deleted: true });
  });

  return router;
}
