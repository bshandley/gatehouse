import type { Context, Next } from "hono";
import { timingSafeEqual } from "crypto";
import type { Database } from "bun:sqlite";
import type { GatehouseConfig } from "../config";
import { createBearerVerifier } from "./verifyBearer";

export interface AuthContext {
  identity: string;
  policies: string[];
  source: "user" | "approle" | "root";
  role_id?: string;
}

/**
 * Constant-time string comparison to prevent timing attacks.
 */
export function safeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  return timingSafeEqual(Buffer.from(a), Buffer.from(b));
}

/**
 * Auth middleware: checks for Bearer token in Authorization header.
 *
 * Supports:
 * - JWT tokens (from OAuth or /v1/auth/token)
 * - Root token (GATEHOUSE_ROOT_TOKEN env var, for bootstrapping)
 *
 * Sets c.set("auth", AuthContext) for downstream handlers.
 *
 * When `db` is provided, every JWT is re-checked on EVERY request: a user
 * JWT against the users table (missing or `enabled = 0` is rejected), an
 * AppRole JWT against app_roles (missing, suspended, or a stale token
 * generation is rejected). Disabling a user, and suspending, deleting or
 * rotating the secret_id of an AppRole, take effect immediately rather than
 * at the end of the 24h JWT TTL. See createBearerVerifier.
 */
export function authMiddleware(config: GatehouseConfig, db?: Database) {
  const verify = createBearerVerifier(config, db);

  return async (c: Context, next: Next) => {
    const authHeader = c.req.header("Authorization");
    if (!authHeader?.startsWith("Bearer ")) {
      return c.json({ error: "Missing or invalid Authorization header", request_id: c.get("requestId") }, 401);
    }

    const result = await verify(authHeader.slice(7), c.get("sourceIp") || "unknown");
    if (!result.ok) {
      return c.json({ error: result.error, request_id: c.get("requestId") }, result.status);
    }
    c.set("auth", result.auth satisfies AuthContext);
    return next();
  };
}
