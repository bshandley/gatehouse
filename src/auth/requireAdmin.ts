import type { Database } from "bun:sqlite";
import type { GatehouseConfig } from "../config";
import { createBearerVerifier } from "./verifyBearer";

export type AdminCheck = { ok: true; identity: string } | { ok: false; identity: "" };

/**
 * Admin gate for routers mounted before the auth middleware (/v1/auth,
 * /v1/onboard, /v1/rotate). Built on the same bearer verifier as the
 * middleware, so a token the middleware rejects (disabled or deleted user,
 * suspended or rotated AppRole, TOTP-pending, wrong source IP) is rejected
 * here too. Then requires the "admin" policy.
 */
export function createAdminCheck(
  config: Pick<GatehouseConfig, "jwtSecret">,
  db: Database
): (c: any) => Promise<AdminCheck> {
  const verify = createBearerVerifier(config, db);
  return async (c) => {
    const header = c.req.header("Authorization");
    if (!header?.startsWith("Bearer ")) return { ok: false, identity: "" };
    const result = await verify(header.slice(7), c.get("sourceIp") || "unknown");
    if (!result.ok || !result.auth.policies.includes("admin")) return { ok: false, identity: "" };
    return { ok: true, identity: result.auth.identity || "admin" };
  };
}
