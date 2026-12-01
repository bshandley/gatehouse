import { jwtVerify } from "jose";
import type { Database } from "bun:sqlite";
import type { GatehouseConfig } from "../config";
import { ipMatchesAllowlist } from "./cidr";
import { type AuthContext, safeEqual } from "./middleware";
import { tokenGeneration } from "./approleJwt";

export type BearerResult =
  | { ok: true; auth: AuthContext }
  | { ok: false; status: 401 | 403; error: string };

/**
 * The one implementation of "is this bearer token valid, and who is it".
 * Used by the HTTP auth middleware and by the stdio MCP entry, so a token
 * means the same thing on every surface.
 *
 * Accepts the root token (GATEHOUSE_ROOT_TOKEN, read once when the verifier
 * is created) and Gatehouse JWTs. When `db` is given, a user JWT is re-checked
 * against the users table and an AppRole JWT against app_roles on every call,
 * so disabling or deleting a user, and suspending, deleting or rotating an
 * AppRole, take effect immediately rather than at the end of the JWT's
 * lifetime.
 */
export function createBearerVerifier(
  config: Pick<GatehouseConfig, "jwtSecret">,
  db?: Database
): (token: string, sourceIp: string) => Promise<BearerResult> {
  const rootToken = process.env.GATEHOUSE_ROOT_TOKEN;
  const secret = new TextEncoder().encode(config.jwtSecret);

  return async (token, sourceIp) => {
    // Root token first (for bootstrapping), timing-safe.
    if (rootToken && token.length === rootToken.length && safeEqual(token, rootToken)) {
      return { ok: true, auth: { identity: "root", policies: ["admin"], source: "root" } };
    }

    let payload;
    try {
      ({ payload } = await jwtVerify(token, secret, { issuer: "gatehouse" }));
    } catch {
      return { ok: false, status: 401, error: "Invalid or expired token" };
    }

    // Pre-auth TOTP tokens are only valid for POST /v1/auth/login/totp. Reject
    // them everywhere else so a stolen pre-auth token is not a full token.
    if (payload.purpose === "totp-pending") {
      return { ok: false, status: 401, error: "TOTP verification required" };
    }

    // AppRole JWTs carry role_id in the payload; user JWTs do not.
    const isApprole = typeof payload.role_id === "string";

    // A token minted with an IP allowlist is not usable from outside it.
    // With a db, an AppRole's allowlist is read from its row below instead,
    // so an operator's edit applies to live tokens.
    const tokenAllowlist = payload.ip_allowlist as string[] | undefined;
    if (!(isApprole && db) && Array.isArray(tokenAllowlist) && tokenAllowlist.length > 0) {
      if (!ipMatchesAllowlist(sourceIp || "unknown", tokenAllowlist)) {
        return { ok: false, status: 403, error: "Source IP not permitted for this token" };
      }
    }

    // AppRole JWTs are re-checked against the role on every call (one
    // primary-key read): a deleted role, a suspended role, or a token from
    // before a secret_id rotation or suspension (stale generation) is
    // rejected immediately, not at the end of the 24h TTL.
    // Policies and the IP allowlist also come from the row, not the token,
    // so narrowing a role applies to its live tokens at once.
    let rolePolicies: string[] | null = null;
    if (isApprole && db) {
      const role = db
        .query("SELECT suspended, token_gen, policies, ip_allowlist FROM app_roles WHERE role_id = ?")
        .get(payload.role_id as string) as
        | { suspended: number; token_gen: number; policies: string | null; ip_allowlist: string | null }
        | null;
      if (!role) return { ok: false, status: 401, error: "AppRole no longer exists" };
      if (role.suspended) return { ok: false, status: 403, error: "AppRole is suspended" };
      if (tokenGeneration(payload) !== role.token_gen) {
        return { ok: false, status: 401, error: "Token was revoked; log in again" };
      }
      const allowlist = parseJsonArray(role.ip_allowlist);
      if (allowlist.length > 0 && !ipMatchesAllowlist(sourceIp || "unknown", allowlist)) {
        return { ok: false, status: 403, error: "Source IP not permitted for this AppRole" };
      }
      rolePolicies = parseJsonArray(role.policies);
    }

    if (!isApprole && db) {
      const sub = String(payload.sub || "");
      const username = sub.startsWith("user:") ? sub.slice(5) : null;
      if (!username) {
        return { ok: false, status: 401, error: "Unrecognized user subject" };
      }
      const userRow = db.query("SELECT enabled FROM users WHERE username = ?").get(username) as
        | { enabled: number }
        | null;
      if (!userRow || !userRow.enabled) {
        return { ok: false, status: 401, error: "User account is disabled or removed" };
      }
    }

    return {
      ok: true,
      auth: {
        identity: payload.sub || "unknown",
        policies: rolePolicies ?? ((payload.policies as string[]) || []),
        source: isApprole ? "approle" : "user",
        ...(isApprole ? { role_id: payload.role_id as string } : {}),
      },
    };
  };
}

function parseJsonArray(raw: string | null): string[] {
  if (!raw) return [];
  try {
    const v = JSON.parse(raw);
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
  } catch {
    return [];
  }
}
