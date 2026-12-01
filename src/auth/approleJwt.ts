import { SignJWT } from "jose";

/**
 * The one way an AppRole JWT is minted (login, refresh, onboard exchange).
 * `gen` is the role's token generation at signing time; the bearer verifier
 * rejects a token whose `gen` no longer matches app_roles.token_gen.
 */
export async function signApproleJwt(
  secret: Uint8Array,
  role: { role_id: string; display_name: string; policies: string[]; ip_allowlist: string[]; token_gen: number }
): Promise<string> {
  return new SignJWT({
    sub: `approle:${role.display_name}`,
    role_id: role.role_id,
    policies: role.policies,
    ip_allowlist: role.ip_allowlist.length > 0 ? role.ip_allowlist : undefined,
    gen: role.token_gen,
  })
    .setProtectedHeader({ alg: "HS256" })
    .setIssuer("gatehouse")
    .setIssuedAt()
    .setExpirationTime("24h")
    .sign(secret);
}

/** A JWT without the claim was issued before generations existed: generation 0. */
export function tokenGeneration(payload: { gen?: unknown }): number {
  return typeof payload.gen === "number" ? payload.gen : 0;
}
