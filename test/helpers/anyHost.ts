import type { SecretsEngine } from "../../src/secrets/engine";

/**
 * Since 0.25.0 a secret without allowed_domains cannot be proxied (BRA-165).
 * Suites that test other proxy behaviour (gates, audit rows, limits) use
 * this so their fixture secrets behave like upgraded ones: allowed_domains
 * "*" unless the test sets it. Tests of the domain rules themselves set
 * allowed_domains explicitly and are unaffected.
 */
export function defaultAnyHost<T extends SecretsEngine>(engine: T): T {
  const put = engine.put.bind(engine);
  engine.put = ((path: string, value: string, metadata: Record<string, string> = {}) =>
    put(path, value, "allowed_domains" in metadata ? metadata : { ...metadata, allowed_domains: "*" })) as T["put"];
  return engine;
}
