import { Database } from "bun:sqlite";
import { mkdirSync, existsSync } from "node:fs";
import { CREATE_ALIAS_INDEX_SQL, DUPLICATE_ALIASES_SQL } from "../secrets/aliasSql";
import { join } from "node:path";

export function initDB(dataDir: string): Database {
  if (!existsSync(dataDir)) {
    mkdirSync(dataDir, { recursive: true });
  }

  const dbPath = join(dataDir, "gatehouse.db");
  const db = new Database(dbPath, { create: true });

  // WAL mode for concurrent reads
  db.run("PRAGMA journal_mode = WAL");
  db.run("PRAGMA foreign_keys = ON");

  // Secrets table
  db.run(`
    CREATE TABLE IF NOT EXISTS secrets (
      path TEXT PRIMARY KEY,
      encrypted_value BLOB NOT NULL,
      nonce BLOB NOT NULL,
      encrypted_dek BLOB NOT NULL,
      dek_nonce BLOB NOT NULL,
      metadata TEXT DEFAULT '{}',
      version INTEGER DEFAULT 1,
      created_at TEXT DEFAULT (datetime('now')),
      updated_at TEXT DEFAULT (datetime('now')),
      last_accessed_at TEXT
    )
  `);

  // Secret version history (append-only snapshot on every put/delete)
  db.run(`
    CREATE TABLE IF NOT EXISTS secret_versions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      path TEXT NOT NULL,
      version INTEGER NOT NULL,
      encrypted_value BLOB NOT NULL,
      nonce BLOB NOT NULL,
      encrypted_dek BLOB NOT NULL,
      dek_nonce BLOB NOT NULL,
      metadata TEXT DEFAULT '{}',
      archived_at TEXT DEFAULT (datetime('now'))
    )
  `);

  // Leases table
  db.run(`
    CREATE TABLE IF NOT EXISTS leases (
      id TEXT PRIMARY KEY,
      secret_path TEXT NOT NULL,
      identity TEXT NOT NULL,
      ttl_seconds INTEGER NOT NULL,
      created_at TEXT DEFAULT (datetime('now')),
      expires_at TEXT NOT NULL,
      revoked INTEGER DEFAULT 0,
      FOREIGN KEY (secret_path) REFERENCES secrets(path)
    )
  `);

  // Audit log table
  db.run(`
    CREATE TABLE IF NOT EXISTS audit_log (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      timestamp TEXT DEFAULT (datetime('now')),
      identity TEXT NOT NULL,
      action TEXT NOT NULL,
      path TEXT,
      lease_id TEXT,
      source_ip TEXT,
      metadata TEXT DEFAULT '{}',
      success INTEGER DEFAULT 1
    )
  `);

  // Auth tokens (AppRole)
  db.run(`
    CREATE TABLE IF NOT EXISTS app_roles (
      role_id TEXT PRIMARY KEY,
      secret_hash TEXT NOT NULL,
      display_name TEXT NOT NULL,
      policies TEXT DEFAULT '[]',
      created_at TEXT DEFAULT (datetime('now')),
      last_used TEXT
    )
  `);

  // Policies table (UI-managed, supplements YAML-loaded policies)
  db.run(`
    CREATE TABLE IF NOT EXISTS policies (
      name TEXT PRIMARY KEY,
      rules TEXT NOT NULL DEFAULT '[]',
      created_at TEXT DEFAULT (datetime('now')),
      updated_at TEXT DEFAULT (datetime('now'))
    )
  `);

  // Settings table (key-value store for runtime config like SSO)
  db.run(`
    CREATE TABLE IF NOT EXISTS settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL,
      updated_at TEXT DEFAULT (datetime('now'))
    )
  `);

  // Users table (human admin accounts for managing the app)
  db.run(`
    CREATE TABLE IF NOT EXISTS users (
      username TEXT PRIMARY KEY,
      password_hash TEXT NOT NULL,
      display_name TEXT NOT NULL,
      email TEXT,
      role TEXT DEFAULT 'admin',
      enabled INTEGER DEFAULT 1,
      totp_secret TEXT,
      totp_enabled INTEGER DEFAULT 0,
      totp_recovery_codes TEXT,
      created_at TEXT DEFAULT (datetime('now')),
      updated_at TEXT DEFAULT (datetime('now')),
      last_login TEXT
    )
  `);

  // Dynamic secrets config (connection configs for dynamic providers, encrypted at rest)
  db.run(`
    CREATE TABLE IF NOT EXISTS dynamic_secrets (
      path TEXT PRIMARY KEY,
      provider_type TEXT NOT NULL,
      config BLOB NOT NULL,
      created_at TEXT DEFAULT (datetime('now')),
      updated_at TEXT DEFAULT (datetime('now'))
    )
  `);

  // Dynamic leases (track temp credentials created by dynamic providers)
  db.run(`
    CREATE TABLE IF NOT EXISTS dynamic_leases (
      id TEXT PRIMARY KEY,
      path TEXT NOT NULL,
      identity TEXT NOT NULL,
      credential TEXT NOT NULL DEFAULT '{}',
      revocation_handle TEXT NOT NULL,
      provider_type TEXT NOT NULL,
      ttl_seconds INTEGER NOT NULL,
      created_at TEXT DEFAULT (datetime('now')),
      expires_at TEXT NOT NULL,
      revoked INTEGER DEFAULT 0,
      FOREIGN KEY (path) REFERENCES dynamic_secrets(path)
    )
  `);

  // Proxy call patterns (learned from real proxy traffic)
  db.run(`
    CREATE TABLE IF NOT EXISTS proxy_patterns (
      id TEXT PRIMARY KEY,
      secret_path TEXT NOT NULL,
      method TEXT NOT NULL,
      url_template TEXT NOT NULL,
      host TEXT NOT NULL,
      request_headers TEXT DEFAULT '[]',
      request_body_schema TEXT DEFAULT NULL,
      response_status INTEGER DEFAULT 200,
      response_body_schema TEXT DEFAULT NULL,
      recent_outcomes TEXT DEFAULT '[]',
      agents TEXT DEFAULT '[]',
      total_successes INTEGER DEFAULT 0,
      total_failures INTEGER DEFAULT 0,
      pinned INTEGER DEFAULT 0,
      created_at TEXT DEFAULT (datetime('now')),
      updated_at TEXT DEFAULT (datetime('now'))
    )
  `);

  // One-time onboarding tokens (agent bootstrap links)
  db.run(`
    CREATE TABLE IF NOT EXISTS onboarding_tokens (
      id TEXT PRIMARY KEY,
      token_hash TEXT NOT NULL UNIQUE,
      role_id TEXT NOT NULL,
      created_by TEXT NOT NULL,
      label TEXT,
      created_at TEXT DEFAULT (datetime('now')),
      expires_at TEXT NOT NULL,
      consumed_at TEXT,
      creator_ip TEXT,
      consumer_ip TEXT,
      FOREIGN KEY (role_id) REFERENCES app_roles(role_id) ON DELETE CASCADE
    )
  `);
  db.run(
    "CREATE INDEX IF NOT EXISTS idx_onboard_expires ON onboarding_tokens(expires_at) WHERE consumed_at IS NULL"
  );
  db.run("CREATE INDEX IF NOT EXISTS idx_onboard_role ON onboarding_tokens(role_id)");

  // Rotate tokens: one-shot links that swap an existing AppRole's
  // secret_id without changing role_id, policies, or the installed skill.
  // Schema mirrors onboarding_tokens since the lifecycle is identical:
  // operator creates, agent fetches markdown, agent exchanges once.
  db.run(`
    CREATE TABLE IF NOT EXISTS rotate_tokens (
      id TEXT PRIMARY KEY,
      token_hash TEXT NOT NULL UNIQUE,
      role_id TEXT NOT NULL,
      created_by TEXT NOT NULL,
      label TEXT,
      created_at TEXT DEFAULT (datetime('now')),
      expires_at TEXT NOT NULL,
      consumed_at TEXT,
      creator_ip TEXT,
      consumer_ip TEXT,
      FOREIGN KEY (role_id) REFERENCES app_roles(role_id) ON DELETE CASCADE
    )
  `);
  db.run(
    "CREATE INDEX IF NOT EXISTS idx_rotate_expires ON rotate_tokens(expires_at) WHERE consumed_at IS NULL"
  );
  db.run("CREATE INDEX IF NOT EXISTS idx_rotate_role ON rotate_tokens(role_id)");

  // SSO login state (one-shot per /v1/auth/sso/start; reaped at 10 minutes)
  db.run(`
    CREATE TABLE IF NOT EXISTS sso_login_state (
      state          TEXT PRIMARY KEY,
      nonce          TEXT NOT NULL,
      code_verifier  TEXT NOT NULL,
      created_at     INTEGER NOT NULL  -- unix seconds; INTEGER (not TEXT) so the reaper can compare numerically
    )
  `);

  // Migrations: handle schema changes on existing databases
  const userCols = db.query("PRAGMA table_info(users)").all() as { name: string }[];
  const userColNames = userCols.map((c) => c.name);
  if (userColNames.length > 0 && !userColNames.includes("role")) {
    db.run("ALTER TABLE users ADD COLUMN role TEXT DEFAULT 'admin'");
  }
  if (userColNames.length > 0 && !userColNames.includes("totp_secret")) {
    db.run("ALTER TABLE users ADD COLUMN totp_secret TEXT");
  }
  if (userColNames.length > 0 && !userColNames.includes("totp_enabled")) {
    db.run("ALTER TABLE users ADD COLUMN totp_enabled INTEGER DEFAULT 0");
  }
  if (userColNames.length > 0 && !userColNames.includes("totp_recovery_codes")) {
    db.run("ALTER TABLE users ADD COLUMN totp_recovery_codes TEXT");
  }

  // AppRole migrations
  const appRoleCols = db.query("PRAGMA table_info(app_roles)").all() as { name: string }[];
  const appRoleColNames = appRoleCols.map((c) => c.name);
  if (appRoleColNames.length > 0 && !appRoleColNames.includes("suspended")) {
    db.run("ALTER TABLE app_roles ADD COLUMN suspended INTEGER DEFAULT 0");
  }
  if (appRoleColNames.length > 0 && !appRoleColNames.includes("ip_allowlist")) {
    // JSON-encoded array of CIDR strings. Empty/null = no restriction.
    db.run("ALTER TABLE app_roles ADD COLUMN ip_allowlist TEXT");
  }
  if (appRoleColNames.length > 0 && !appRoleColNames.includes("rate_limit_per_minute")) {
    db.run("ALTER TABLE app_roles ADD COLUMN rate_limit_per_minute INTEGER");
  }
  if (appRoleColNames.length > 0 && !appRoleColNames.includes("rate_limit_per_hour")) {
    db.run("ALTER TABLE app_roles ADD COLUMN rate_limit_per_hour INTEGER");
  }
  if (appRoleColNames.length > 0 && !appRoleColNames.includes("rate_limit_per_day")) {
    db.run("ALTER TABLE app_roles ADD COLUMN rate_limit_per_day INTEGER");
  }
  if (appRoleColNames.length > 0 && !appRoleColNames.includes("token_gen")) {
    // Token generation (BRA-166). AppRole JWTs carry it as "gen"; bumping it
    // on secret_id rotation or suspension invalidates every token issued
    // before. A JWT without the claim counts as generation 0.
    db.run("ALTER TABLE app_roles ADD COLUMN token_gen INTEGER NOT NULL DEFAULT 0");
  }

  // Lease migrations: approval lifecycle
  const leaseCols = db.query("PRAGMA table_info(leases)").all() as { name: string }[];
  const leaseColNames = leaseCols.map((c) => c.name);
  if (leaseColNames.length > 0 && !leaseColNames.includes("status")) {
    db.run("ALTER TABLE leases ADD COLUMN status TEXT NOT NULL DEFAULT 'approved'");
  }
  if (leaseColNames.length > 0 && !leaseColNames.includes("justification")) {
    db.run("ALTER TABLE leases ADD COLUMN justification TEXT");
  }
  if (leaseColNames.length > 0 && !leaseColNames.includes("approved_by")) {
    db.run("ALTER TABLE leases ADD COLUMN approved_by TEXT");
  }
  if (leaseColNames.length > 0 && !leaseColNames.includes("approved_at")) {
    db.run("ALTER TABLE leases ADD COLUMN approved_at TEXT");
  }
  if (leaseColNames.length > 0 && !leaseColNames.includes("denied_reason")) {
    db.run("ALTER TABLE leases ADD COLUMN denied_reason TEXT");
  }
  if (leaseColNames.length > 0 && !leaseColNames.includes("request_expires_at")) {
    db.run("ALTER TABLE leases ADD COLUMN request_expires_at TEXT");
  }

  // Secrets migration: last_accessed_at for hygiene/posture (sub-project D).
  // Backfill existing rows to updated_at as a reasonable "last touched" floor.
  const secretCols = db.query("PRAGMA table_info(secrets)").all() as { name: string }[];
  const secretColNames = secretCols.map((c) => c.name);
  if (secretColNames.length > 0 && !secretColNames.includes("last_accessed_at")) {
    db.run("ALTER TABLE secrets ADD COLUMN last_accessed_at TEXT");
    db.run("UPDATE secrets SET last_accessed_at = updated_at WHERE last_accessed_at IS NULL");
  }

  // Passthrough alias: unique across secrets. Metadata was free-form before
  // this key existed, so refuse to build the index (and keep booting) if two
  // rows already share an alias. findByAlias fails closed on such rows.
  const dupes = db.query(DUPLICATE_ALIASES_SQL).all() as { alias: string }[];
  if (dupes.length > 0) {
    for (const d of dupes) {
      console.error(
        `[gatehouse:db] passthrough_alias "${d.alias}" is held by more than one secret; passthrough is disabled for it until the duplicate is removed`
      );
    }
  } else {
    db.run(CREATE_ALIAS_INDEX_SQL);
  }

  // Indexes
  db.run(
    "CREATE INDEX IF NOT EXISTS idx_leases_expires ON leases(expires_at) WHERE revoked = 0"
  );
  db.run(
    "CREATE INDEX IF NOT EXISTS idx_leases_pending ON leases(identity, secret_path, status) WHERE status = 'pending' OR status = 'approved'"
  );
  db.run(
    "CREATE INDEX IF NOT EXISTS idx_secret_versions_path ON secret_versions(path, version DESC)"
  );
  db.run(
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_secret_versions_unique ON secret_versions(path, version)"
  );
  db.run(
    "CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_log(timestamp)"
  );
  db.run("CREATE INDEX IF NOT EXISTS idx_audit_identity ON audit_log(identity)");
  db.run(
    "CREATE INDEX IF NOT EXISTS idx_dynamic_leases_expires ON dynamic_leases(expires_at) WHERE revoked = 0"
  );
  db.run(
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_patterns_lookup ON proxy_patterns(secret_path, method, url_template)"
  );
  db.run(
    "CREATE INDEX IF NOT EXISTS idx_patterns_secret ON proxy_patterns(secret_path)"
  );
  db.run(
    "CREATE INDEX IF NOT EXISTS idx_sso_login_state_created_at ON sso_login_state(created_at)"
  );

  migrateAllowedDomainsWildcard(db);

  return db;
}

/** Settings key marking the 0.25.0 allowed_domains migration as done. */
export const ALLOWED_DOMAINS_MIGRATION_KEY = "migration.allowed_domains_wildcard";

/**
 * 0.25.0 made allowed_domains fail closed: a secret without it cannot be
 * proxied (BRA-165). So that upgrading breaks nothing, every secret that
 * existed before stays as open as it was, now explicitly: allowed_domains
 * "*". Runs once; secrets created afterwards are not stamped. Rows whose
 * metadata is not valid JSON are skipped. Passthrough aliases are stamped
 * too: /p never needed allowed_domains, but the same secret may also be used
 * through /v1/proxy. The version is not bumped: the secret's effective
 * policy is unchanged.
 */
function migrateAllowedDomainsWildcard(db: Database): void {
  // Check and mark inside one transaction, and tolerate a concurrent opener
  // (server and mcp-stdio on the same data dir) having marked it first.
  db.transaction(() => {
    if (db.query("SELECT 1 FROM settings WHERE key = ?").get(ALLOWED_DOMAINS_MIGRATION_KEY)) return;
    // Archived versions too, so a rollback to a pre-upgrade version keeps
    // working as it did.
    for (const table of ["secrets", "secret_versions"]) {
      db.run(
        `UPDATE ${table} SET metadata = json_set(metadata, '$.allowed_domains', '*')
         WHERE json_valid(metadata)
           AND COALESCE(json_extract(metadata, '$.allowed_domains'), '') = ''`
      );
    }
    db.query("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)").run(ALLOWED_DOMAINS_MIGRATION_KEY, new Date().toISOString());
  }).immediate();
}
