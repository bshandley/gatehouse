# Security hardening 0.25.0: plan

Spec: `docs/superpowers/specs/2026-11-30-security-hardening-0.25-design.md`.
Branch `sec-0.25`, Gitea only until release. Each task: failing test first,
fix, full suite, commit, push to `origin`.

- [x] T1 (BRA-37) `src/auth/requireAdmin.ts`; replace `requireAdmin` in
  `src/api/auth.ts` and `requireAdminIdentity` in `src/api/onboard.ts`,
  `src/api/rotate.ts`. Test: a disabled user's token gets 403 on user
  management, onboard create, rotate create.
- [x] T2 (BRA-166) `token_gen` column; AppRole JWT helper with `gen`;
  verifier and `/refresh` re-check role (exists, not suspended, gen);
  bump on rotate exchange, onboard exchange, suspend. Fix the comment in
  `src/auth/middleware.ts`. Tests: suspended role's live token rejected on
  `/v1/secrets`; old token rejected after rotate exchange, and refresh
  refused; pre-upgrade token without `gen` still accepted.
- [x] T3 (BRA-168) list handler: 200 always, audit with counts. Test: a
  hidden prefix and an empty prefix give the same response; both audited.
- [x] T4 (BRA-167) renew bounds in `LeaseManager.renew` and the route.
  Tests: ttl above granted rejected; expiry clamped at start + 86400;
  renew past the bound refused; caller who lost the capability refused.
- [x] T5 (BRA-164) `allowed_placements`: validation, `ProxyCall.placements`,
  REST/MCP/passthrough classification, `placement_blocked`. UI field.
  Tests per surface.
- [x] T6 (BRA-165) `domain_unset` denial, `*` entry, startup migration,
  passthrough exemption, UI hint. Fix existing tests that proxy without
  domains. Tests: unset denied, `*` allowed, migration stamps only once.
- [x] T7 (BRA-36) async `authorizeProxyCall`, resolver dependency, DNS check
  when the block applies. Tests with a fake resolver.
- [x] T8 Docs (security, integrations, agent reference, skill template),
  CHANGELOG, version 0.25.0, packaging pins, site build. Whole-branch
  review. Release per CLAUDE.md.
