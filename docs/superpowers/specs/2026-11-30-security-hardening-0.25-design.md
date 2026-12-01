# Security hardening (0.25.0)

Status: approved 2026-11-30. Source: an external security report against
0.24.1, verified by code reading. Linear BRA-36, BRA-37, BRA-164..168.

Seven fixes. Two change defaults (placements, domains); the decisions are
recorded below.

## 1. One admin check for pre-middleware routers (BRA-37)

`/v1/auth`, `/v1/onboard` and `/v1/rotate` are mounted before the auth
middleware and each carried its own copy of "is this an admin token". None
re-checked `users.enabled`, so a disabled admin's live JWT kept admin there.

Fix: `src/auth/requireAdmin.ts` builds on `createBearerVerifier(config, db)`
and adds the admin-policy check. All three routers use it. A token that the
middleware would reject is rejected here too.

## 2. Secret placements (BRA-164)

A `{{secret:...}}` in a URL or body can be returned by an upstream that
transforms its input. The scrubber cannot catch that and must stay
content-independent, so the control is at injection time.

New metadata key `allowed_placements`: a comma list over `header`, `url`,
`body`. Unset means any placement (decision: opt-in, default open, no
break). Each surface tells the pipeline where each secret is used:

- REST and MCP proxy: template in a header value, `inject`, `auto_inject`
  are `header`; a template in the URL is `url`; in the body is `body`.
- Passthrough: always `header`.

`authorizeProxyCall` denies with `placement_blocked` before any value is
resolved into the request. Validated on write. UI: a field in the advanced
section.

## 3. allowed_domains fails closed (BRA-165)

Decision: fail closed, grandfather existing secrets.

- A secret with no `allowed_domains` cannot be proxied: `domain_unset`
  denial.
- `*` is a valid entry and means any host. It is shown as unrestricted.
- A one-shot startup migration stamps `allowed_domains: *` onto every
  existing secret that lacks it, so upgrades do not break. A settings row
  marks it done; secrets created afterwards are not stamped.
- Passthrough aliases are exempt from `domain_unset`: their host is fixed by
  the operator's `upstream_url`, which the agent cannot change. If
  `allowed_domains` is set on an alias it still applies.

## 4. AppRole token generation (BRA-166)

`app_roles.token_gen INTEGER DEFAULT 0`. AppRole JWTs carry `gen`. The
bearer verifier re-checks every AppRole JWT (one primary-key read): role
exists, not suspended, `gen` equals `token_gen` (a missing claim counts as
0, so tokens issued before the upgrade keep working until a bump). The
generation is bumped on secret_id rotation (rotate and onboard exchange)
and on suspension. `/refresh` applies the same check. This replaces the
documented "suspension takes effect at next refresh" model.

## 5. Lease renewal bounds (BRA-167)

- `ttl_seconds` is the granted TTL and is no longer overwritten by renew.
- A renew may not ask for more than the granted TTL (default: the granted
  TTL).
- A lease cannot be extended past its start (`approved_at`, else
  `created_at`) plus `max_lease_ttl` (86400 s). The new expiry is clamped
  to that bound; once it is reached, renew fails and a new lease or
  approval is needed.
- The caller must still hold `lease` or `proxy` on the path (or be admin).

## 6. Secret list oracle (BRA-168)

`GET /v1/secrets` returns 200 with whatever is visible, never 403 for
"candidates existed but were filtered". Every list call is audited, with
`candidates` and `visible` counts in metadata so probing shows up. The MCP
list tool already behaved this way.

## 7. DNS-aware private-network block (BRA-36)

When the private-network block applies (global
`GATEHOUSE_PROXY_ALLOW_PRIVATE=false` or a secret with `allow_private=false`,
without a per-secret `allow_private=true`), a hostname that is not an IP
literal is resolved and every address is checked. Any private address, or a
failed lookup, denies. `authorizeProxyCall` becomes async; the resolver is
injectable for tests.

Residual: the fetch does its own lookup. Bun's DNS cache narrows the window
but does not pin the address, so a rebinding attacker with a very short TTL
remains a documented residual risk. Lease webhooks are operator-configured
and out of scope.

## Release

0.25.0 (minor: a default changed). CHANGELOG calls out the domain migration,
`*`, `allowed_placements`, and the AppRole generation.
