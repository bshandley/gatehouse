// Loaded before every test file (see [test] preload in bunfig.toml).
//
// The login, onboarding and rotation rate limiters are module-level state
// keyed by source IP. Bun runs all test files in one process, so without a
// reset the hits one test leaves on an IP count against every later test, in
// every later file, and whether a test sees 429 depends on file order.
import { beforeEach } from "bun:test";
import { _resetRateLimitForTests } from "../src/api/auth";
import { _resetOnboardRateLimits } from "../src/api/onboard";
import { _resetRotateRateLimits } from "../src/api/rotate";
import { _setDefaultResolverForTests } from "../src/proxy/pipeline";

// The proxy resolves hostnames when the private-network block applies
// (BRA-36). Keep the suite offline and deterministic: every name resolves to
// a public address (example.com's) unless a test injects its own
// resolver through ProxyDeps.resolveHost.
_setDefaultResolverForTests(async () => ["93.184.216.34"]);

beforeEach(() => {
  _resetRateLimitForTests();
  _resetOnboardRateLimits();
  _resetRotateRateLimits();
});
