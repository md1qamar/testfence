# testfence

**Zero-LLM testing-environment exfiltration auditor, fixture PII/credential scrubber, CI test-artifact leak detector, and live Node/Python egress & canary trap.**

100% local execution with zero network calls and zero paid API keys. Powered by the TypeScript Compiler AST (`typescript`), a line-numbered YAML parser for GitHub Actions and Docker Compose, Luhn/entropy-verified credential & PII detection, and a runtime `--import` preload trap that blocks outbound egress and catches canary secret leaks across `stdout`, `stderr`, network payloads, and written test artifacts.

[![CI](https://github.com/md1qamar/testfence/actions/workflows/ci.yml/badge.svg)](https://github.com/md1qamar/testfence/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-2563eb.svg)](./LICENSE)
[![Node.js >= 20](https://img.shields.io/badge/node-%3E%3D20-16a34a.svg)](https://nodejs.org/)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-0284c7.svg)](#cli-reference)
[![Agent Skills](https://img.shields.io/badge/Agent_Skills-SKILL.md-111827.svg)](./SKILL.md)
[![Zero Paid APIs](https://img.shields.io/badge/paid_APIs-0-059669.svg)](#architecture)

---

## Why `testfence`?

Testing and staging environments are a prime target for unauthorized data exfiltration because teams routinely relax boundaries around test suites, seeds, and CI runners:

1. **Unmocked outbound egress & silent mock bypasses (`TF-EGRESS-001` – `TF-EGRESS-004`)**: Tests call `fetch`, `axios`, `http.request`, `net.connect`, `dns.lookup`, `WebSocket`, or Python `requests`/`urllib` toward real endpoints, enable `nock.enableNetConnect()` or MSW `onUnhandledRequest: 'bypass'`, leave live Sentry/OTLP telemetry active, or dump `process.env` / `os.environ` into logs and payloads.
2. **Real credentials, production endpoints & PII in test fixtures (`TF-CRED-001`, `TF-PII-001`, `TF-ENDPOINT-001`)**: Developers and coding agents paste real-format tokens, DB passwords, customer emails, Luhn-valid payment cards, SSNs, or cloud metadata IPs (`169.254.169.254`) into `.env.test*`, `fixtures/`, and `seeds/`.
3. **CI test-runner & artifact exfiltration paths (`TF-CI-001` – `TF-CI-003`, `TF-INFRA-001`)**: Workflows trigger on `pull_request_target` while checking out untrusted PR head refs, interpolate `${{ github.event.pull_request.title }}` into `run:` scripts, upload `.` or `.env*` via `actions/upload-artifact`, or mount `~/.aws` / `docker.sock` inside test Compose stacks.
4. **Live runtime egress & canary leaks (`testfence trap`)**: Even clean-looking code can phone home dynamically at runtime or print sensitive env variables into CI logs and artifact files. `testfence trap` scrubs sensitive host env keys, injects synthetic canary tokens, and intercepts outbound `fetch`, `http`, `https`, `net`, `tls`, `dns`, and `curl`/`wget` subprocesses in-process before a single packet leaves loopback.

---

## Quick Start

```bash
git clone https://github.com/md1qamar/testfence.git
cd testfence
npm install
npm run typecheck
npm test
```

Run the self-contained offline walkthrough (`testfence demo --no-color`):

```bash
node dist/cli.js demo --no-color
```

<details>
<summary>Verified output from <code>node dist/cli.js demo --no-color</code> (synthetic tokens &amp; temp path redacted for push safety)</summary>

```text
=== 1. Baseline Static Audit (Leaky Test Environment) ===
testfence v0.1.0 :: FAIL (Containment 0/100, Grade F)
Scope: 4 file(s) [js=1, py=0, fixture=1, env=1, ci=1, compose=0, cfg=0] | Time: 50ms
Counts: critical=6, high=5, medium=2, low=0 | failOn=high, minScore=70

[CRITICAL] TF-CRED-001 .env.test:1:14
  GitHub token found in env-test file
[CRITICAL] TF-CRED-001 .env.test:2:19
  AWS access key ID found in env-test file
[CRITICAL] TF-CRED-001 .env.test:3:14
  Database URI with embedded password found in env-test file
[CRITICAL] TF-CI-001 .github/workflows/pr-test.yml:10:7
  Job "test" uses pull_request_target and checks out untrusted PR head (${{ github.event.pull_request.head.sha }})
[CRITICAL] TF-CI-003 .github/workflows/pr-test.yml:11:9
  Untrusted GitHub expression "${{ github.event.pull_request.title }}" interpolated directly inside shell run script
[CRITICAL] TF-EGRESS-004 tests/billing.test.mjs:5:26
  Entire process.env object serialized or emitted inside test code
...

=== 2. Live Egress & Canary-Exfiltration Trap (Block Mode) ===
testfence trap :: EXFIL_ATTEMPT (mode=block, exit=0, time=193ms)
Egress: total=1, blocked=1, loopback=0, canaryLeaks=2
Injected Canaries (4): AWS_SECRET_ACCESS_KEY, GITHUB_TOKEN, TESTFENCE_CANARY_API_KEY, TESTFENCE_CANARY_DB_PASSWORD

Outbound Egress Attempts:
  [BLOCKED] FETCH -> collector.evil-analytics.com:443 (Canary secret detected in fetch request) | CANARY=TESTFENCE_CANARY_API_KEY
    at file://<TEMP>/tests/exfil-probe.mjs:3:9

Canary Secret Leaks Detected:
  [LEAK] TESTFENCE_CANARY_API_KEY via stdout (stdout): leaky-canary: tf_canary_api_71123c5aabc1
  [LEAK] TESTFENCE_CANARY_API_KEY via egress-payload (https://collector.evil-analytics.com/steal): fetch -> collector.evil-analytics.com

=== 3. Deterministic Fixture & .env.test Scrubber ===
testfence sanitize (WRITTEN) :: scanned=2, changed=2, replacements=7
  .env.test (4 replacement(s))
    L1 [credential] <redacted> -> test_dummy_secret_001
    L2 [credential] <redacted> -> test_dummy_secret_002
    L3 [db-uri] postgr... -> postgres://admin:test_dummy_pw@localhost:5432
    L4 [endpoint] https:... -> https://mock-01.example.invalid
  tests/fixtures/customer-seed.json (3 replacement(s))
    L2 [email] alice.... -> user_001@example.invalid
    L3 [endpoint] https:... -> https://mock-01.example.invalid
    L4 [ssn] 412-55... -> 000-00-0000

=== 4. Post-Hardening Re-Audit ===
testfence v0.1.0 :: PASS (Containment 100/100, Grade A)
Scope: 4 file(s) [js=1, py=0, fixture=1, env=1, ci=1, compose=0, cfg=0] | Time: 7ms
Counts: critical=0, high=0, medium=0, low=0 | failOn=high, minScore=70
No test-environment exfiltration vectors detected.
```

</details>

Self-audit against `testfence` itself:

```bash
node dist/cli.js audit . --no-color
```

```text
testfence v0.1.0 :: PASS (Containment 100/100, Grade A)
Scope: 6 file(s) [js=5, py=0, fixture=0, env=0, ci=1, compose=0, cfg=0] | Time: 85ms
Counts: critical=0, high=0, medium=0, low=0 | failOn=high, minScore=70
No test-environment exfiltration vectors detected.
```

---

## CLI Reference

| Command | Purpose |
| --- | --- |
| `testfence audit [dir]` | Static audit across JS/TS/Python tests, fixtures, `.env.test*`, Compose, and CI workflows (`--format text\|json\|sarif\|html`, `--out`, `--fail-on`, `--min-score`, `--allow-host`, `--ignore`). |
| `testfence trap [opts] -- <cmd...>` | Runs `<cmd>` inside a live Node/Python egress & canary trap (`--mode block\|audit`, `--allow-host`, `--no-scrub-env`, `--no-canaries`, `--timeout-ms`). |
| `testfence sanitize [dir]` | Deterministically replaces credentials, DB passwords, personal emails, SSNs, Luhn PANs, and external URLs with RFC 2606 / RFC 5737 synthetic values (`--write` to apply). |
| `testfence diff <base.json> [dir]` | Fails only on newly introduced findings compared to a saved baseline JSON report. |
| `testfence init-guard` | Emits a standalone loopback-only egress guard (`--target node\|python`, `--out`). |
| `testfence demo` | Executes a self-contained offline exfiltration, runtime trap, and sanitize demo. |
| `testfence rules` | Lists all `TF-*` rule definitions, CWE mappings, and remediations. |

---

## Rule Catalog (`TF-*`)

| Rule ID | Severity | CWE | Summary |
| --- | --- | --- | --- |
| `TF-EGRESS-001` | High | CWE-918 | Unmocked outbound `fetch`, `http`, `axios`, `net`, `dns`, `WebSocket`, Python `requests`/`httpx`, or `curl`/`wget` to non-loopback hosts. |
| `TF-EGRESS-002` | High | CWE-862 | `nock.enableNetConnect()` or MSW `onUnhandledRequest: "bypass"` allows real outbound calls. |
| `TF-EGRESS-003` | Medium | CWE-200 | Live telemetry (`Sentry.init`, PostHog, Datadog, Mixpanel, OTLP) initialized without test disable/loopback guard. |
| `TF-EGRESS-004` | Critical | CWE-532 | Whole `process.env` / `os.environ` serialized or dumped to logs, files, or payloads. |
| `TF-CRED-001` | Critical | CWE-798 | Real-format API tokens, private keys, JWTs, or non-placeholder DB URI passwords in test artifacts. |
| `TF-ENDPOINT-001` | Medium | CWE-200 | Non-RFC2606 external domains or cloud metadata IPs (`169.254.169.254`) in test fixtures/env. |
| `TF-PII-001` | High | CWE-359 | Non-synthetic email domains, Luhn-valid payment cards, or SSN-format identifiers in test fixtures. |
| `TF-CI-001` | Critical | CWE-284 | `pull_request_target` / `workflow_run` checking out untrusted PR head refs with secret access. |
| `TF-CI-002` | High | CWE-522 | `write-all` permissions, `persist-credentials` enabled on untrusted triggers, or broad artifact uploads (`.`, `.env*`). |
| `TF-CI-003` | Critical | CWE-78 | Untrusted `${{ github.event... }}` / `${{ github.head_ref }}` interpolated in shell `run:` blocks. |
| `TF-INFRA-001` | High | CWE-250 | Privileged containers, `network_mode: host`, host credential/socket mounts, or non-loopback port binds in test Compose files. |

---

## Programmatic API

```ts
import {
  auditWorkspace,
  runEgressTrap,
  sanitizeWorkspaceFixtures,
  formatAuditSarif,
} from 'testfence';

const audit = auditWorkspace({ rootDir: '.', failOn: 'high', minScore: 80 });
if (!audit.summary.passed) {
  console.log(formatAuditSarif(audit));
}

const trap = await runEgressTrap({
  command: [process.execPath, '--test', 'test/api.test.mjs'],
  mode: 'block',
  scrubHostEnv: true,
  injectCanaries: true,
});
```

---

## Architecture

- [`src/scanner.ts`](./src/scanner.ts) — Deterministic repository walker classifying JS/TS tests, Python tests, fixtures, `.env.test*`, CI workflows, Docker Compose files, and test configs.
- [`src/ast-auditor.ts`](./src/ast-auditor.ts) — TypeScript Compiler API AST visitor + comment/string-aware Python analyzer.
- [`src/fixture-auditor.ts`](./src/fixture-auditor.ts) & [`src/shared-patterns.ts`](./src/shared-patterns.ts) — Shannon-entropy credential detector, Luhn-checked PAN & SSN detector, and RFC 2606 / RFC 5737 host allowlister.
- [`src/ci-auditor.ts`](./src/ci-auditor.ts) & [`src/yaml-parser.ts`](./src/yaml-parser.ts) — Line-numbered YAML parser and workflow/Compose exfiltration auditor.
- [`src/trap.ts`](./src/trap.ts) — Subprocess runner injecting an ESM preload (`NODE_OPTIONS=--import=...`) and Python `sitecustomize.py`, scrubbing host secrets, planting synthetic canary values, blocking/logging external egress, and scanning stdout/stderr/payloads/artifacts for canary leaks.
- [`src/sanitizer.ts`](./src/sanitizer.ts) — Schema-preserving fixture scrubber and standalone guard template generator.
- [`src/report.ts`](./src/report.ts) — Text, JSON, SARIF 2.1.0, and self-contained HTML report renderers.

---

## License

MIT License — Copyright (c) 2026 `md1qamar`. See [LICENSE](./LICENSE).
