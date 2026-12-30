---
name: testfence
description: Audit and isolate testing environments against unauthorized outbound egress, leaked credentials/PII in fixtures, and CI artifact/PR-secret exfiltration. Use whenever writing or modifying tests, fixtures, .env.test* files, Docker Compose test stacks, or GitHub Actions workflows.
---

# testfence Skill

Run `testfence` before committing new tests, fixtures, mocks, or CI workflows to prevent unauthorized data exfiltration from testing environments.

## Core Workflow

1. **Static Test-Environment Audit**
   Scan test files (JS/TS/Python), fixtures, `.env.test*`, Docker Compose files, and `.github/workflows/*.yml`:
   ```bash
   npx testfence audit . --format text
   ```
   Export SARIF 2.1.0 for CI code scanning with `--format sarif --out testfence.sarif`.

2. **Execute Tests Inside the Live Egress & Canary Trap**
   Run your test suite with scrubbed host credentials, synthetic canary secrets, and non-loopback network interception:
   ```bash
   npx testfence trap --mode block -- npm test
   ```
   Any outbound `fetch`, `http`, `https`, `net`, `tls`, `dns`, or `curl`/`wget` call to a non-loopback host is blocked and logged, and stdout/stderr/artifacts are checked for leaked canary tokens.

3. **Scrub Test Fixtures & Env Files Deterministically**
   Preview or rewrite real-looking tokens, personal emails, Luhn-valid card numbers, SSNs, and production URLs into RFC 2606 / RFC 5737 synthetic values:
   ```bash
   npx testfence sanitize .
   npx testfence sanitize . --write
   ```

4. **Gate Pull Requests Against a Baseline**
   Prevent new exfiltration vectors from landing in PRs without breaking on legacy debt:
   ```bash
   npx testfence diff .testfence-baseline.json .
   ```

5. **Install a Zero-Dependency Egress Guard**
   Generate a drop-in loopback-only network guard for Node (`test-egress-guard.mjs`) or pytest (`conftest.py`):
   ```bash
   npx testfence init-guard --target node --out test/test-egress-guard.mjs
   ```
