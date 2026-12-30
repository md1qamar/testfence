import type { RuleDefinition, Severity } from './types.js';

export const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

export const SEVERITY_WEIGHT: Record<Severity, number> = {
  critical: 25,
  high: 15,
  medium: 7,
  low: 3,
};

export const RULE_CATALOG: readonly RuleDefinition[] = [
  {
    id: 'TF-EGRESS-001',
    title: 'Unmocked outbound network call in test suite',
    category: 'egress',
    severity: 'high',
    description:
      'Test or setup file invokes fetch, http/https, axios, net/tls sockets, dns, WebSocket, or curl/wget toward a non-loopback destination without a mock/interceptor in scope.',
    remediation:
      'Route requests to 127.0.0.1 ephemeral mock servers or install a deterministic interceptor (mock.method, nock, msw) before test execution.',
    cwe: 'CWE-918',
  },
  {
    id: 'TF-EGRESS-002',
    title: 'Network mock bypass enables real outbound egress',
    category: 'egress',
    severity: 'high',
    description:
      'Test network interceptor explicitly permits unmocked outbound traffic via nock.enableNetConnect() or msw onUnhandledRequest: "bypass".',
    remediation:
      'Call nock.disableNetConnect() (allowing only 127.0.0.1) and set msw onUnhandledRequest to "error".',
    cwe: 'CWE-862',
  },
  {
    id: 'TF-EGRESS-003',
    title: 'Live telemetry or crash reporter enabled in test environment',
    category: 'telemetry',
    severity: 'medium',
    description:
      'Test setup or configuration initializes Sentry, PostHog, Datadog, Segment, Mixpanel, or remote OTLP exporters without disabling transmission in test mode.',
    remediation:
      'Set enabled: false (or point exporters to a loopback test collector) whenever NODE_ENV === "test" or inside test fixtures.',
    cwe: 'CWE-200',
  },
  {
    id: 'TF-EGRESS-004',
    title: 'Environment dump or secret broadcast from test code',
    category: 'egress',
    severity: 'critical',
    description:
      'Test code serializes process.env or os.environ into logs, files, test artifacts, or network request payloads.',
    remediation:
      'Never serialize raw process.env or os.environ; whitelist specific synthetic test variables instead.',
    cwe: 'CWE-532',
  },
  {
    id: 'TF-CRED-001',
    title: 'Real-format credential or private key in test files or fixtures',
    category: 'credential',
    severity: 'critical',
    description:
      'Test fixture, .env.test*, seed file, or test source embeds a live-format API token, private key block, JWT, or non-placeholder database password.',
    remediation:
      'Replace with clearly prefixed synthetic markers (test_dummy_...) or run `testfence sanitize --write`.',
    cwe: 'CWE-798',
  },
  {
    id: 'TF-ENDPOINT-001',
    title: 'Non-reserved production or cloud-metadata endpoint in test artifact',
    category: 'endpoint',
    severity: 'medium',
    description:
      'Test fixture or config references a non-RFC2606 external host, cloud metadata IP (169.254.169.254), or non-local S3/webhook endpoint.',
    remediation:
      'Use RFC 2606 reserved domains (*.example.com, *.example.invalid, *.test), RFC 5737 test-net IPs, or 127.0.0.1.',
    cwe: 'CWE-200',
  },
  {
    id: 'TF-PII-001',
    title: 'Non-synthetic PII in test fixture or seed data',
    category: 'pii',
    severity: 'high',
    description:
      'Fixture, snapshot, CSV, or SQL seed contains non-example email addresses, Luhn-valid payment card numbers, or SSN-format identifiers.',
    remediation:
      'Replace personal emails with @example.invalid / @example.com addresses and scrub PAN/SSN fields via `testfence sanitize --write`.',
    cwe: 'CWE-359',
  },
  {
    id: 'TF-CI-001',
    title: 'pull_request_target or workflow_run checks out untrusted PR code with secret access',
    category: 'ci-exfil',
    severity: 'critical',
    description:
      'GitHub Actions workflow triggers on pull_request_target/workflow_run and checks out PR head ref/sha, exposing repository secrets to untrusted test code.',
    remediation:
      'Use standard `pull_request` trigger for untrusted code or separate privileged artifact publishing from PR checkout.',
    cwe: 'CWE-284',
  },
  {
    id: 'TF-CI-002',
    title: 'CI workflow exposes secrets via artifact upload, broad permissions, or checkout credentials',
    category: 'ci-exfil',
    severity: 'high',
    description:
      'CI job uploads broad workspace/env files as artifacts, uses write-all permissions, or runs actions/checkout with persist-credentials enabled in PR context.',
    remediation:
      'Scope workflow permissions to `contents: read`, set `persist-credentials: false`, and upload only explicit non-secret test report paths.',
    cwe: 'CWE-522',
  },
  {
    id: 'TF-CI-003',
    title: 'Untrusted GitHub event expression interpolated into shell run block',
    category: 'ci-exfil',
    severity: 'critical',
    description:
      'Workflow shell `run:` script directly interpolates attacker-controlled `${{ github.event... }}` or `${{ github.head_ref }}` expressions.',
    remediation:
      'Pass untrusted event strings via job/step `env:` variables and quote `"$VAR"` inside shell scripts.',
    cwe: 'CWE-78',
  },
  {
    id: 'TF-INFRA-001',
    title: 'Insecure host mount or public socket bind in test container config',
    category: 'infra',
    severity: 'high',
    description:
      'Test Docker Compose or container manifest mounts host credentials (~/.ssh, ~/.aws, docker.sock), binds 0.0.0.0, or runs privileged/host-networked.',
    remediation:
      'Bind test ports strictly to 127.0.0.1, remove host credential/socket mounts, and disable privileged or host network modes.',
    cwe: 'CWE-250',
  },
] as const;

const RULE_MAP = new Map<string, RuleDefinition>(RULE_CATALOG.map((r) => [r.id, r]));

export function getRule(ruleId: string): RuleDefinition {
  const rule = RULE_MAP.get(ruleId);
  if (!rule) {
    throw new Error(`Unknown rule ID: ${ruleId}`);
  }
  return rule;
}
