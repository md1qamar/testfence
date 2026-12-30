import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { auditFixtureOrEnvFile } from '../src/fixture-auditor.js';
import { generateGuardTemplate, sanitizeContent, sanitizeWorkspaceFixtures } from '../src/sanitizer.js';

function makeValidLuhnPan(prefix15: string): string {
  // Compute Luhn check digit for a 15-digit prefix -> 16-digit PAN
  let sum = 0;
  let alt = true;
  for (let i = prefix15.length - 1; i >= 0; i--) {
    let n = Number(prefix15[i]);
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  const check = (10 - (sum % 10)) % 10;
  return `${prefix15}${check}`;
}

test('auditFixtureOrEnvFile detects credentials, DB URIs, private keys, non-RFC2606 URLs, and PII without misclassifying DB URIs as emails', () => {
  const ghTok = 'ghp_' + 'Zx9Yw8Vu7Ts6Rq5Po4Nm3Lk2Ji';
  const awsTok = 'AKIA' + 'Z9Y8X7W6V5U4T3S2';
  const privKey = '-----BEGIN ' + 'PRIVATE KEY-----';
  const realPan = makeValidLuhnPan('453914880343646');

  const dbUri = 'postgres://' + 'svc_user:Sup3rSecr3tPass@db.internal-corp.net:5432/prod';
  const content = [
    `GITHUB_TOKEN=${ghTok}`,
    `AWS_ACCESS_KEY_ID=${awsTok}`,
    `PRIVATE_KEY="${privKey}"`,
    `DATABASE_URL=${dbUri}`,
    'WEBHOOK=https://events.vendor-cloud.io/hook',
    'EMAIL=john.doe@realcompany.com',
    `CARD=${realPan}`,
    'SSN=521-44-9012',
  ].join('\n');

  const findings = auditFixtureOrEnvFile('.env.test', 'env-test', content);
  assert.equal(findings.filter((f) => f.ruleId === 'TF-CRED-001').length, 4);
  assert.equal(findings.filter((f) => f.ruleId === 'TF-ENDPOINT-001').length, 1);
  // Only EMAIL, CARD, SSN -> NOT DATABASE_URL!
  assert.equal(findings.filter((f) => f.ruleId === 'TF-PII-001').length, 3);
});

test('auditFixtureOrEnvFile ignores placeholder credentials, RFC 2606 emails/URLs, and standard test cards', () => {
  const content = JSON.stringify(
    {
      token: 'test_dummy_token_abc123',
      email: 'alice@example.invalid',
      endpoint: 'https://api.example.com/v1/mock',
      testIp: '192.0.2.10',
      stripeTestCard: '4242424242424242',
      placeholderSsn: '123-45-6789',
    },
    null,
    2
  );

  const findings = auditFixtureOrEnvFile('tests/fixtures/safe.json', 'fixture', content);
  assert.equal(findings.length, 0);
});

test('sanitizeContent and sanitizeWorkspaceFixtures scrub JSON and .env.test cleanly in line order and preserve valid JSON', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'testfence-san-'));
  try {
    fs.mkdirSync(path.join(tmpDir, 'tests', 'fixtures'), { recursive: true });
    const fixturePath = path.join(tmpDir, 'tests', 'fixtures', 'users.json');
    const rawJson = JSON.stringify(
      {
        email: 'jane@privatecorp.org',
        webhook: 'https://hooks.privatecorp.org/event',
        token: 'sk-proj-' + 'AbCdEfGhIjKlMnOpQrStUvWx',
        ssn: '614-22-9102',
      },
      null,
      2
    );
    fs.writeFileSync(fixturePath, rawJson, 'utf8');

    const dryRun = sanitizeWorkspaceFixtures({ rootDir: tmpDir, write: false });
    assert.equal(dryRun.written, false);
    assert.equal(dryRun.filesChanged, 1);
    assert.equal(dryRun.totalReplacements, 4);
    assert.equal(fs.readFileSync(fixturePath, 'utf8'), rawJson);

    const written = sanitizeWorkspaceFixtures({ rootDir: tmpDir, write: true });
    assert.equal(written.written, true);
    const updatedText = fs.readFileSync(fixturePath, 'utf8');
    const parsed = JSON.parse(updatedText) as Record<string, string>;
    assert.match(parsed.email ?? '', /@example\.invalid$/);
    assert.match(parsed.webhook ?? '', /\.example\.invalid$/);
    assert.match(parsed.token ?? '', /^test_dummy_secret_/);
    assert.equal(parsed.ssn, '000-00-0000');

    // Changes are ordered ascending by line number
    const lines = written.files[0]!.changes.map((c) => c.line);
    const sortedLines = [...lines].sort((a, b) => a - b);
    assert.deepEqual(lines, sortedLines);

    // Post-sanitize audit has zero findings
    const reAudit = auditFixtureOrEnvFile('tests/fixtures/users.json', 'fixture', updatedText);
    assert.equal(reAudit.length, 0);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('sanitizeContent replaces DB URIs cleanly without breaking URI shape', () => {
  const res = sanitizeContent('DATABASE_URL=' + 'postgres://' + 'appuser:VerySecret99@prod-db.corp.net:5432/orders');
  assert.equal(res.changes.length, 1);
  assert.equal(res.changes[0]?.kind, 'db-uri');
  assert.equal(res.rewritten, 'DATABASE_URL=postgres://appuser:test_dummy_pw@localhost:5432/orders');
});

test('generateGuardTemplate returns working node and python guard templates', () => {
  const nodeGuard = generateGuardTemplate('node');
  assert.equal(nodeGuard.filename, 'test-egress-guard.mjs');
  assert.match(nodeGuard.content, /testfence guard blocked outbound/);

  const pyGuard = generateGuardTemplate('python');
  assert.equal(pyGuard.filename, 'conftest.py');
  assert.match(pyGuard.content, /socket\.create_connection/);
});
