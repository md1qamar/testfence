import {
  detectCredentialsInLine,
  detectPiiInLine,
  detectUnsafeEmailsInLine,
  detectUnsafeEndpointsInLine,
  makeFinding,
} from './shared-patterns.js';
import type { FileKind, Finding } from './types.js';

export function auditFixtureOrEnvFile(
  relPath: string,
  kind: FileKind,
  content: string,
  allowHosts: string[] = []
): Finding[] {
  const findings: Finding[] = [];
  const lines = content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? '';
    const trimmed = line.trim();
    if (!trimmed) continue;
    if (kind === 'env-test' && trimmed.startsWith('#')) continue;

    // 1. Credentials / private keys / DB URIs
    for (const c of detectCredentialsInLine(line, allowHosts)) {
      findings.push(
        makeFinding({
          ruleId: 'TF-CRED-001',
          file: relPath,
          line: i + 1,
          column: c.start + 1,
          message: `${c.label} found in ${kind} file`,
          snippet: line,
          metadata: { credentialKind: c.kind },
        })
      );
    }

    // 2. Non-reserved / metadata endpoints
    for (const ep of detectUnsafeEndpointsInLine(line, allowHosts)) {
      findings.push(
        makeFinding({
          ruleId: 'TF-ENDPOINT-001',
          severity: ep.isMetadataIp ? 'critical' : 'medium',
          file: relPath,
          line: i + 1,
          column: ep.start + 1,
          message: ep.isMetadataIp
            ? `Cloud metadata IP "${ep.host}" referenced in ${kind} file`
            : `Non-reserved external host "${ep.host}" referenced in ${kind} file`,
          snippet: line,
          metadata: { host: ep.host },
        })
      );
    }

    // 3. PII: non-example emails, Luhn-valid payment cards, SSNs (skip test-config URL/email false noise)
    if (kind === 'fixture' || kind === 'env-test') {
      for (const em of detectUnsafeEmailsInLine(line, allowHosts)) {
        findings.push(
          makeFinding({
            ruleId: 'TF-PII-001',
            file: relPath,
            line: i + 1,
            column: em.start + 1,
            message: `Non-synthetic email domain "@${em.domain}" in ${kind} data`,
            snippet: line,
            metadata: { piiKind: 'email', domain: em.domain },
          })
        );
      }

      for (const pii of detectPiiInLine(line)) {
        findings.push(
          makeFinding({
            ruleId: 'TF-PII-001',
            severity: 'high',
            file: relPath,
            line: i + 1,
            column: pii.start + 1,
            message:
              pii.kind === 'pan'
                ? 'Luhn-valid payment card number present in test fixture'
                : 'SSN-format identifier present in test fixture',
            snippet: line,
            metadata: { piiKind: pii.kind },
          })
        );
      }
    }
  }

  return findings;
}
