import crypto from 'node:crypto';
import { getRule } from './rules.js';
import type { Finding, Severity } from './types.js';

export interface CredentialMatch {
  kind: 'credential' | 'private-key' | 'db-uri';
  label: string;
  matchText: string;
  start: number;
  end: number;
}

export interface EmailMatch {
  email: string;
  domain: string;
  start: number;
  end: number;
}

export interface EndpointMatch {
  url: string;
  host: string;
  isMetadataIp: boolean;
  start: number;
  end: number;
}

export interface PiiMatch {
  kind: 'pan' | 'ssn';
  value: string;
  start: number;
  end: number;
}

const DEFAULT_SAFE_DOMAINS = [
  'localhost',
  '127.0.0.1',
  '::1',
  '[::1]',
  'example.com',
  'example.org',
  'example.net',
  'test.local',
  'local.test',
  'localhost.localdomain',
];

const SAFE_TEST_CARDS = new Set([
  '4242424242424242',
  '4000000000000002',
  '4111111111111111',
  '5555555555554444',
  '5105105105105100',
  '378282246310005',
  '371449635398431',
  '6011111111111117',
]);

export function makeFinding(params: {
  ruleId: string;
  file: string;
  line: number;
  column: number;
  message: string;
  snippet: string;
  severity?: Severity;
  remediation?: string;
  metadata?: Record<string, string | number | boolean>;
}): Finding {
  const rule = getRule(params.ruleId);
  const trimmedSnippet = params.snippet.trim().slice(0, 180);
  const hashInput = `${params.ruleId}|${params.file}|${params.line}|${params.column}|${trimmedSnippet}`;
  const fingerprint = crypto.createHash('sha256').update(hashInput).digest('hex').slice(0, 16);

  const finding: Finding = {
    ruleId: params.ruleId,
    severity: params.severity ?? rule.severity,
    category: rule.category,
    file: params.file,
    line: params.line,
    column: params.column,
    message: params.message,
    snippet: trimmedSnippet,
    remediation: params.remediation ?? rule.remediation,
    fingerprint,
  };
  if (params.metadata !== undefined) {
    finding.metadata = params.metadata;
  }
  return finding;
}

export function extractHostFromUrl(rawUrl: string): string | null {
  try {
    const parsed = new URL(rawUrl);
    return parsed.hostname.toLowerCase();
  } catch {
    return null;
  }
}

export function isRfc5737TestNet(host: string): boolean {
  return (
    /^192\.0\.2\.\d{1,3}$/.test(host) ||
    /^198\.51\.100\.\d{1,3}$/.test(host) ||
    /^203\.0\.113\.\d{1,3}$/.test(host)
  );
}

export function isMetadataAddress(host: string): boolean {
  const clean = host.toLowerCase().replace(/^\[|\]$/g, '');
  return (
    clean === '169.254.169.254' ||
    clean === 'metadata.google.internal' ||
    clean === 'metadata.goog' ||
    clean === '100.100.100.200'
  );
}

export function isSafeTestHost(host: string, extraAllowed: string[] = []): boolean {
  const clean = host.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (!clean) return true;
  if (DEFAULT_SAFE_DOMAINS.includes(clean)) return true;
  if (
    clean.endsWith('.localhost') ||
    clean.endsWith('.example') ||
    clean.endsWith('.example.com') ||
    clean.endsWith('.example.org') ||
    clean.endsWith('.example.net') ||
    clean.endsWith('.invalid') ||
    clean.endsWith('.test') ||
    clean.endsWith('.local')
  ) {
    return true;
  }
  if (isRfc5737TestNet(clean)) return true;
  for (const allowed of extraAllowed) {
    const norm = allowed.toLowerCase().trim();
    if (!norm) continue;
    if (norm.startsWith('*.')) {
      const suffix = norm.slice(1);
      if (clean.endsWith(suffix) || clean === norm.slice(2)) return true;
    } else if (clean === norm) {
      return true;
    }
  }
  return false;
}

export function shannonEntropy(input: string): number {
  if (input.length === 0) return 0;
  const counts = new Map<string, number>();
  for (const ch of input) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / input.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export function isPlaceholderValue(raw: string): boolean {
  const lower = raw.trim().toLowerCase();
  if (!lower) return true;
  if (
    lower.startsWith('test_dummy_') ||
    lower.startsWith('dummy_') ||
    lower.startsWith('mock_') ||
    lower.startsWith('fake_') ||
    lower.includes('placeholder') ||
    lower.includes('changeme') ||
    lower.includes('your_') ||
    lower.includes('<your') ||
    lower.startsWith('${') ||
    lower.startsWith('{{')
  ) {
    return true;
  }
  if (/^(x+|0+|123456\d*|a+|test[-_]?token|example[-_]?key)$/i.test(lower)) {
    return true;
  }
  return false;
}

const CREDENTIAL_RULES: Array<{
  kind: CredentialMatch['kind'];
  label: string;
  regex: RegExp;
  minEntropy: number;
  ignoreIfSafeHost?: boolean;
}> = [
  {
    kind: 'private-key',
    label: 'Private key block',
    regex: new RegExp('-----BEGIN (?:RSA |EC |OPENSSH |PGP |DSA )?' + 'PRIVATE KEY-----', 'g'),
    minEntropy: 0,
  },
  {
    kind: 'credential',
    label: 'GitHub token',
    regex: new RegExp('\\b(?:gh' + '[pousr]_[A-Za-z0-9]{20,}|github_' + 'pat_[A-Za-z0-9_]{20,})\\b', 'g'),
    minEntropy: 2.5,
  },
  {
    kind: 'credential',
    label: 'AWS access key ID',
    regex: new RegExp('\\b(?:AK' + 'IA|AS' + 'IA)[0-9A-Z]{16}\\b', 'g'),
    minEntropy: 2.2,
  },
  {
    kind: 'credential',
    label: 'Google API key',
    regex: new RegExp('\\bAI' + 'za[0-9A-Za-z_-]{30,}\\b', 'g'),
    minEntropy: 2.8,
  },
  {
    kind: 'credential',
    label: 'Provider secret key (sk-*)',
    regex: new RegExp('\\bsk-(?:proj-|ant-|live_)?[A-Za-z0-9_-]{20,}\\b', 'g'),
    minEntropy: 2.8,
  },
  {
    kind: 'credential',
    label: 'Stripe live key',
    regex: /\b(?:rk_live_|pk_live_)[A-Za-z0-9]{16,}\b/g,
    minEntropy: 2.5,
  },
  {
    kind: 'credential',
    label: 'Slack token',
    regex: /\bxox[baprs]-[A-Za-z0-9-]{12,}\b/g,
    minEntropy: 2.5,
  },
  {
    kind: 'credential',
    label: 'Signed JWT token',
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    minEntropy: 3.0,
  },
  {
    kind: 'db-uri',
    label: 'Database URI with embedded password',
    regex: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis):\/\/[^:\s/@"'`]+:([^@\s/"'`]{4,})@([^\s/"'`:]+(?::\d+)?)/gi,
    minEntropy: 2.0,
    ignoreIfSafeHost: true,
  },
];

export function detectCredentialsInLine(line: string, allowHosts: string[] = []): CredentialMatch[] {
  const matches: CredentialMatch[] = [];
  for (const spec of CREDENTIAL_RULES) {
    spec.regex.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = spec.regex.exec(line)) !== null) {
      const full = m[0];
      if (isPlaceholderValue(full)) continue;
      if (spec.kind === 'db-uri') {
        const pwd = m[1] ?? '';
        const hostPart = (m[2] ?? '').split(':')[0] ?? '';
        if (isPlaceholderValue(pwd)) continue;
        if (spec.ignoreIfSafeHost && isSafeTestHost(hostPart, allowHosts) && pwd.length < 10) continue;
      }
      if (spec.minEntropy > 0 && shannonEntropy(full) < spec.minEntropy) continue;
      matches.push({
        kind: spec.kind,
        label: spec.label,
        matchText: full,
        start: m.index,
        end: m.index + full.length,
      });
    }
  }
  return matches;
}

export function detectUnsafeEmailsInLine(line: string, allowHosts: string[] = []): EmailMatch[] {
  const emailRegex = /\b([A-Za-z0-9._%+-]{2,64})@([A-Za-z0-9.-]+\.[A-Za-z]{2,24})\b/g;
  const results: EmailMatch[] = [];
  let m: RegExpExecArray | null;
  while ((m = emailRegex.exec(line)) !== null) {
    const email = m[0];
    const domain = (m[2] ?? '').toLowerCase();
    // Skip user:password@host segments inside scheme://... URIs
    const prefixSlice = line.slice(Math.max(0, m.index - 80), m.index);
    if (/[a-z0-9+.-]+:\/\/[^\s"'`]*$/i.test(prefixSlice)) continue;
    if (isSafeTestHost(domain, allowHosts)) continue;
    if (domain === 'users.noreply.github.com') continue;
    results.push({
      email,
      domain,
      start: m.index,
      end: m.index + email.length,
    });
  }
  return results;
}

export function detectUnsafeEndpointsInLine(line: string, allowHosts: string[] = []): EndpointMatch[] {
  const matches: EndpointMatch[] = [];
  const urlRegex = /\b(?:https?|wss?|s3):\/\/[^\s"'`)>\]]+/gi;
  let m: RegExpExecArray | null;
  while ((m = urlRegex.exec(line)) !== null) {
    const url = m[0].replace(/[.,;:]+$/, '');
    const host = extractHostFromUrl(url);
    if (!host) continue;
    const isMeta = isMetadataAddress(host);
    if (!isMeta && isSafeTestHost(host, allowHosts)) continue;
    matches.push({
      url,
      host,
      isMetadataIp: isMeta,
      start: m.index,
      end: m.index + url.length,
    });
  }

  const metaBareRegex = /\b169\.254\.169\.254\b/g;
  while ((m = metaBareRegex.exec(line)) !== null) {
    const alreadyCovered = matches.some((em) => m!.index >= em.start && m!.index <= em.end);
    if (!alreadyCovered) {
      matches.push({
        url: '169.254.169.254',
        host: '169.254.169.254',
        isMetadataIp: true,
        start: m.index,
        end: m.index + m[0].length,
      });
    }
  }
  return matches;
}

export function passesLuhn(digits: string): boolean {
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = Number(digits[i]);
    if (!Number.isInteger(n)) return false;
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum > 0 && sum % 10 === 0;
}

export function detectPiiInLine(line: string): PiiMatch[] {
  const results: PiiMatch[] = [];

  // Payment cards (Visa/MC/Amex/Discover style)
  const panRegex = /\b(?:\d[ -]?){13,18}\d\b/g;
  let m: RegExpExecArray | null;
  while ((m = panRegex.exec(line)) !== null) {
    const digits = m[0].replace(/[ -]/g, '');
    if (digits.length < 13 || digits.length > 19) continue;
    if (!/^(?:4\d{12}(?:\d{3})?|5[1-5]\d{14}|3[47]\d{13}|6(?:011|5\d{2})\d{12})$/.test(digits)) {
      continue;
    }
    if (SAFE_TEST_CARDS.has(digits)) continue;
    if (!passesLuhn(digits)) continue;
    results.push({
      kind: 'pan',
      value: m[0],
      start: m.index,
      end: m.index + m[0].length,
    });
  }

  // US SSN format (exclude 000, 666, 9xx area, 00 group, 0000 serial, and 123-45-6789)
  const ssnRegex = /\b(?!000|666|9\d\d)(\d{3})-(?!00)(\d{2})-(?!0000)(\d{4})\b/g;
  while ((m = ssnRegex.exec(line)) !== null) {
    if (m[0] === '123-45-6789') continue;
    results.push({
      kind: 'ssn',
      value: m[0],
      start: m.index,
      end: m.index + m[0].length,
    });
  }

  return results;
}
