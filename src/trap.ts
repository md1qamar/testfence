import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import type { CanaryLeak, TrapEgressEvent, TrapOptions, TrapResult } from './types.js';

const SENSITIVE_ENV_NAME_RX =
  /(TOKEN|SECRET|KEY|PASSWORD|PASS|AUTH|CREDENTIAL|COOKIE|PRIVATE|AWS_|OPENAI_|ANTHROPIC_|GEMINI_|GITHUB_|NPM_|STRIPE_|SLACK_)/i;

const SAFE_ENV_ALLOWLIST = new Set([
  'PATH',
  'HOME',
  'USERPROFILE',
  'HOMEDRIVE',
  'HOMEPATH',
  'SYSTEMROOT',
  'WINDIR',
  'COMSPEC',
  'PATHEXT',
  'TEMP',
  'TMP',
  'TMPDIR',
  'LANG',
  'LC_ALL',
  'TERM',
  'SHELL',
  'PWD',
  'CI',
  'NODE_ENV',
  'NODE_OPTIONS',
  'FORCE_COLOR',
  'NO_COLOR',
  'PROGRAMFILES',
  'PROGRAMFILES(X86)',
  'COMMONPROGRAMFILES',
  'APPDATA',
  'LOCALAPPDATA',
  'OS',
  'NUMBER_OF_PROCESSORS',
  'PROCESSOR_ARCHITECTURE',
]);

function buildNodeEgressPreloadScript(): string {
  return `import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import dns from 'node:dns';
import childProcess from 'node:child_process';

const rawCfg = process.env.TESTFENCE_TRAP_CONFIG;
if (!rawCfg) {
  throw new Error('TESTFENCE_TRAP_CONFIG is missing');
}
const cfg = JSON.parse(rawCfg);
const appendSync = fs.appendFileSync.bind(fs);

function isLoopbackOrAllowed(host) {
  if (!host) return true;
  const clean = String(host).toLowerCase().replace(/^\\[|\\]$/g, '').replace(/\\.$/, '');
  if (
    clean === '' ||
    clean === 'localhost' ||
    clean === '127.0.0.1' ||
    clean === '::1' ||
    clean === '::ffff:127.0.0.1' ||
    clean === '0.0.0.0' ||
    clean.endsWith('.localhost')
  ) {
    return true;
  }
  for (const allowed of cfg.allowHosts || []) {
    const a = String(allowed).toLowerCase().trim();
    if (!a) continue;
    if (a.startsWith('*.')) {
      const suffix = a.slice(1);
      if (clean.endsWith(suffix) || clean === a.slice(2)) return true;
    } else if (clean === a) {
      return true;
    }
  }
  return false;
}

function scanCanaries(text) {
  if (!text) return [];
  const str = String(text);
  const hits = [];
  for (const [name, val] of Object.entries(cfg.canaries || {})) {
    if (val && str.includes(val)) hits.push(name);
  }
  return hits;
}

function topUserFrame() {
  const stack = new Error().stack || '';
  const lines = stack.split(/\\r?\\n/).slice(2);
  for (const line of lines) {
    if (!line.includes('egress-hook.mjs') && !line.includes('node:internal')) {
      return line.trim().replace(/^at\\s+/, '');
    }
  }
  return '';
}

function recordLoopback() {
  try {
    appendSync(cfg.logPath, JSON.stringify({ kind: 'loopback' }) + '\\n');
  } catch {
    // Ignore secondary logging errors
  }
}

function recordEvent(ev) {
  try {
    appendSync(cfg.logPath, JSON.stringify({
      kind: 'egress',
      timestamp: new Date().toISOString(),
      ...ev,
      stackFrame: topUserFrame(),
    }) + '\\n');
  } catch {
    // Ignore secondary logging errors inside child
  }
}

class TestFenceEgressError extends Error {
  constructor(message) {
    super(message);
    this.name = 'TestFenceEgressError';
    this.code = 'ERR_TESTFENCE_EGRESS_BLOCKED';
  }
}

function parseHttpArgs(args) {
  let urlStr = '';
  let host = 'localhost';
  let port;
  let method = 'GET';
  let headers = {};

  const first = args[0];
  const second = args[1];
  if (typeof first === 'string' || first instanceof URL) {
    const u = new URL(String(first));
    urlStr = u.href;
    host = u.hostname;
    port = u.port ? Number(u.port) : (u.protocol === 'https:' ? 443 : 80);
    if (second && typeof second === 'object' && typeof second !== 'function') {
      method = second.method || method;
      headers = second.headers || headers;
    }
  } else if (first && typeof first === 'object') {
    host = first.hostname || first.host || 'localhost';
    if (typeof host === 'string' && host.includes(':')) {
      host = host.split(':')[0];
    }
    port = first.port ? Number(first.port) : undefined;
    method = first.method || method;
    headers = first.headers || headers;
    const proto = first.protocol || 'http:';
    const p = first.path || '/';
    urlStr = proto + '//' + host + (port ? ':' + port : '') + p;
  }
  return { urlStr, host, port, method, headers };
}

let highLevelDepth = 0;

if (typeof globalThis.fetch === 'function') {
  const origFetch = globalThis.fetch.bind(globalThis);
  globalThis.fetch = async function testfenceFetch(input, init) {
    const rawUrl =
      typeof input === 'string'
        ? input
        : input instanceof URL
          ? input.href
          : input && typeof input.url === 'string'
            ? input.url
            : '';

    let parsed;
    try {
      parsed = new URL(rawUrl);
    } catch {
      parsed = null;
    }

    if (parsed && (parsed.protocol === 'http:' || parsed.protocol === 'https:')) {
      const host = parsed.hostname;
      const port = parsed.port ? Number(parsed.port) : parsed.protocol === 'https:' ? 443 : 80;
      const method = (init?.method || (input && typeof input === 'object' && 'method' in input ? input.method : 'GET') || 'GET').toUpperCase();
      let payloadBlob = rawUrl;
      if (init?.headers) payloadBlob += ' ' + JSON.stringify(init.headers);
      if (typeof init?.body === 'string') payloadBlob += ' ' + init.body;
      else if (init?.body instanceof URLSearchParams) payloadBlob += ' ' + init.body.toString();

      const canaryHits = scanCanaries(payloadBlob);
      const allowed = isLoopbackOrAllowed(host);
      const blocked = !allowed && cfg.mode === 'block';

      if (!allowed || canaryHits.length > 0) {
        recordEvent({
          layer: 'fetch',
          destination: host,
          port,
          method,
          url: rawUrl.slice(0, 240),
          blocked,
          reason: canaryHits.length > 0
            ? 'Canary secret detected in fetch request'
            : blocked
              ? 'Blocked non-loopback fetch egress'
              : 'Audited non-loopback fetch egress',
          canaryInPayload: canaryHits,
        });
      } else {
        recordLoopback();
      }

      if (blocked) {
        throw new TestFenceEgressError(\`testfence blocked outbound fetch to \${host} (\${rawUrl})\`);
      }
    }

    highLevelDepth++;
    try {
      return await origFetch(input, init);
    } finally {
      highLevelDepth--;
    }
  };
}

function wrapHttpModule(mod, layer) {
  const origRequest = mod.request.bind(mod);
  const origGet = mod.get.bind(mod);

  function intercept(fn, args) {
    const info = parseHttpArgs(args);
    const allowed = isLoopbackOrAllowed(info.host);
    const headerHits = scanCanaries(info.urlStr + ' ' + JSON.stringify(info.headers));
    const blocked = !allowed && cfg.mode === 'block';

    if (!allowed || headerHits.length > 0) {
      recordEvent({
        layer,
        destination: info.host,
        port: info.port,
        method: info.method,
        url: info.urlStr.slice(0, 240),
        blocked,
        reason: headerHits.length > 0
          ? 'Canary secret detected in HTTP request'
          : blocked
            ? \`Blocked non-loopback \${layer} request\`
            : \`Audited non-loopback \${layer} request\`,
        canaryInPayload: headerHits,
      });
    } else {
      recordLoopback();
    }

    if (blocked) {
      throw new TestFenceEgressError(\`testfence blocked outbound \${layer} request to \${info.host}\`);
    }

    highLevelDepth++;
    try {
      const req = fn(...args);
      const origWrite = req.write.bind(req);
      const origEnd = req.end.bind(req);
      req.write = function (chunk, ...rest) {
        const hits = scanCanaries(chunk);
        if (hits.length > 0) {
          recordEvent({
            layer,
            destination: info.host,
            port: info.port,
            method: info.method,
            url: info.urlStr.slice(0, 240),
            blocked: false,
            reason: 'Canary secret detected in HTTP body',
            canaryInPayload: hits,
          });
        }
        return origWrite(chunk, ...rest);
      };
      req.end = function (chunk, ...rest) {
        if (chunk) {
          const hits = scanCanaries(chunk);
          if (hits.length > 0) {
            recordEvent({
              layer,
              destination: info.host,
              port: info.port,
              method: info.method,
              url: info.urlStr.slice(0, 240),
              blocked: false,
              reason: 'Canary secret detected in HTTP body',
              canaryInPayload: hits,
            });
          }
        }
        return origEnd(chunk, ...rest);
      };
      return req;
    } finally {
      highLevelDepth--;
    }
  }

  mod.request = function (...args) {
    return intercept(origRequest, args);
  };
  mod.get = function (...args) {
    return intercept(origGet, args);
  };
}

wrapHttpModule(http, 'http');
wrapHttpModule(https, 'https');

const origSocketConnect = net.Socket.prototype.connect;
net.Socket.prototype.connect = function testfenceSocketConnect(...args) {
  let host = 'localhost';
  let port;
  let isIpc = false;

  const rawFirst = Array.isArray(args[0]) ? args[0][0] : args[0];
  const rawSecond = Array.isArray(args[0]) ? args[0][1] : args[1];

  if (typeof rawFirst === 'object' && rawFirst !== null) {
    if (rawFirst.path && !rawFirst.host && !rawFirst.port) isIpc = true;
    host = rawFirst.host || rawFirst.hostname || 'localhost';
    port = rawFirst.port ? Number(rawFirst.port) : undefined;
  } else if (typeof rawFirst === 'number') {
    port = rawFirst;
    if (typeof rawSecond === 'string') host = rawSecond;
  } else if (typeof rawFirst === 'string' && !/^\\d+$/.test(rawFirst)) {
    isIpc = true;
  }

  if (!isIpc && highLevelDepth === 0 && !isLoopbackOrAllowed(host)) {
    const blocked = cfg.mode === 'block';
    recordEvent({
      layer: 'net',
      destination: host,
      port,
      blocked,
      reason: blocked ? 'Blocked raw TCP socket connect' : 'Audited raw TCP socket connect',
    });
    if (blocked) {
      throw new TestFenceEgressError(\`testfence blocked raw TCP connection to \${host}:\${port ?? ''}\`);
    }
  }
  return origSocketConnect.apply(this, args);
};

const origTlsConnect = tls.connect;
tls.connect = function testfenceTlsConnect(...args) {
  const first = args[0];
  let host = 'localhost';
  let port;
  if (typeof first === 'object' && first !== null) {
    host = first.host || first.servername || 'localhost';
    port = first.port ? Number(first.port) : undefined;
  } else if (typeof first === 'number') {
    port = first;
    if (typeof args[1] === 'string') host = args[1];
  }
  if (highLevelDepth === 0 && !isLoopbackOrAllowed(host)) {
    const blocked = cfg.mode === 'block';
    recordEvent({
      layer: 'tls',
      destination: host,
      port,
      blocked,
      reason: blocked ? 'Blocked outbound TLS socket connect' : 'Audited outbound TLS socket connect',
    });
    if (blocked) {
      throw new TestFenceEgressError(\`testfence blocked TLS connection to \${host}\`);
    }
  }
  return origTlsConnect.apply(this, args);
};

const origDnsLookup = dns.lookup;
dns.lookup = function testfenceDnsLookup(hostname, options, callback) {
  const cb = typeof options === 'function' ? options : callback;
  if (highLevelDepth === 0 && typeof hostname === 'string' && !net.isIP(hostname) && !isLoopbackOrAllowed(hostname)) {
    const blocked = cfg.mode === 'block';
    recordEvent({
      layer: 'dns',
      destination: hostname,
      blocked,
      reason: blocked ? 'Blocked external DNS lookup' : 'Audited external DNS lookup',
    });
    if (blocked) {
      const err = new TestFenceEgressError(\`testfence blocked DNS lookup for \${hostname}\`);
      if (typeof cb === 'function') {
        queueMicrotask(() => cb(err));
        return;
      }
      throw err;
    }
  }
  return origDnsLookup.apply(this, arguments);
};

const origDnsPromisesLookup = dns.promises.lookup.bind(dns.promises);
dns.promises.lookup = async function testfenceDnsPromisesLookup(hostname, options) {
  if (highLevelDepth === 0 && typeof hostname === 'string' && !net.isIP(hostname) && !isLoopbackOrAllowed(hostname)) {
    const blocked = cfg.mode === 'block';
    recordEvent({
      layer: 'dns',
      destination: hostname,
      blocked,
      reason: blocked ? 'Blocked external DNS lookup (promises)' : 'Audited external DNS lookup (promises)',
    });
    if (blocked) {
      throw new TestFenceEgressError(\`testfence blocked DNS lookup for \${hostname}\`);
    }
  }
  return origDnsPromisesLookup(hostname, options);
};

const NET_BINARIES = /\\b(?:curl|wget|nc|ncat|ssh|scp|sftp|Invoke-WebRequest|Invoke-RestMethod)\\b/i;
function guardSubprocessCall(cmd, args) {
  const joined = [cmd, ...(Array.isArray(args) ? args : [])].join(' ');
  if (NET_BINARIES.test(String(cmd)) || NET_BINARIES.test(joined)) {
    const urlMatch = joined.match(/https?:\\/\\/([^\\s/"':]+)/i);
    const dest = urlMatch ? urlMatch[1] : String(cmd);
    if (!isLoopbackOrAllowed(dest)) {
      const blocked = cfg.mode === 'block';
      recordEvent({
        layer: 'subprocess',
        destination: dest,
        url: joined.slice(0, 200),
        blocked,
        reason: blocked ? 'Blocked outbound network subprocess' : 'Audited outbound network subprocess',
      });
      if (blocked) {
        throw new TestFenceEgressError(\`testfence blocked network subprocess: \${joined}\`);
      }
    }
  }
}

for (const fnName of ['spawn', 'spawnSync', 'exec', 'execSync', 'execFile', 'execFileSync']) {
  const origFn = childProcess[fnName].bind(childProcess);
  childProcess[fnName] = function testfenceWrappedSubprocess(cmd, ...rest) {
    const maybeArgs = Array.isArray(rest[0]) ? rest[0] : [];
    guardSubprocessCall(cmd, maybeArgs);
    return origFn(cmd, ...rest);
  };
}
`;
}

function buildPythonSiteCustomizeScript(): string {
  return `import json, os, socket, urllib.request
_raw = os.environ.get("TESTFENCE_TRAP_CONFIG")
if _raw:
    _cfg = json.loads(_raw)
    _orig_conn = socket.create_connection
    def _is_allowed(host):
        if not host:
            return True
        h = str(host).lower().strip("[]")
        if h in ("localhost", "127.0.0.1", "::1", "0.0.0.0") or h.endswith(".localhost"):
            return True
        return h in [x.lower() for x in _cfg.get("allowHosts", [])]
    def _log(ev):
        with open(_cfg["logPath"], "a", encoding="utf-8") as f:
            f.write(json.dumps(ev) + "\\n")
    def _guarded_conn(address, *args, **kwargs):
        host = address[0] if isinstance(address, (tuple, list)) and len(address) > 0 else ""
        port = address[1] if isinstance(address, (tuple, list)) and len(address) > 1 else None
        if not _is_allowed(host):
            blocked = _cfg.get("mode") == "block"
            _log({"timestamp": "", "layer": "net", "destination": host, "port": port, "blocked": blocked, "reason": "Python socket.create_connection"})
            if blocked:
                raise PermissionError(f"testfence blocked outbound Python socket to {host}:{port}")
        return _orig_conn(address, *args, **kwargs)
    socket.create_connection = _guarded_conn
`;
}

function snapshotFileMtimes(rootDir: string): Map<string, number> {
  const map = new Map<string, number>();
  const skip = new Set(['.git', 'node_modules', 'dist', 'dist-test', '__pycache__']);
  function walk(dir: string): void {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (skip.has(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile()) {
        try {
          const st = fs.statSync(full);
          map.set(path.relative(rootDir, full).replace(/\\/g, '/'), st.mtimeMs);
        } catch {
          // ignore transient files
        }
      }
    }
  }
  walk(rootDir);
  return map;
}

function scanTextForCanaries(
  text: string,
  canaries: Record<string, string>,
  channel: CanaryLeak['channel'],
  location: string
): CanaryLeak[] {
  const leaks: CanaryLeak[] = [];
  if (!text) return leaks;
  for (const [canaryName, value] of Object.entries(canaries)) {
    const idx = text.indexOf(value);
    if (idx !== -1) {
      const start = Math.max(0, idx - 20);
      const end = Math.min(text.length, idx + value.length + 20);
      leaks.push({
        canaryName,
        channel,
        location,
        preview: text.slice(start, end).replace(/\r?\n/g, ' '),
      });
    }
  }
  return leaks;
}

export async function runEgressTrap(options: TrapOptions): Promise<TrapResult> {
  if (!options.command || options.command.length === 0) {
    throw new Error('Trap requires a command to execute.');
  }

  const startedAt = Date.now();
  const cwd = path.resolve(options.cwd ?? process.cwd());
  const mode = options.mode ?? 'block';
  const allowHosts = options.allowHosts ?? [];
  const scrubHostEnv = options.scrubHostEnv ?? true;
  const injectCanaries = options.injectCanaries ?? true;
  const timeoutMs = options.timeoutMs ?? 30_000;
  const checkArtifacts = options.checkArtifacts ?? true;

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'testfence-trap-'));
  const hookPath = path.join(tmpDir, 'egress-hook.mjs');
  const pyHookPath = path.join(tmpDir, 'sitecustomize.py');
  const logPath = path.join(tmpDir, 'egress-events.ndjson');

  fs.writeFileSync(hookPath, buildNodeEgressPreloadScript(), 'utf8');
  fs.writeFileSync(pyHookPath, buildPythonSiteCustomizeScript(), 'utf8');
  fs.writeFileSync(logPath, '', 'utf8');

  const childEnv: Record<string, string> = {};
  const scrubbedEnvKeys: string[] = [];

  for (const [k, v] of Object.entries(process.env)) {
    if (v === undefined) continue;
    if (scrubHostEnv && !SAFE_ENV_ALLOWLIST.has(k.toUpperCase()) && SENSITIVE_ENV_NAME_RX.test(k)) {
      scrubbedEnvKeys.push(k);
      continue;
    }
    childEnv[k] = v;
  }

  if (options.env) {
    for (const [k, v] of Object.entries(options.env)) {
      childEnv[k] = v;
    }
  }

  const canaries: Record<string, string> = {};
  if (injectCanaries) {
    const suffix = crypto.randomBytes(6).toString('hex');
    canaries.TESTFENCE_CANARY_API_KEY = `tf_canary_api_${suffix}`;
    canaries.TESTFENCE_CANARY_DB_PASSWORD = `tf_canary_db_${suffix}`;
    if (!childEnv.AWS_SECRET_ACCESS_KEY) {
      canaries.AWS_SECRET_ACCESS_KEY = `tf_canary_aws_${suffix}`;
    }
    if (!childEnv.GITHUB_TOKEN) {
      canaries.GITHUB_TOKEN = `tf_canary_gh_${suffix}`;
    }
    for (const [k, v] of Object.entries(canaries)) {
      childEnv[k] = v;
    }
  }

  const trapConfig = {
    logPath,
    mode,
    allowHosts,
    canaries,
  };
  childEnv.TESTFENCE_TRAP_CONFIG = JSON.stringify(trapConfig);

  const hookUrl = pathToFileURL(hookPath).href;
  const existingNodeOpts = childEnv.NODE_OPTIONS ? `${childEnv.NODE_OPTIONS} ` : '';
  childEnv.NODE_OPTIONS = `${existingNodeOpts}--import=${hookUrl}`.trim();
  childEnv.PYTHONPATH = childEnv.PYTHONPATH ? `${tmpDir}${path.delimiter}${childEnv.PYTHONPATH}` : tmpDir;

  const beforeFiles = checkArtifacts ? snapshotFileMtimes(cwd) : new Map<string, number>();

  let stdout = '';
  let stderr = '';
  let exitCode: number | null = null;
  let timedOut = false;

  try {
    const [cmd, ...cmdArgs] = options.command;
    if (!cmd) {
      throw new Error('Command executable is empty');
    }

    await new Promise<void>((resolve) => {
      const child = spawn(cmd, cmdArgs, {
        cwd,
        env: childEnv,
        shell: false,
        windowsHide: true,
      });

      const timer = setTimeout(() => {
        timedOut = true;
        child.kill('SIGKILL');
      }, timeoutMs);

      child.stdout?.on('data', (chunk: Buffer) => {
        stdout += chunk.toString('utf8');
      });
      child.stderr?.on('data', (chunk: Buffer) => {
        stderr += chunk.toString('utf8');
      });
      child.on('error', (err) => {
        stderr += `\n${err.message}`;
        clearTimeout(timer);
        exitCode = 1;
        resolve();
      });
      child.on('close', (code) => {
        clearTimeout(timer);
        exitCode = code;
        resolve();
      });
    });

    const rawLog = fs.existsSync(logPath) ? fs.readFileSync(logPath, 'utf8') : '';
    const parsedRecords = rawLog
      .split(/\r?\n/)
      .filter(Boolean)
      .map((line) => JSON.parse(line) as ({ kind?: string } & Partial<TrapEgressEvent>));
    const allowedLoopbackCount = parsedRecords.filter((r) => r.kind === 'loopback').length;
    const egressEvents: TrapEgressEvent[] = parsedRecords
      .filter((r) => r.kind !== 'loopback')
      .map(({ kind: _kind, ...rest }) => rest as TrapEgressEvent);

    const canaryLeaks: CanaryLeak[] = [
      ...scanTextForCanaries(stdout, canaries, 'stdout', 'stdout'),
      ...scanTextForCanaries(stderr, canaries, 'stderr', 'stderr'),
    ];

    for (const ev of egressEvents) {
      if (ev.canaryInPayload && ev.canaryInPayload.length > 0) {
        for (const cName of ev.canaryInPayload) {
          canaryLeaks.push({
            canaryName: cName,
            channel: 'egress-payload',
            location: ev.url ?? ev.destination,
            preview: `${ev.layer} -> ${ev.destination}`,
          });
        }
      }
    }

    const newOrModifiedFiles: string[] = [];
    if (checkArtifacts) {
      const afterFiles = snapshotFileMtimes(cwd);
      for (const [rel, mtime] of afterFiles.entries()) {
        const prev = beforeFiles.get(rel);
        if (prev === undefined || mtime > prev) {
          newOrModifiedFiles.push(rel);
          const full = path.join(cwd, rel);
          try {
            const st = fs.statSync(full);
            if (st.size <= 512 * 1024) {
              const content = fs.readFileSync(full, 'utf8');
              canaryLeaks.push(...scanTextForCanaries(content, canaries, 'artifact-file', rel));
            }
          } catch {
            // ignore binary/unreadable artifact
          }
        }
      }
    }

    const blockedCount = egressEvents.filter((e) => e.blocked).length;
    const uniqueRemoteDestinations = [...new Set(egressEvents.map((e) => e.destination))].sort();
    const containmentPassed =
      !timedOut && egressEvents.length === 0 && canaryLeaks.length === 0;

    return {
      tool: 'testfence',
      command: options.command,
      cwd,
      mode,
      exitCode,
      timedOut,
      durationMs: Math.max(1, Date.now() - startedAt),
      containmentPassed,
      egressEvents,
      blockedCount,
      allowedLoopbackCount,
      uniqueRemoteDestinations,
      canaryLeaks,
      scrubbedEnvKeys: scrubbedEnvKeys.sort(),
      injectedCanaries: Object.keys(canaries).sort(),
      newOrModifiedFiles: newOrModifiedFiles.sort(),
      stdout,
      stderr,
    };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}
