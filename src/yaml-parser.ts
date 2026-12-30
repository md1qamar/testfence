/**
 * Lightweight line-numbered YAML subset parser tailored for GitHub Actions workflows
 * and Docker Compose manifests without external dependencies.
 */

export type YamlScalar = string | number | boolean | null;

export interface YamlNode {
  kind: 'map' | 'seq' | 'scalar';
  line: number;
  column: number;
  value?: YamlScalar;
  map?: Map<string, YamlNode>;
  seq?: YamlNode[];
}

interface RawLine {
  lineNo: number;
  indent: number;
  raw: string;
  trimmed: string;
}

function stripInlineComment(text: string): string {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === "'" && !inDouble) {
      if (inSingle && text[i + 1] === "'") {
        i++;
        continue;
      }
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle) {
      if (text[i - 1] !== '\\') {
        inDouble = !inDouble;
      }
    } else if (ch === '#' && !inSingle && !inDouble) {
      if (i === 0 || /\s/.test(text[i - 1] ?? '')) {
        return text.slice(0, i).trimEnd();
      }
    }
  }
  return text.trimEnd();
}

export function parseScalar(rawInput: string): YamlScalar {
  const s = stripInlineComment(rawInput).trim();
  if (s === '' || s === 'null' || s === '~') return null;
  if (s === 'true' || s === 'True' || s === 'TRUE') return true;
  if (s === 'false' || s === 'False' || s === 'FALSE') return false;
  if (
    (s.startsWith('"') && s.endsWith('"') && s.length >= 2) ||
    (s.startsWith("'") && s.endsWith("'") && s.length >= 2)
  ) {
    return s.slice(1, -1);
  }
  if (/^-?\d+(\.\d+)?$/.test(s)) {
    const num = Number(s);
    if (Number.isFinite(num)) return num;
  }
  return s;
}

function parseInlineArray(rawInput: string, lineNo: number, column: number): YamlNode {
  const inner = rawInput.slice(1, -1).trim();
  if (!inner) {
    return { kind: 'seq', line: lineNo, column, seq: [] };
  }
  const items: YamlNode[] = [];
  let current = '';
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i]!;
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle && inner[i - 1] !== '\\') inDouble = !inDouble;
    if (ch === ',' && !inSingle && !inDouble) {
      items.push({ kind: 'scalar', line: lineNo, column, value: parseScalar(current) });
      current = '';
    } else {
      current += ch;
    }
  }
  if (current.trim().length > 0) {
    items.push({ kind: 'scalar', line: lineNo, column, value: parseScalar(current) });
  }
  return { kind: 'seq', line: lineNo, column, seq: items };
}

function splitKeyValue(trimmed: string): { key: string; rest: string } | null {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed[i]!;
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle && trimmed[i - 1] !== '\\') inDouble = !inDouble;
    else if (ch === ':' && !inSingle && !inDouble) {
      const next = trimmed[i + 1];
      if (next === undefined || /\s/.test(next)) {
        const rawKey = trimmed.slice(0, i).trim();
        const key =
          (rawKey.startsWith('"') && rawKey.endsWith('"')) ||
          (rawKey.startsWith("'") && rawKey.endsWith("'"))
            ? rawKey.slice(1, -1)
            : rawKey;
        return { key, rest: trimmed.slice(i + 1).trim() };
      }
    }
  }
  return null;
}

function preprocessLines(source: string): RawLine[] {
  const lines = source.split(/\r?\n/);
  const result: RawLine[] = [];
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i]!;
    const trimmedNoComment = stripInlineComment(raw).trim();
    if (!trimmedNoComment || trimmedNoComment === '---' || trimmedNoComment === '...') continue;
    const indentMatch = raw.match(/^(\s*)/);
    const indent = indentMatch ? indentMatch[1]!.replace(/\t/g, '  ').length : 0;
    result.push({
      lineNo: i + 1,
      indent,
      raw,
      trimmed: trimmedNoComment,
    });
  }
  return result;
}

export function parseYamlWithLines(source: string): YamlNode {
  const lines = preprocessLines(source);
  if (lines.length === 0) {
    return { kind: 'map', line: 1, column: 1, map: new Map() };
  }

  let idx = 0;

  function readBlockScalar(parentIndent: number, startLineNo: number): YamlNode {
    const collected: string[] = [];
    const rawAll = source.split(/\r?\n/);
    for (let ln = startLineNo + 1; ln <= rawAll.length; ln++) {
      const lineText = rawAll[ln - 1] ?? '';
      if (lineText.trim() === '') {
        collected.push('');
        continue;
      }
      const indentLen = (lineText.match(/^(\s*)/)?.[1] ?? '').length;
      if (indentLen <= parentIndent) break;
      collected.push(lineText.slice(parentIndent + 2));
      while (idx < lines.length && lines[idx]!.lineNo <= ln) {
        idx++;
      }
    }
    return {
      kind: 'scalar',
      line: startLineNo,
      column: parentIndent + 1,
      value: collected.join('\n').trimEnd(),
    };
  }

  function parseValue(rest: string, lineNo: number, indent: number, column: number): YamlNode {
    if (rest === '|' || rest === '|-' || rest === '>' || rest === '>-') {
      return readBlockScalar(indent, lineNo);
    }
    if (rest.startsWith('[') && rest.endsWith(']')) {
      return parseInlineArray(rest, lineNo, column);
    }
    if (rest !== '') {
      return { kind: 'scalar', line: lineNo, column, value: parseScalar(rest) };
    }
    const next = lines[idx];
    if (!next || next.indent <= indent) {
      return { kind: 'scalar', line: lineNo, column, value: null };
    }
    return parseBlock(next.indent);
  }

  function parseSeq(baseIndent: number): YamlNode {
    const first = lines[idx]!;
    const seq: YamlNode[] = [];

    while (idx < lines.length) {
      const cur = lines[idx]!;
      if (cur.indent < baseIndent) break;
      if (cur.indent > baseIndent) {
        idx++;
        continue;
      }
      if (!cur.trimmed.startsWith('- ') && cur.trimmed !== '-') break;

      const afterDash = cur.trimmed === '-' ? '' : cur.trimmed.slice(2).trim();
      const itemLine = cur.lineNo;
      const itemCol = cur.indent + 1;
      idx++;

      if (afterDash === '') {
        const next = lines[idx];
        if (next && next.indent > baseIndent) {
          seq.push(parseBlock(next.indent));
        } else {
          seq.push({ kind: 'scalar', line: itemLine, column: itemCol, value: null });
        }
        continue;
      }

      const inlineKv = splitKeyValue(afterDash);
      if (inlineKv) {
        const itemMap = new Map<string, YamlNode>();
        const innerIndent = baseIndent + 2;
        itemMap.set(inlineKv.key, parseValue(inlineKv.rest, itemLine, innerIndent, itemCol + 2));

        while (idx < lines.length) {
          const cont = lines[idx]!;
          if (cont.indent < innerIndent) break;
          if (cont.indent === baseIndent && (cont.trimmed.startsWith('- ') || cont.trimmed === '-')) break;
          const kv = splitKeyValue(cont.trimmed);
          if (!kv) {
            idx++;
            continue;
          }
          idx++;
          itemMap.set(kv.key, parseValue(kv.rest, cont.lineNo, cont.indent, cont.indent + 1));
        }
        seq.push({ kind: 'map', line: itemLine, column: itemCol, map: itemMap });
      } else {
        seq.push(parseValue(afterDash, itemLine, baseIndent, itemCol + 2));
      }
    }

    return { kind: 'seq', line: first.lineNo, column: first.indent + 1, seq };
  }

  function parseMap(baseIndent: number): YamlNode {
    const first = lines[idx]!;
    const map = new Map<string, YamlNode>();

    while (idx < lines.length) {
      const cur = lines[idx]!;
      if (cur.indent < baseIndent) break;
      if (cur.indent > baseIndent) {
        idx++;
        continue;
      }
      if (cur.trimmed.startsWith('- ') || cur.trimmed === '-') break;

      const kv = splitKeyValue(cur.trimmed);
      if (!kv) {
        idx++;
        continue;
      }
      idx++;
      map.set(kv.key, parseValue(kv.rest, cur.lineNo, cur.indent, cur.indent + 1));
    }

    return { kind: 'map', line: first.lineNo, column: first.indent + 1, map };
  }

  function parseBlock(baseIndent: number): YamlNode {
    const cur = lines[idx]!;
    if (cur.trimmed.startsWith('- ') || cur.trimmed === '-') {
      return parseSeq(baseIndent);
    }
    return parseMap(baseIndent);
  }

  return parseBlock(lines[0]!.indent);
}

export function getMapChild(node: YamlNode | undefined, key: string): YamlNode | undefined {
  if (!node || node.kind !== 'map' || !node.map) return undefined;
  return node.map.get(key);
}

export function getStringValue(node: YamlNode | undefined): string | undefined {
  if (!node || node.kind !== 'scalar') return undefined;
  if (node.value === null || node.value === undefined) return undefined;
  return String(node.value);
}
