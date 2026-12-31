/**
 * CyberShield static analysis engine.
 *
 * Applies the rule catalog to changed code, performs lightweight taint
 * tracking to determine whether attacker-controlled input reaches a sink,
 * scores each result, and produces reviewer-ready code snippets.
 */
import {
  type FileScanInput,
  type RawFinding,
  type RuleDefinition,
  type Severity,
  type SnippetLine,
  type TaintState,
  SEVERITIES,
  SEVERITY_RANK,
} from '../types';
import { rulesForFile } from '../rules';
import { findingFingerprint } from '../utils/hash';

export interface ScanOptions {
  minSeverity?: Severity;
}

export interface ScanFilesResult {
  findings: RawFinding[];
  filesScanned: number;
  linesScanned: number;
}

/** Expressions that carry attacker-controlled data. */
const DIRECT_SOURCE =
  /\b(?:req|request|ctx|context|http_request|exchange)\.(?:body|query|params|headers|cookies|url|path|form)|\b(?:params|query|body|headers|form|cookies)\s*\[|\bprocess\.argv\b|\buser_?input\b|\breadline\b|\bscanner\.next|\bgetParameter\b|\b_GET\s*\[|\b_POST\s*\[|\b_REQUEST\s*\[|\bevent\.(?:query|body|params|headers)|\binput\s*\(|\bos\.environ\b|\bgetenv\s*\(/i;

const SOURCE_PICK =
  /((?:req|request|ctx|context)\.(?:body|query|params|headers|cookies|url|path)|process\.argv|os\.environ|user_?input|input\(\))/i;

const SAFE_GLOBALS = new Set([
  'Math', 'JSON', 'String', 'Number', 'Boolean', 'Array', 'Object', 'Date', 'Buffer', 'console',
  'process', 'window', 'document', 'crypto', 'Date', 'parseInt', 'parseFloat', 'isNaN', 'undefined',
  'null', 'true', 'false', 'require', 'import', 'module', 'exports', 'globalThis', 'Promise', 'Map',
  'Set', 'RegExp', 'Error', 'URL', 'encodeURIComponent', 'decodeURIComponent',
]);

const BASE_SCORE: Record<Severity, number> = { critical: 92, high: 78, medium: 58, low: 34, info: 14 };
const CONF_MULT = { high: 1, medium: 0.9, low: 0.78 } as const;

const IDENT_RE = /[A-Za-z_$][\w$]*/g;

function exprIsTainted(expr: string, tainted: Set<string>): boolean {
  if (DIRECT_SOURCE.test(expr)) return true;
  if (tainted.size === 0) return false;
  const tokens = expr.match(IDENT_RE);
  if (!tokens) return false;
  for (const token of tokens) {
    if (tainted.has(token)) return true;
  }
  return false;
}

/** Split a call argument list on top-level commas, respecting nesting and quotes. */
function splitTopLevelArgs(argList: string): string[] {
  const args: string[] = [];
  let current = '';
  let depth = 0;
  let quote: string | null = null;
  for (let i = 0; i < argList.length; i++) {
    const ch = argList[i];
    if (quote) {
      current += ch;
      if (ch === '\\' && i + 1 < argList.length) {
        current += argList[++i];
      } else if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch;
      current += ch;
      continue;
    }
    if (ch === '(' || ch === '[' || ch === '{') {
      depth++;
      current += ch;
      continue;
    }
    if (ch === ')' || ch === ']' || ch === '}') {
      depth = Math.max(0, depth - 1);
      current += ch;
      continue;
    }
    if (ch === ',' && depth === 0) {
      if (current.trim()) args.push(current.trim());
      current = '';
      continue;
    }
    current += ch;
  }
  if (current.trim()) args.push(current.trim());
  return args;
}

/** Extract parameter identifier names from a JS/TS function parameter list. */
function parseParamNames(paramList: string): string[] {
  return splitTopLevelArgs(paramList).map((raw) => {
    const withoutDefault = raw.split('=')[0].trim();
    const withoutRest = withoutDefault.replace(/^\.\.\./, '').trim();
    const withoutType = withoutRest.split(':')[0].trim().replace(/\?$/, '');
    return /^[A-Za-z_$][\w$]*$/.test(withoutType) ? withoutType : '';
  });
}

/** Extract balanced parenthesised content starting at the index of '('. */
function extractBalancedParens(text: string, openIdx: number): { content: string; endIdx: number } | null {
  if (text[openIdx] !== '(') return null;
  let depth = 0;
  let quote: string | null = null;
  for (let i = openIdx; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (ch === '\\' && i + 1 < text.length) {
        i++;
      } else if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch;
      continue;
    }
    if (ch === '(') depth++;
    else if (ch === ')') {
      depth--;
      if (depth === 0) {
        return { content: text.slice(openIdx + 1, i), endIdx: i };
      }
    }
  }
  return null;
}

/** Check whether an accumulated assignment RHS clearly continues on the next line. */
function rhsContinues(rhs: string): boolean {
  const trimmed = rhs.trim();
  if (!trimmed) return true;
  if (trimmed.endsWith(';')) return false;
  if (/(?:\+|\?|&&|\|\||,|:\s*|\(|\[|\{|=)$/.test(trimmed)) return true;
  let parens = 0;
  let brackets = 0;
  let braces = 0;
  let backtick = false;
  let quote: string | null = null;
  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed[i];
    if (quote) {
      if (ch === '\\' && i + 1 < trimmed.length) i++;
      else if (ch === quote) quote = null;
      continue;
    }
    if (backtick) {
      if (ch === '\\' && i + 1 < trimmed.length) i++;
      else if (ch === '`') backtick = false;
      continue;
    }
    if (ch === '"' || ch === "'") quote = ch;
    else if (ch === '`') backtick = true;
    else if (ch === '(') parens++;
    else if (ch === ')') parens = Math.max(0, parens - 1);
    else if (ch === '[') brackets++;
    else if (ch === ']') brackets = Math.max(0, brackets - 1);
    else if (ch === '{') braces++;
    else if (ch === '}') braces = Math.max(0, braces - 1);
  }
  return parens > 0 || brackets > 0 || braces > 0 || backtick;
}

/** Collect single- and multi-line assignments (`lhs = rhs`) from source lines. */
function extractAssignments(lines: string[]): Array<{ lhs: string; rhs: string }> {
  const out: Array<{ lhs: string; rhs: string }> = [];
  const startRe =
    /^\s*(?:(?:export|const|let|var)\s+)*([A-Za-z_$][\w$]*)\s*(?::\s*[A-Za-z_$][\w$<>[\]|&.,\s]*)?=(?![=>])\s*(.*)$/;
  const leadingContinuationRe = /^\s*(?:\+|-|\?|&&|\|\||\.)/;
  for (let i = 0; i < lines.length; i++) {
    const match = startRe.exec(lines[i]);
    if (!match) continue;
    const lhs = match[1];
    let rhs = match[2];
    let consumed = 0;
    while (
      consumed < 8 &&
      i + consumed + 1 < lines.length &&
      (rhsContinues(rhs) ||
        (!rhs.trimEnd().endsWith(';') && leadingContinuationRe.test(lines[i + consumed + 1])))
    ) {
      consumed++;
      rhs += '\n' + lines[i + consumed];
    }
    out.push({ lhs, rhs: rhs.replace(/;\s*$/, '') });
  }
  return out;
}

/** Collect local function declarations and arrow functions with parameter names. */
function extractFunctionParams(source: string): Map<string, string[]> {
  const funcs = new Map<string, string[]>();
  const declRe = /\bfunction\s+([A-Za-z_$][\w$]*)\s*\(/g;
  let m: RegExpExecArray | null;
  while ((m = declRe.exec(source))) {
    const name = m[1];
    const openIdx = m.index + m[0].length - 1;
    const balanced = extractBalancedParens(source, openIdx);
    if (balanced) funcs.set(name, parseParamNames(balanced.content));
  }
  const arrowRe = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^;\n]+?)?\s*=\s*(?:async\s+)?\(/g;
  while ((m = arrowRe.exec(source))) {
    const name = m[1];
    const openIdx = m.index + m[0].length - 1;
    const balanced = extractBalancedParens(source, openIdx);
    if (!balanced) continue;
    const tail = source.slice(balanced.endIdx + 1, balanced.endIdx + 80);
    if (/^\s*(?::[^=]+)?=>/.test(tail)) {
      funcs.set(name, parseParamNames(balanced.content));
    }
  }
  return funcs;
}

/** Collect call sites targeting locally declared functions. */
function extractFunctionCalls(
  source: string,
  funcParams: Map<string, string[]>,
): Array<{ name: string; args: string[] }> {
  if (funcParams.size === 0) return [];
  const calls: Array<{ name: string; args: string[] }> = [];
  const callRe = /\b([A-Za-z_$][\w$]*)\s*\(/g;
  let m: RegExpExecArray | null;
  while ((m = callRe.exec(source))) {
    const name = m[1];
    if (!funcParams.has(name)) continue;
    const before = source.slice(Math.max(0, m.index - 12), m.index);
    if (/\bfunction\s+$|\bnew\s+$|\.\s*$/.test(before)) continue;
    const openIdx = m.index + m[0].length - 1;
    const balanced = extractBalancedParens(source, openIdx);
    if (!balanced) continue;
    calls.push({ name, args: splitTopLevelArgs(balanced.content) });
  }
  return calls;
}

/** Track assignments (including multi-line) and helper-function parameter taint across the file. */
function collectTaintedIdentifiers(lines: string[]): Set<string> {
  const set = new Set<string>();
  const source = lines.join('\n');
  const assignments = extractAssignments(lines);
  const funcParams = extractFunctionParams(source);
  const calls = extractFunctionCalls(source, funcParams);

  for (let pass = 0; pass < 5; pass++) {
    let changed = false;
    for (const { lhs, rhs } of assignments) {
      if (set.has(lhs)) continue;
      if (exprIsTainted(rhs, set)) {
        set.add(lhs);
        changed = true;
      }
    }
    for (const { name, args } of calls) {
      const params = funcParams.get(name);
      if (!params) continue;
      for (let i = 0; i < Math.min(params.length, args.length); i++) {
        const param = params[i];
        if (!param || set.has(param)) continue;
        if (exprIsTainted(args[i], set)) {
          set.add(param);
          changed = true;
        }
      }
    }
    if (!changed) break;
  }
  return set;
}

export interface TaintInfo {
  state: TaintState;
  source?: string;
}

/** Decide whether attacker input plausibly reaches the matched expression. */
function analyzeTaint(lines: string[], windowText: string, taintedIds: Set<string>): TaintInfo {
  const direct = SOURCE_PICK.exec(windowText);
  if (direct && DIRECT_SOURCE.test(windowText)) {
    return { state: 'confirmed', source: direct[1] };
  }
  const idents = windowText.match(/[A-Za-z_$][\w$]*/g) ?? [];
  for (const id of idents) {
    if (taintedIds.has(id)) return { state: 'confirmed', source: id };
  }
  // Any non-global identifier flowing through a concat/interpolation/call is suspicious.
  const suspicious =
    /\+\s*[A-Za-z_$][\w$]*|\$\{[^}]*\b[A-Za-z_$][\w$]*\b|\(\s*[A-Za-z_$][\w$]*\s*[,)]/.test(windowText) ||
    /\b[A-Za-z_$][\w$]*\s*\+\s*["'`]/.test(windowText);
  if (suspicious) {
    for (const id of idents) {
      if (!SAFE_GLOBALS.has(id) && id.length > 2 && !/^[A-Z_]+$/.test(id)) {
        return { state: 'suspected', source: id };
      }
    }
  }
  return { state: 'none' };
}

function scoreFinding(severity: Severity, confidence: RuleDefinition['confidence'], taint: TaintState): number {
  const raw = BASE_SCORE[severity] * CONF_MULT[confidence] + (taint === 'confirmed' ? 8 : taint === 'suspected' ? 3 : 0);
  return Math.max(0, Math.min(100, Math.round(raw)));
}

function buildSnippet(lines: string[], start: number, end: number, changed: Set<number>): SnippetLine[] {
  const from = Math.max(0, start - 1 - 3);
  const to = Math.min(lines.length - 1, end - 1 + 3);
  const out: SnippetLine[] = [];
  for (let i = from; i <= to; i++) {
    const num = i + 1;
    out.push({
      type: changed.has(num) ? 'add' : 'ctx',
      num,
      text: lines[i] ?? '',
    });
  }
  return out;
}

function taintSentence(taint: TaintInfo): string {
  if (taint.state === 'confirmed' && taint.source) {
    return `CyberShield AI confirmed attacker-controlled data flow: \`${taint.source}\` reaches this sink without neutralisation.`;
  }
  if (taint.state === 'confirmed') {
    return 'CyberShield AI confirmed attacker-controlled data flow into this sink.';
  }
  if (taint.state === 'suspected') {
    return 'CyberShield AI could not prove a direct flow, but the value interpolated here comes from a variable that may carry user input.';
  }
  return 'The matched expression is constructed from values present in this change; verify whether any upstream input can influence it.';
}

function severityMeets(severity: Severity, min: Severity): boolean {
  const minRank = (SEVERITIES as readonly string[]).includes(min)
    ? SEVERITY_RANK[min]
    : SEVERITY_RANK.info;
  return SEVERITY_RANK[severity] >= minRank;
}

/** Scan a single file against the rule catalog. */
export function scanFile(file: FileScanInput, opts: ScanOptions = {}): RawFinding[] {
  const min: Severity =
    opts.minSeverity && (SEVERITIES as readonly string[]).includes(opts.minSeverity)
      ? opts.minSeverity
      : 'info';
  const lines = file.content.split(/\r?\n/);
  const changed = new Set(file.changedLines);
  const rules = rulesForFile(file.path);
  const out: RawFinding[] = [];
  const seen = new Set<string>();

  if (lines.length === 1 && lines[0] === '' && file.content === '') return out;

  for (const rule of rules) {
    if (!severityMeets(rule.severity, min)) continue;

    if (rule.matchPath) {
      if (!rule.matchPath.some((rx) => rx.test(file.path))) continue;
      // Path rules can still require matching content (e.g. Dockerfile USER root).
      if (rule.absence) {
        if (rule.absence.test(file.content)) continue;
      } else if (!rule.patterns.some((rx) => rx.test(file.content))) {
        continue;
      }
      if (rule.exclude?.some((rx) => rx.test(file.content))) continue;
      if (rule.require && !rule.require.every((rx) => rx.test(file.content))) continue;
      const anchor = locateAnchor(lines, rule, file.path);
      if (anchor === null) continue;
      pushFinding(rule, anchor, anchor);
      continue;
    }

    if (rule.scope === 'file') {
      const text = file.content;
      if (rule.absence) {
        if (rule.absence.test(text)) continue;
        const anchor = locateAnchor(lines, rule) ?? 1;
        pushFinding(rule, anchor, anchor);
        continue;
      }
      if (!rule.patterns.some((rx) => rx.test(text))) continue;
      if (rule.exclude?.some((rx) => rx.test(text))) continue;
      if (rule.require && !rule.require.every((rx) => rx.test(text))) continue;
      const anchor = locateAnchor(lines, rule) ?? 1;
      pushFinding(rule, anchor, anchor);
      continue;
    }

    // line & window scope — anchored to lines touched by the pull request
    const candidates = changed.size > 0 ? Array.from(changed).sort((a, b) => a - b) : allLineNumbers(lines);
    const radius = rule.scope === 'window' ? (rule.windowRadius ?? 4) : 0;
    const taintedIds = collectTaintedIdentifiers(lines);

    for (const lineNo of candidates) {
      const idx = lineNo - 1;
      if (idx < 0 || idx >= lines.length) continue;
      const from = Math.max(0, idx - radius);
      const to = Math.min(lines.length - 1, idx + radius);
      const windowLines = lines.slice(from, to + 1);
      const text = radius > 0 ? windowLines.join('\n') : lines[idx];
      if (!rule.patterns.some((rx) => rx.test(text))) continue;
      if (rule.exclude?.some((rx) => rx.test(text))) continue;
      if (rule.require && !rule.require.every((rx) => rx.test(text))) continue;

      // Anchor on the precise line inside the window that matched.
      let anchor = lineNo;
      if (radius > 0) {
        for (let j = from; j <= to; j++) {
          if (rule.patterns.some((rx) => rx.test(lines[j]))) {
            anchor = j + 1;
            break;
          }
        }
      }
      pushFinding(rule, anchor, anchor, text, windowLines, taintedIds);
    }
  }

  function pushFinding(
    rule: RuleDefinition,
    lineStart: number,
    lineEnd: number,
    text?: string,
    windowLines?: string[],
    taintedIds?: Set<string>,
  ): void {
    const matchText = text ?? lines[lineStart - 1] ?? '';
    // Fingerprint on the anchored line so overlapping context windows for the
    // same issue collapse into a single tracked finding.
    const fingerprint = findingFingerprint(rule.id, file.path, lineStart, lines[lineStart - 1] ?? matchText);
    if (seen.has(fingerprint)) return;
    seen.add(fingerprint);

    const window = (windowLines ?? lines.slice(Math.max(0, lineStart - 2), lineEnd + 1)).join('\n');
    const taint = analyzeTaint(lines, window, taintedIds ?? new Set());
    const severity = rule.severity;
    out.push({
      rule,
      file: file.path,
      lineStart,
      lineEnd,
      snippet: buildSnippet(lines, lineStart, lineEnd, changed),
      message: `${rule.description} ${taintSentence(taint)}`,
      taint: taint.state,
      score: scoreFinding(severity, rule.confidence, taint.state),
      fingerprint,
      matchedText: matchText.trim().slice(0, 400),
    });
  }

  return out;
}

function allLineNumbers(lines: string[]): number[] {
  const out: number[] = [];
  for (let i = 1; i <= lines.length; i++) out.push(i);
  return out;
}

/** First line of the file matching any rule pattern (for file-scope anchors). */
function locateAnchor(lines: string[], rule: RuleDefinition, altText?: string): number | null {
  if (rule.absence) return 1;
  if (altText !== undefined && rule.matchPath) {
    // Path rules anchor on the first content line mentioning the pattern, else 1.
    for (let i = 0; i < lines.length; i++) {
      if (rule.patterns.some((rx) => rx.test(lines[i]))) return i + 1;
    }
    return 1;
  }
  for (let i = 0; i < lines.length; i++) {
    if (rule.patterns.some((rx) => rx.test(lines[i]))) return i + 1;
  }
  return 1;
}

/** Scan a whole pull request (multiple files). */
export function scanFiles(files: FileScanInput[], opts: ScanOptions = {}): ScanFilesResult {
  const findings: RawFinding[] = [];
  const seen = new Set<string>();
  let linesScanned = 0;
  for (const file of files) {
    linesScanned += file.content === '' ? 0 : file.content.split(/\r?\n/).length;
    for (const finding of scanFile(file, opts)) {
      if (seen.has(finding.fingerprint)) continue;
      seen.add(finding.fingerprint);
      findings.push(finding);
    }
  }
  findings.sort((a, b) => b.score - a.score || a.file.localeCompare(b.file) || a.lineStart - b.lineStart);
  return { findings, filesScanned: files.length, linesScanned };
}
