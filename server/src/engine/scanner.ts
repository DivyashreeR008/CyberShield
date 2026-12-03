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

/** Track simple assignments tainted by user input across the file. */
function collectTaintedIdentifiers(lines: string[]): Set<string> {
  const set = new Set<string>();
  const assignRe = /([A-Za-z_$][\w$]*)\s*=\s*([^;}\n]+)/g;
  for (let pass = 0; pass < 3; pass++) {
    let changed = false;
    for (const line of lines) {
      assignRe.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = assignRe.exec(line))) {
        const lhs = m[1];
        const rhs = m[2];
        if (set.has(lhs)) continue;
        let tainted = DIRECT_SOURCE.test(rhs);
        if (!tainted) {
          for (const id of set) {
            if (new RegExp(`\\b${id}\\b`).test(rhs)) {
              tainted = true;
              break;
            }
          }
        }
        if (tainted) {
          set.add(lhs);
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
  const idents = windowText.match(/\b[A-Za-z_$][\w$]*\b/g) ?? [];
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
  return SEVERITY_RANK[severity] >= SEVERITY_RANK[min];
}

/** Scan a single file against the rule catalog. */
export function scanFile(file: FileScanInput, opts: ScanOptions = {}): RawFinding[] {
  const min = opts.minSeverity ?? 'info';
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
