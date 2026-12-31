/** RFC 4180 CSV helpers for spreadsheet-safe exports. */
import type { Finding } from '../types';

export const FINDINGS_CSV_COLUMNS = [
  'id',
  'severity',
  'score',
  'status',
  'ruleId',
  'ruleName',
  'category',
  'repo',
  'prNumber',
  'file',
  'lineStart',
  'lineEnd',
  'occurrences',
  'firstSeenAt',
  'lastSeenAt',
  'message',
] as const;

/** Characters that make spreadsheet apps interpret a cell as a formula. */
const FORMULA_PREFIX = /^[\t\r\n=+\-@]/;

/** Escape one cell: neutralise formulas first, then apply RFC 4180 quoting. */
export function csvCell(value: unknown): string {
  let text = value === null || value === undefined ? '' : String(value);
  if (FORMULA_PREFIX.test(text)) text = `'${text}`;
  if (/[",\r\n]/.test(text)) text = `"${text.replace(/"/g, '""')}"`;
  return text;
}

/** Serialise findings to CSV, always emitting the header row. */
export function findingsToCsv(findings: readonly Finding[]): string {
  const lines = [FINDINGS_CSV_COLUMNS.join(',')];
  for (const finding of findings) {
    lines.push(
      [
        finding.id,
        finding.severity,
        finding.score,
        finding.status,
        finding.ruleId,
        finding.ruleName,
        finding.category,
        finding.repoFullName,
        finding.prNumber,
        finding.file,
        finding.lineStart,
        finding.lineEnd,
        finding.occurrences,
        finding.firstSeenAt,
        finding.lastSeenAt,
        finding.message,
      ]
        .map(csvCell)
        .join(','),
    );
  }
  return `${lines.join('\r\n')}\r\n`;
}

/** Attachment filename, using a UTC date so exports are reproducible across zones. */
export function csvFilename(now = new Date()): string {
  return `cybershield-findings-${now.toISOString().slice(0, 10)}.csv`;
}
