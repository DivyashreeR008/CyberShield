/**
 * Unified-diff parser and diff-rendering helpers.
 * Produces precise new-file line numbers so findings can be anchored to the
 * exact code a reviewer sees on GitHub.
 */

export type DiffLineType = 'ctx' | 'add' | 'del';

export interface DiffLine {
  type: DiffLineType;
  /** Line number in the new file (null for deleted lines). */
  newNum: number | null;
  /** Line number in the old file (null for added lines). */
  oldNum: number | null;
  text: string;
}

export interface DiffHunk {
  oldStart: number;
  oldLines: number;
  newStart: number;
  newLines: number;
  header: string;
  lines: DiffLine[];
}

export interface DiffFile {
  path: string;
  oldPath?: string;
  status: 'modified' | 'added' | 'deleted' | 'renamed';
  additions: number;
  deletions: number;
  hunks: DiffHunk[];
  /** Sorted, deduplicated new-file line numbers touched by the change. */
  changedLines: number[];
}

export interface ParsedDiff {
  files: DiffFile[];
  additions: number;
  deletions: number;
}

const HUNK_RE = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$/;

/**
 * Parse a GitHub-style unified diff (the `patch` field of the
 * `GET /repos/{o}/{r}/pulls/{n}/files` endpoint).
 */
export function parseUnifiedDiff(patch: string): ParsedDiff {
  const files: DiffFile[] = [];
  let current: DiffFile | null = null;
  let hunk: DiffHunk | null = null;
  const changed = new Set<number>();

  const finishFile = (): void => {
    if (current) {
      current.changedLines = Array.from(changed).sort((a, b) => a - b);
      files.push(current);
    }
    changed.clear();
  };

  for (const rawLine of patch.split(/\r?\n/)) {
    if (rawLine.startsWith('diff --git ')) {
      finishFile();
      const m = /^diff --git a\/(.+?) b\/(.+)$/.exec(rawLine);
      current = {
        path: m ? m[2] : rawLine.slice(11),
        oldPath: m ? m[1] : undefined,
        status: 'modified',
        additions: 0,
        deletions: 0,
        hunks: [],
        changedLines: [],
      };
      hunk = null;
      continue;
    }
    if (!current) continue;

    if (rawLine.startsWith('new file mode')) {
      current.status = 'added';
      continue;
    }
    if (rawLine.startsWith('deleted file mode')) {
      current.status = 'deleted';
      continue;
    }
    if (rawLine.startsWith('rename from ')) {
      current.oldPath = rawLine.slice(12).trim();
      current.status = 'renamed';
      continue;
    }
    if (rawLine.startsWith('rename to ')) {
      current.path = rawLine.slice(10).trim();
      continue;
    }
    if (rawLine.startsWith('--- ')) {
      const p = rawLine.slice(4).trim();
      if (p === '/dev/null') current.status = 'added';
      else if (current.oldPath === undefined) current.oldPath = p.replace(/^a\//, '');
      continue;
    }
    if (rawLine.startsWith('+++ ')) {
      const p = rawLine.slice(4).trim();
      if (p === '/dev/null') current.status = 'deleted';
      else current.path = p.replace(/^b\//, '');
      continue;
    }
    if (rawLine.startsWith('---') && hunk) continue;

    const hunkMatch = HUNK_RE.exec(rawLine);
    if (hunkMatch) {
      hunk = {
        oldStart: Number(hunkMatch[1]),
        oldLines: hunkMatch[2] === undefined ? 1 : Number(hunkMatch[2]),
        newStart: Number(hunkMatch[3]),
        newLines: hunkMatch[4] === undefined ? 1 : Number(hunkMatch[4]),
        header: hunkMatch[5] ?? '',
        lines: [],
      };
      current.hunks.push(hunk);
      continue;
    }
    if (!hunk) continue;

    if (rawLine.startsWith('\\')) continue; // "\ No newline at end of file"

    const marker = rawLine[0];
    const text = rawLine.slice(1);
    if (marker === '+') {
      hunk.lines.push({ type: 'add', newNum: newLineNumber(hunk), oldNum: null, text });
      current.additions += 1;
      if (hunk.lines.at(-1)!.newNum !== null) changed.add(hunk.lines.at(-1)!.newNum!);
      bumpNew(hunk);
    } else if (marker === '-') {
      hunk.lines.push({ type: 'del', newNum: null, oldNum: oldLineNumber(hunk), text });
      current.deletions += 1;
      bumpOld(hunk);
    } else if (marker === ' ' || rawLine === '') {
      hunk.lines.push({ type: 'ctx', newNum: newLineNumber(hunk), oldNum: oldLineNumber(hunk), text: marker === ' ' ? text : '' });
      bumpNew(hunk);
      bumpOld(hunk);
    }
  }
  finishFile();

  const totals = files.reduce(
    (acc, f) => ({ additions: acc.additions + f.additions, deletions: acc.deletions + f.deletions }),
    { additions: 0, deletions: 0 },
  );
  return { files, ...totals };
}

/** Next new-file line number this hunk will emit. */
function newLineNumber(hunk: DiffHunk): number {
  const emitted = hunk.lines.filter((l) => l.newNum !== null).length;
  return hunk.newStart + emitted;
}
function oldLineNumber(hunk: DiffHunk): number {
  const emitted = hunk.lines.filter((l) => l.oldNum !== null).length;
  return hunk.newStart === 0 ? 0 : hunk.oldStart + emitted;
}
function bumpNew(_hunk: DiffHunk): void {
  /* numbering derived from emitted counts — no state needed */
}
function bumpOld(_hunk: DiffHunk): void {
  /* numbering derived from emitted counts — no state needed */
}

/**
 * Reconstruct approximate new-file content from a patch.
 * Unchanged regions (gaps between hunks) are filled with blank lines so that
 * line numbers stay exact; used when the full blob cannot be fetched.
 */
export function contentFromPatch(parsed: ParsedDiff, filePath: string): string {
  const file = parsed.files.find((f) => f.path === filePath);
  if (!file) return '';
  const lines: string[] = [];
  for (const hunk of file.hunks) {
    while (lines.length < hunk.newStart - 1 && lines.length < 100_000) lines.push('');
    for (const line of hunk.lines) {
      if (line.type === 'del') continue;
      lines[line.newNum! - 1] = line.text;
    }
  }
  return lines.join('\n');
}

/**
 * Build a display diff from full file content + the lines the PR changed.
 * Used for demo fixtures and as a fallback when GitHub does not return a patch.
 */
export function buildDiffFromContent(
  path: string,
  content: string,
  changedLines: number[],
  status: DiffFile['status'] = 'modified',
): DiffFile {
  const changed = new Set(changedLines);
  const all = content.split(/\r?\n/);
  const lines: DiffLine[] = [];
  let additions = 0;
  all.forEach((text, i) => {
    const num = i + 1;
    if (changed.has(num)) {
      lines.push({ type: 'add', newNum: num, oldNum: null, text });
      additions += 1;
    } else {
      lines.push({ type: 'ctx', newNum: num, oldNum: num, text });
    }
  });
  const hunks: DiffHunk[] = lines.length
    ? [
        {
          oldStart: 1,
          oldLines: all.length,
          newStart: 1,
          newLines: all.length,
          header: `@@ -1,${all.length} +1,${all.length} @@`,
          lines,
        },
      ]
    : [];
  return {
    path,
    status,
    additions,
    deletions: 0,
    hunks,
    changedLines: Array.from(changed).sort((a, b) => a - b),
  };
}

/** Group a display diff into collapsed context windows around changes. */
export function groupDiffLines(hunkLines: DiffLine[], contextRadius = 3): Array<{ kind: 'lines'; lines: DiffLine[] } | { kind: 'gap'; count: number }> {
  const keep = new Set<number>();
  hunkLines.forEach((line, idx) => {
    if (line.type !== 'add' && line.type !== 'del') return;
    for (let i = Math.max(0, idx - contextRadius); i <= Math.min(hunkLines.length - 1, idx + contextRadius); i++) {
      keep.add(i);
    }
  });
  const groups: Array<{ kind: 'lines'; lines: DiffLine[] } | { kind: 'gap'; count: number }> = [];
  let gap = 0;
  hunkLines.forEach((line, idx) => {
    if (keep.has(idx)) {
      if (gap > 0) {
        groups.push({ kind: 'gap', count: gap });
        gap = 0;
      }
      const last = groups.at(-1);
      if (last && last.kind === 'lines') last.lines.push(line);
      else groups.push({ kind: 'lines', lines: [line] });
    } else {
      gap += 1;
    }
  });
  if (gap > 0) groups.push({ kind: 'gap', count: gap });
  return groups;
}
