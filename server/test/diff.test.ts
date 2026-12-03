/**
 * CyberShield diff parser tests.
 * Unified diffs are the anchor for every finding, so line numbers must be exact.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildDiffFromContent,
  contentFromPatch,
  groupDiffLines,
  parseUnifiedDiff,
} from '../src/utils/diff';

const MULTI_FILE_PATCH = `diff --git a/src/app.ts b/src/app.ts
index 1111111..2222222 100644
--- a/src/app.ts
+++ b/src/app.ts
@@ -1,4 +1,5 @@
 import express from 'express';
-const port = 3000;
+const port = 4000;
+const host = '127.0.0.1';
 
 app.listen(port);
diff --git a/src/new.ts b/src/new.ts
new file mode 100644
--- /dev/null
+++ b/src/new.ts
@@ -0,0 +1,2 @@
+export const a = 1;
+export const b = 2;
`;

test('parses multiple files, hunks, and exact new-file line numbers', () => {
  const parsed = parseUnifiedDiff(MULTI_FILE_PATCH);

  assert.equal(parsed.files.length, 2);
  assert.equal(parsed.additions, 4);
  assert.equal(parsed.deletions, 1);

  const [app, added] = parsed.files;
  assert.equal(app.path, 'src/app.ts');
  assert.equal(app.oldPath, 'src/app.ts');
  assert.equal(app.status, 'modified');
  assert.equal(app.additions, 2);
  assert.equal(app.deletions, 1);
  assert.deepEqual(app.changedLines, [2, 3]);

  const hunk = app.hunks[0];
  assert.equal(hunk.oldStart, 1);
  assert.equal(hunk.newStart, 1);
  assert.deepEqual(
    hunk.lines.map((line) => [line.type, line.newNum, line.oldNum]),
    [
      ['ctx', 1, 1],
      ['del', null, 2],
      ['add', 2, null],
      ['add', 3, null],
      ['ctx', 4, 3],
      ['ctx', 5, 4],
    ],
  );

  assert.equal(added.path, 'src/new.ts');
  assert.equal(added.status, 'added');
  assert.equal(added.additions, 2);
  assert.deepEqual(added.changedLines, [1, 2]);
});

test('reconstructs added and context lines from a patch', () => {
  const parsed = parseUnifiedDiff(MULTI_FILE_PATCH);
  const content = contentFromPatch(parsed, 'src/app.ts');

  assert.equal(
    content,
    ["import express from 'express';", 'const port = 4000;', "const host = '127.0.0.1';", '', 'app.listen(port);'].join('\n'),
  );
  assert.equal(contentFromPatch(parsed, 'src/missing.ts'), '');
});

test('buildDiffFromContent marks only changed lines as additions', () => {
  const diff = buildDiffFromContent('src/config.ts', 'line one\nline two\nline three\n', [2]);

  assert.equal(diff.path, 'src/config.ts');
  assert.equal(diff.additions, 1);
  assert.equal(diff.deletions, 0);
  assert.deepEqual(diff.changedLines, [2]);
  assert.deepEqual(
    diff.hunks[0].lines.map((line) => [line.type, line.newNum, line.text]),
    [
      ['ctx', 1, 'line one'],
      ['add', 2, 'line two'],
      ['ctx', 3, 'line three'],
      ['ctx', 4, ''],
    ],
  );
});

test('groupDiffLines keeps context around changes and collapses the gap', () => {
  const diff = buildDiffFromContent(
    'src/large.ts',
    Array.from({ length: 20 }, (_, i) => `line ${i + 1}`).join('\n'),
    [1, 20],
  );
  const groups = groupDiffLines(diff.hunks[0].lines, 3);

  assert.equal(groups.length, 3);
  assert.equal(groups[0].kind, 'lines');
  assert.equal(groups[1].kind, 'gap');
  if (groups[1].kind === 'gap') assert.equal(groups[1].count, 12);
  assert.equal(groups[2].kind, 'lines');
  if (groups[2].kind === 'lines') assert.equal(groups[2].lines.at(-1)?.text, 'line 20');
});
