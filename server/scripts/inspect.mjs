import { DatabaseSync } from 'node:sqlite';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const db = new DatabaseSync(path.join(root, 'data', 'cybershield.db'));
const rows = db
  .prepare(
    `SELECT r.full_name, p.number, f.rule_id, f.rule_name, f.severity, f.file, f.line_start, f.taint, f.score, f.status, f.occurrences
     FROM findings f
     JOIN repositories r ON r.id = f.repo_id
     JOIN pull_requests p ON p.id = f.pull_request_id
     ORDER BY r.full_name, p.number, f.score DESC, f.line_start`,
  )
  .all();
for (const x of rows) {
  console.log(
    `${x.full_name} #${x.number} | ${x.rule_id} ${x.rule_name} | ${x.severity} | ${x.file}:${x.line_start} | taint=${x.taint} score=${x.score} ${x.status} x${x.occurrences}`,
  );
}
db.close();
