/**
 * CyberShield development runner.
 * Starts the API server and the Vite client together with a single command.
 */
import { spawn } from 'node:child_process';

const isWindows = process.platform === 'win32';
const npm = isWindows ? 'npm.cmd' : 'npm';

const children = [
  spawn(npm, ['run', 'dev', '--workspace', 'server'], {
    stdio: 'inherit',
    shell: isWindows,
  }),
  spawn(npm, ['run', 'dev', '--workspace', 'client'], {
    stdio: 'inherit',
    shell: isWindows,
  }),
];

let shuttingDown = false;

function killTree(child) {
  if (!child.pid) return;
  if (isWindows) {
    spawn('taskkill', ['/pid', String(child.pid), '/T', '/F'], { stdio: 'ignore' });
  } else {
    child.kill('SIGTERM');
  }
}

function shutdown(code) {
  if (shuttingDown) return;
  shuttingDown = true;
  for (const child of children) killTree(child);
  setTimeout(() => process.exit(code), 400);
}

for (const child of children) {
  child.on('exit', (code, signal) => {
    if (!shuttingDown && code !== 0) {
      console.error(`[cybershield] dev process exited (${signal ?? code})`);
      shutdown(code ?? 1);
    }
  });
}

process.on('SIGINT', () => shutdown(0));
process.on('SIGTERM', () => shutdown(0));
