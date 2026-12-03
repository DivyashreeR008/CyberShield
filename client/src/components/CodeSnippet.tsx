/** Diff snippet renderer with lightweight, dependency-free syntax highlighting. */
import { type ReactNode } from 'react';
import type { Severity, SnippetLine } from '../lib/types';
import { CopyButton } from './ui';

const HASH_COMMENT_LANGS = new Set(['python', 'yaml', 'dockerfile', 'terraform', 'bash', 'sh']);

const KEYWORDS = new Set([
  // JS / TS
  'import', 'from', 'export', 'default', 'const', 'let', 'var', 'function', 'return', 'if', 'else',
  'for', 'while', 'do', 'switch', 'case', 'break', 'continue', 'new', 'class', 'extends', 'super',
  'this', 'try', 'catch', 'finally', 'throw', 'typeof', 'instanceof', 'async', 'await', 'yield',
  'interface', 'type', 'enum', 'implements', 'public', 'private', 'protected', 'readonly', 'static',
  'as', 'in', 'of', 'delete', 'void', 'null', 'undefined', 'true', 'false', 'declare', 'namespace',
  // Python
  'def', 'lambda', 'pass', 'raise', 'with', 'except', 'global', 'nonlocal', 'assert', 'del', 'elif',
  'and', 'or', 'not', 'is', 'None', 'True', 'False', 'self',
  // Go
  'package', 'func', 'defer', 'go', 'chan', 'map', 'struct', 'range', 'select', 'fallthrough',
  // Terraform / YAML / Docker
  'resource', 'variable', 'provider', 'module', 'output', 'locals', 'data', 'true', 'false',
  'FROM', 'RUN', 'COPY', 'ADD', 'ENV', 'ARG', 'WORKDIR', 'USER', 'EXPOSE', 'CMD', 'ENTRYPOINT',
  'name', 'on', 'jobs', 'steps', 'uses', 'with', 'run', 'runs-on', 'needs', 'permissions',
]);

const BUILTINS = new Set([
  'console', 'process', 'require', 'module', 'exports', 'document', 'window', 'fetch', 'Math',
  'JSON', 'Promise', 'Date', 'Error', 'Object', 'Array', 'String', 'Number', 'Boolean', 'Set', 'Map',
  'localStorage', 'sessionStorage', 'navigator', 'setTimeout', 'setInterval',
  'os', 'sys', 'hashlib', 'yaml', 'pickle', 'subprocess', 'requests', 'exec', 'eval', 'open',
  'jwt', 'stripe', 'pool', 'express', 'React', 'api', 'res', 'req', 'next',
]);

function languageFor(file: string): string {
  const name = file.split('/').pop() ?? file;
  if (/^dockerfile/i.test(name)) return 'dockerfile';
  const ext = name.includes('.') ? name.split('.').pop()!.toLowerCase() : '';
  const map: Record<string, string> = {
    ts: 'typescript', tsx: 'typescript', js: 'javascript', jsx: 'javascript', mjs: 'javascript',
    py: 'python', yml: 'yaml', yaml: 'yaml', go: 'go', tf: 'terraform', sh: 'bash', json: 'json',
    env: 'bash', sql: 'sql', md: 'markdown',
  };
  return map[ext] ?? 'text';
}

function highlightLine(line: string, language: string): ReactNode[] {
  const hashComments = HASH_COMMENT_LANGS.has(language);
  const pattern = hashComments
    ? /(#[^\n]*)|("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`(?:[^`\\]|\\.)*`)|\b([A-Za-z_$][\w$]*)\b|(\b\d+(?:\.\d+)?\b)|([\s\S])/g
    : /(\/\/[^\n]*)|("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`(?:[^`\\]|\\.)*`)|\b([A-Za-z_$][\w$]*)\b|(\b\d+(?:\.\d+)?\b)|([\s\S])/g;

  const tokens: ReactNode[] = [];
  let index = 0;
  for (const match of line.matchAll(pattern)) {
    let className = 'text-slate-400';
    if (match[1] !== undefined) {
      className = 'text-slate-500 italic';
    } else if (match[2] !== undefined) {
      className = 'text-emerald-300/85';
    } else if (match[3] !== undefined) {
      const word = match[3];
      const rest = line.slice((match.index ?? 0) + word.length);
      if (KEYWORDS.has(word)) className = 'text-violet-300';
      else if (BUILTINS.has(word)) className = 'text-sky-300';
      else if (/^\s*\(/.test(rest)) className = 'text-cyan-300';
      else if (/^[A-Z]/.test(word)) className = 'text-teal-200';
      else className = 'text-slate-300';
    } else if (match[4] !== undefined) {
      className = 'text-amber-300';
    }
    tokens.push(
      <span key={index++} className={className}>
        {match[0]}
      </span>,
    );
  }
  return tokens;
}

const SEVERITY_BORDER: Record<Severity, string> = {
  critical: 'border-l-rose-400/80',
  high: 'border-l-orange-400/80',
  medium: 'border-l-amber-400/80',
  low: 'border-l-sky-400/80',
  info: 'border-l-slate-400/80',
};

export function CodeSnippet({
  lines,
  file,
  severity,
  highlightStart,
  highlightEnd,
  showHeader = true,
  className = '',
}: {
  lines: SnippetLine[];
  file: string;
  severity?: Severity;
  highlightStart?: number;
  highlightEnd?: number;
  showHeader?: boolean;
  className?: string;
}) {
  const language = languageFor(file);
  const raw = lines.map((l) => l.text).join('\n');

  return (
    <div className={`overflow-hidden rounded-lg border border-white/[0.07] bg-[#060d17] ${className}`}>
      {showHeader && (
        <div className="flex items-center justify-between gap-3 border-b border-white/[0.06] bg-white/[0.02] px-3 py-1.5">
          <div className="flex min-w-0 items-center gap-2">
            <span className="truncate font-mono text-[10px] text-slate-400">{file}</span>
            <span className="shrink-0 rounded border border-white/10 px-1 py-px font-mono text-[8px] uppercase tracking-wider text-slate-500">
              {language}
            </span>
          </div>
          <CopyButton value={raw} label="Copy" />
        </div>
      )}
      <div className="overflow-x-auto py-1.5">
        <div className="min-w-max">
          {lines.map((line, i) => {
            const inRange =
              line.num !== null &&
              highlightStart !== undefined &&
              highlightEnd !== undefined &&
              line.num >= highlightStart &&
              line.num <= highlightEnd;
            const tint =
              line.type === 'add'
                ? 'bg-emerald-400/[0.06]'
                : line.type === 'del'
                  ? 'bg-rose-400/[0.06]'
                  : '';
            return (
              <div
                key={`${line.num ?? 'x'}-${i}`}
                className={`flex border-l-2 ${
                  inRange && severity ? SEVERITY_BORDER[severity] : 'border-l-transparent'
                } ${tint}`}
              >
                <span className="w-9 shrink-0 select-none pr-2 text-right font-mono text-[10px] leading-[1.85] text-slate-600">
                  {line.num ?? ''}
                </span>
                <span
                  className={`w-4 shrink-0 select-none text-center font-mono text-[10px] leading-[1.85] ${
                    line.type === 'add'
                      ? 'text-emerald-400/80'
                      : line.type === 'del'
                        ? 'text-rose-400/80'
                        : 'text-transparent'
                  }`}
                >
                  {line.type === 'add' ? '+' : line.type === 'del' ? '-' : '·'}
                </span>
                <code className="whitespace-pre pr-5 font-mono text-[11.5px] leading-[1.85]">
                  {highlightLine(line.text, language)}
                </code>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
