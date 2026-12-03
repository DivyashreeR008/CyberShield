/**
 * CyberShield rule registry — the complete detection catalog.
 */
import * as path from 'node:path';
import type { RuleCategory, RuleDefinition, Severity } from '../types';
import { secretRules } from './secrets';
import { injectionRules } from './injection';
import { authRules, cryptoRules } from './authCrypto';
import { configRules } from './configuration';
import { dependencyRules, dataExposureRules } from './depsData';

export const ALL_RULES: RuleDefinition[] = [
  ...secretRules,
  ...injectionRules,
  ...authRules,
  ...cryptoRules,
  ...configRules,
  ...dependencyRules,
  ...dataExposureRules,
];

export const RULE_BY_ID: Map<string, RuleDefinition> = new Map(ALL_RULES.map((r) => [r.id, r]));

export function getRule(id: string): RuleDefinition | undefined {
  return RULE_BY_ID.get(id);
}

export function rulesByCategory(): Record<RuleCategory, RuleDefinition[]> {
  const out = {} as Record<RuleCategory, RuleDefinition[]>;
  for (const rule of ALL_RULES) {
    (out[rule.category] ??= []).push(rule);
  }
  return out;
}

const LANG_BY_EXT: Record<string, string> = {
  ts: 'typescript',
  tsx: 'typescript',
  mts: 'typescript',
  js: 'javascript',
  jsx: 'javascript',
  mjs: 'javascript',
  cjs: 'javascript',
  py: 'python',
  pyw: 'python',
  rb: 'ruby',
  php: 'php',
  go: 'go',
  java: 'java',
  kt: 'kotlin',
  kts: 'kotlin',
  cs: 'csharp',
  c: 'c',
  h: 'c',
  cc: 'cpp',
  cpp: 'cpp',
  hpp: 'cpp',
  rs: 'rust',
  swift: 'swift',
  sh: 'shell',
  bash: 'shell',
  zsh: 'shell',
  fish: 'shell',
  ps1: 'powershell',
  psm1: 'powershell',
  yml: 'yaml',
  yaml: 'yaml',
  json: 'json',
  jsonc: 'json',
  toml: 'toml',
  ini: 'ini',
  cfg: 'ini',
  conf: 'ini',
  tf: 'terraform',
  tfvars: 'terraform',
  hcl: 'terraform',
  sql: 'sql',
  html: 'html',
  htm: 'html',
  vue: 'vue',
  svelte: 'svelte',
  xml: 'xml',
  gradle: 'groovy',
  groovy: 'groovy',
  dart: 'dart',
  scala: 'scala',
  ex: 'elixir',
  exs: 'elixir',
  lua: 'lua',
  pl: 'perl',
  r: 'r',
  jl: 'julia',
  m: 'objectivec',
};

export function detectLanguage(filePath: string): string {
  const base = path.basename(filePath).toLowerCase();
  if (base === 'dockerfile' || base.startsWith('dockerfile.')) return 'dockerfile';
  if (base === 'makefile') return 'makefile';
  if (base === 'jenkinsfile') return 'groovy';
  if (base === '.env' || base.startsWith('.env.')) return 'env';
  if (base === 'gemfile' || base === 'rakefile') return 'ruby';
  if (base === 'requirements.txt' || base === 'pipfile') return 'python';
  const ext = base.includes('.') ? base.split('.').pop()! : '';
  return LANG_BY_EXT[ext] ?? 'other';
}

/** Rules that can apply to a given file path. */
export function rulesForFile(filePath: string): RuleDefinition[] {
  const lang = detectLanguage(filePath);
  return ALL_RULES.filter((rule) => {
    if (rule.matchPath) return true; // path rules ignore language filters
    if (!rule.languages) return true;
    return rule.languages.includes(lang);
  });
}

export const CATEGORY_LABELS: Record<RuleCategory, string> = {
  secrets: 'Exposed Secrets',
  injection: 'Injection',
  authentication: 'Authentication',
  cryptography: 'Cryptography',
  configuration: 'Configuration',
  dependencies: 'Dependencies',
  'data-exposure': 'Data Exposure',
};

export const SEVERITY_LABELS: Record<Severity, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  info: 'Info',
};
