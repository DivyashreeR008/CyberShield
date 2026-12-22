/**
 * CyberShield — shared domain types.
 * Secure Every Commit. Protect Every Deployment.
 */

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;
export type Severity = (typeof SEVERITIES)[number];

export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

export const SEVERITY_WEIGHT: Record<Severity, number> = {
  critical: 10,
  high: 6,
  medium: 3,
  low: 1,
  info: 0.25,
};

export type RuleCategory =
  | 'secrets'
  | 'injection'
  | 'authentication'
  | 'cryptography'
  | 'configuration'
  | 'dependencies'
  | 'data-exposure';

export const RULE_CATEGORIES: RuleCategory[] = [
  'secrets',
  'injection',
  'authentication',
  'cryptography',
  'configuration',
  'dependencies',
  'data-exposure',
];

export type Confidence = 'high' | 'medium' | 'low';
export type TaintState = 'confirmed' | 'suspected' | 'none';
export type FindingStatus = 'open' | 'acknowledged' | 'resolved' | 'false_positive';
export type RiskGrade = 'A' | 'B' | 'C' | 'D' | 'F';
export type ScanStatus = 'queued' | 'running' | 'completed' | 'failed';
export type ScanTrigger = 'webhook' | 'manual' | 'demo' | 'api';
export type AiMode = 'offline' | 'openai-compatible';
export type RepoSource = 'demo' | 'github';
export type AnalysisSource = 'cybershield-ai' | 'llm';

/** A single detection rule in the CyberShield rule catalog. */
export interface RuleDefinition {
  /** Stable identifier, e.g. `CS1001`. */
  id: string;
  name: string;
  category: RuleCategory;
  severity: Severity;
  confidence: Confidence;
  cwe?: string;
  owasp?: string;
  description: string;
  impact: string;
  remediation: string;
  references?: string[];
  /**
   * Where the rule applies:
   *  - `line`   : each changed line individually
   *  - `window` : a line plus surrounding context window
   *  - `file`   : the entire file content (or file path via `matchPath`)
   */
  scope: 'line' | 'window' | 'file';
  /** Regexes matched against the line / window / file text (any-of). */
  patterns: RegExp[];
  /** Additional conditions that must ALL match the candidate text. */
  require?: RegExp[];
  /** Optional exclusions — when matched, the candidate is skipped. */
  exclude?: RegExp[];
  /**
   * File-scope only: report when this pattern is ABSENT from the file
   * (e.g. "Dockerfile has no USER directive").
   */
  absence?: RegExp;
  /** Context lines around a `window` scope match (default 4). */
  windowRadius?: number;
  /** Restrict the rule to these languages (extension keys). Omit for all. */
  languages?: string[];
  /** Match against the file path instead of content (scope must be `file`). */
  matchPath?: RegExp[];
  /** Report even when the matched line was not part of the change set. */
  alwaysReport?: boolean;
  /** Static, copy-pasteable remediation snippet. */
  fixExample?: string;
  /** Override the default per-category AI exploit narrative. */
  exploitTemplate?: string;
}

export interface SnippetLine {
  type: 'add' | 'ctx' | 'del';
  /** Line number in the new file, or null for deleted lines. */
  num: number | null;
  text: string;
}

/** AI-generated (or CyberShield offline-AI) analysis attached to a finding. */
export interface FindingAiAnalysis {
  source: AnalysisSource;
  model?: string;
  summary: string;
  /** 0–100 likelihood the weakness is reachable / weaponisable. */
  exploitability: number;
  exploitScenario: string;
  fixSuggestion: string;
}

export interface Finding {
  id: string;
  scanId: string;
  pullRequestId: string;
  repoId: string;
  repoFullName: string;
  prNumber: number;
  ruleId: string;
  ruleName: string;
  category: RuleCategory;
  severity: Severity;
  /** 0–100 composite risk score for this finding. */
  score: number;
  confidence: Confidence;
  taint: TaintState;
  cwe?: string;
  owasp?: string;
  title: string;
  /** Code-level explanation of the weakness. */
  message: string;
  impact: string;
  remediation: string;
  file: string;
  lineStart: number;
  lineEnd: number;
  snippet: SnippetLine[];
  status: FindingStatus;
  fingerprint: string;
  firstSeenAt: string;
  lastSeenAt: string;
  resolvedAt?: string | null;
  occurrences: number;
  ai?: FindingAiAnalysis | null;
  /**
   * GitHub URL of the exact file/line, pinned to the scanned head commit.
   * Only the finding-detail endpoint populates it; null for demo findings.
   */
  sourceUrl?: string | null;
}

export interface ScanCounts extends Record<string, number> {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

export interface Scan {
  id: string;
  pullRequestId: string;
  repoFullName: string;
  prNumber: number;
  prTitle: string;
  prAuthor: string;
  status: ScanStatus;
  trigger: ScanTrigger;
  startedAt: string;
  completedAt?: string | null;
  durationMs?: number | null;
  filesScanned: number;
  linesScanned: number;
  additions: number;
  deletions: number;
  riskScore: number;
  riskGrade: RiskGrade;
  counts: ScanCounts;
  aiMode: AiMode;
  analysisSource: AnalysisSource;
  commentPosted: boolean;
  commentSimulated: boolean;
  commentUrl?: string | null;
  commentBody?: string | null;
  headSha?: string | null;
  baseSha?: string | null;
  error?: string | null;
}

export interface Repository {
  id: string;
  fullName: string;
  name: string;
  owner: string;
  description?: string | null;
  defaultBranch: string;
  isPrivate: boolean;
  language?: string | null;
  url: string;
  source: RepoSource;
  createdAt: string;
  updatedAt: string;
  lastScanAt?: string | null;
  openPrs: number;
  scans: number;
  counts: ScanCounts;
  riskScore: number;
  riskGrade: RiskGrade;
}

export interface PullRequest {
  id: string;
  repoId: string;
  repoFullName: string;
  number: number;
  title: string;
  author: string;
  state: 'open' | 'closed' | 'merged';
  headRef: string;
  baseRef: string;
  headSha: string;
  baseSha: string;
  url: string;
  additions: number;
  deletions: number;
  changedFiles: number;
  createdAt: string;
  updatedAt: string;
  mergedAt?: string | null;
  latestScan?: Scan | null;
  counts: ScanCounts;
  findingCounts: ScanCounts;
  riskScore: number;
  riskGrade: RiskGrade;
}

export interface ActivityEvent {
  id: string;
  type:
    | 'scan.completed'
    | 'scan.failed'
    | 'finding.opened'
    | 'finding.reopened'
    | 'finding.resolved'
    | 'finding.false_positive'
    | 'finding.acknowledged'
    | 'comment.posted'
    | 'webhook.received'
    | 'webhook.duplicate'
    | 'webhook.rejected'
    | 'repo.added'
    | 'settings.updated';
  repoFullName: string;
  prNumber?: number | null;
  title: string;
  message: string;
  severity?: Severity | null;
  meta?: Record<string, unknown> | null;
  createdAt: string;
}

export interface AppSettings {
  githubToken: string;
  githubWebhookSecret: string;
  githubAutoScan: boolean;
  /** Repositories (`owner/repo`) allowed to send webhooks; empty allows any. */
  githubAllowedRepos: string[];
  postComments: boolean;
  postInlineComments: boolean;
  aiMode: AiMode;
  aiBaseUrl: string;
  aiApiKey: string;
  aiModel: string;
  aiMaxFindings: number;
  minSeverity: Severity;
  maxFilesPerScan: number;
}

export interface TrendPoint {
  date: string;
  scans: number;
  total: number;
  counts: ScanCounts;
}

export interface RuleStat {
  ruleId: string;
  ruleName: string;
  category: RuleCategory;
  severity: Severity;
  count: number;
}

export interface StatsOverview {
  totals: {
    scans: number;
    pullRequests: number;
    repositories: number;
    findings: number;
    openFindings: number;
    criticalOpen: number;
    resolvedFindings: number;
    falsePositives: number;
  };
  riskScore: number;
  riskGrade: RiskGrade;
  coverage: {
    autoScans: number;
    webhookScans: number;
    manualScans: number;
    demoScans: number;
    commentsPosted: number;
  };
  severityDist: ScanCounts;
  categoryDist: Record<string, number>;
  trend: TrendPoint[];
  topRules: RuleStat[];
  topRepos: Array<{
    fullName: string;
    riskScore: number;
    riskGrade: RiskGrade;
    openFindings: number;
    scans: number;
  }>;
  meanTimeToRemediateHours: number | null;
}

/** One file handed to the scan engine. */
export interface FileScanInput {
  path: string;
  /** Full (new) content of the file when available. */
  content: string;
  /** Line numbers (1-based) added by this pull request. */
  changedLines: number[];
  /** Lines removed by this pull request (for diff rendering). */
  deletedLines?: Array<{ afterLine: number; text: string }>;
  /** True when the file was newly added. */
  added?: boolean;
}

export interface RawFinding {
  rule: RuleDefinition;
  file: string;
  lineStart: number;
  lineEnd: number;
  snippet: SnippetLine[];
  message: string;
  taint: TaintState;
  score: number;
  fingerprint: string;
  matchedText: string;
}
