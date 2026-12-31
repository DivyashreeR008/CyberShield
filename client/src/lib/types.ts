/** Shared API types for the CyberShield Security Center. */

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type FindingStatus = 'open' | 'acknowledged' | 'resolved' | 'false_positive';
export type RuleCategory =
  | 'secrets'
  | 'injection'
  | 'authentication'
  | 'cryptography'
  | 'configuration'
  | 'dependencies'
  | 'data-exposure';
export type RiskGrade = 'A' | 'B' | 'C' | 'D' | 'F';
export type ScanStatus = 'queued' | 'running' | 'completed' | 'failed';
export type ScanTrigger = 'webhook' | 'manual' | 'demo' | 'api';
export type TaintState = 'confirmed' | 'suspected' | 'none';
export type Confidence = 'high' | 'medium' | 'low';

export interface ScanCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  [key: string]: number;
}

export interface SnippetLine {
  type: 'add' | 'ctx' | 'del';
  num: number | null;
  text: string;
}

export interface AiAnalysis {
  source: 'cybershield-ai' | 'llm';
  model?: string;
  summary: string;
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
  score: number;
  confidence: Confidence;
  taint: TaintState;
  cwe?: string;
  owasp?: string;
  title: string;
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
  ai?: AiAnalysis | null;
  /** GitHub file/line URL from the finding-detail endpoint; null for demo findings. */
  sourceUrl?: string | null;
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
  aiMode: 'offline' | 'openai-compatible';
  analysisSource: 'cybershield-ai' | 'llm';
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
  source: 'demo' | 'github';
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
  type: string;
  repoFullName: string;
  prNumber?: number | null;
  title: string;
  message: string;
  severity?: Severity | null;
  meta?: Record<string, unknown> | null;
  createdAt: string;
}

export interface TrendPoint {
  date: string;
  scans: number;
  total: number;
  counts: ScanCounts;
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
  topRules: Array<{
    ruleId: string;
    ruleName: string;
    category: RuleCategory;
    severity: Severity;
    count: number;
  }>;
  topRepos: Array<{
    fullName: string;
    riskScore: number;
    riskGrade: RiskGrade;
    openFindings: number;
    scans: number;
  }>;
  meanTimeToRemediateHours: number | null;
}

export interface RuleInfo {
  id: string;
  name: string;
  category: RuleCategory;
  categoryLabel: string;
  severity: Severity;
  confidence: Confidence;
  cwe: string | null;
  owasp: string | null;
  description: string;
  impact: string;
  remediation: string;
  references: string[];
  scope: 'line' | 'window' | 'file';
  languages: string[] | null;
  fixExample: string | null;
  openFindings: number;
}

export interface SettingsInfo {
  githubToken: string;
  githubTokenSet: boolean;
  githubWebhookSecret: string;
  githubWebhookSecretSet: boolean;
  githubAutoScan: boolean;
  githubAllowedRepos: string[];
  postComments: boolean;
  aiMode: 'offline' | 'openai-compatible';
  aiBaseUrl: string;
  aiApiKey: string;
  aiApiKeySet: boolean;
  aiModel: string;
  aiMaxFindings: number;
  minSeverity: Severity;
  maxFilesPerScan: number;
  connectedRepos: number;
  demoRepos: number;
}

/** Metadata for one recorded GitHub webhook delivery (no headers or payload). */
export interface WebhookDelivery {
  deliveryId: string;
  event: string;
  action: string | null;
  repository: string | null;
  receivedAt: string;
  status: string;
}

export interface PullDetail {
  pullRequest: PullRequest;
  scan: Scan | null;
  scans: Scan[];
  findings: Finding[];
  commentPreview: string | null;
}

export interface Paged<T> {
  items: T[];
  total: number;
  page?: number;
  limit?: number;
}

export interface RepoDetail {
  repository: Repository;
  pulls: PullRequest[];
  topRules: Array<{ ruleId: string; ruleName: string; severity: Severity; count: number }>;
  severityDist: ScanCounts;
  recentScans: Scan[];
}

export interface HealthInfo {
  status: string;
  name: string;
  tagline: string;
  version: string;
  uptimeSeconds: number;
  aiMode: 'offline' | 'openai-compatible';
  tables: Record<string, number>;
}
