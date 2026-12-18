import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import * as path from "node:path";
import type { AnalysisTarget } from "../src/ai/provider.js";

let llmAnalysisBatch: typeof import("../src/ai/provider.js").llmAnalysisBatch;
import type { AppSettings } from "../src/types.js";

let db: (typeof import("../src/db"))["db"];

const tmpDir = mkdtempSync(path.join(tmpdir(), "cybershield-ai-cache-"));

before(async () => {
  process.env.NODE_ENV = "test";
  process.env.DATABASE_URL = path.join(tmpDir, "ai-cache-test.db");

  ({ db } = await import("../src/db.js"));
  const provider = await import("../src/ai/provider.js");
  llmAnalysisBatch = provider.llmAnalysisBatch;
});

after(() => {
  db.close();
  rmSync(tmpDir, { recursive: true, force: true });
});
test("AI analysis cache", async (t) => {
  await t.test("saves and retrieves an analysis", () => {
    const analysis = {
      source: "llm" as const,
      model: "test-model",
      summary: "SQL injection vulnerability detected.",
      exploitability: 85,
      exploitScenario: "An attacker injects malicious SQL.",
      fixSuggestion: "Use parameterized queries.",
    };

    db.saveCachedAnalysis("fingerprint-1", "test-model", "1", analysis);

    const cached = db.getCachedAnalysis("fingerprint-1", "test-model", "1");

    assert.deepEqual(cached, analysis);
  });
});

const testSettings: AppSettings = {
  githubToken: "",
  githubWebhookSecret: "",
  githubAutoScan: false,
  githubAllowedRepos: [],
  postComments: false,
  aiMode: "openai-compatible",
  aiBaseUrl: "https://example.com/v1",
  aiApiKey: "test-key",
  aiModel: "test-model",
  aiMaxFindings: 10,
  minSeverity: "low",
  maxFilesPerScan: 100,
};

const createTarget = (fingerprint: string): AnalysisTarget => ({
  fingerprint,
  file: "src/example.ts",
  lineStart: 10,
  severity: "high",
  taint: "confirmed",
  score: 85,
  matchedText: "query(userInput)",
  snippetText: "db.query(userInput)",
  rule: {} as AnalysisTarget["rule"],
});

test("returns undefined when an analysis is not cached", () => {
  const cached = db.getCachedAnalysis("unknown-fingerprint", "test-model", "1");

  assert.equal(cached, undefined);
});

test("keeps different models and prompt versions separate", () => {
  const analysis = {
    source: "llm" as const,
    model: "test-model",
    summary: "Test analysis.",
    exploitability: 70,
    exploitScenario: "Test scenario.",
    fixSuggestion: "Test fix.",
  };

  db.saveCachedAnalysis("fingerprint-2", "model-A", "1", analysis);

  const differentModel = db.getCachedAnalysis("fingerprint-2", "model-B", "1");

  const differentPrompt = db.getCachedAnalysis("fingerprint-2", "model-A", "2");

  assert.equal(differentModel, undefined);
  assert.equal(differentPrompt, undefined);
});

test("prunes older cache entries when the limit is exceeded", async () => {
  db.saveCachedAnalysis("fingerprint-3", "test-model", "1", {
    source: "llm",
    model: "test-model",
    summary: "Analysis 1.",
    exploitability: 60,
    exploitScenario: "Scenario 1.",
    fixSuggestion: "Fix 1.",
  });

  db.saveCachedAnalysis("fingerprint-4", "test-model", "1", {
    source: "llm",
    model: "test-model",
    summary: "Analysis 2.",
    exploitability: 70,
    exploitScenario: "Scenario 2.",
    fixSuggestion: "Fix 2.",
  });

  await new Promise((resolve) => setTimeout(resolve, 10));

  // Access the first entry to make it the most recently used.
  db.getCachedAnalysis("fingerprint-3", "test-model", "1");

  db.pruneAnalysisCache(1);

  const first = db.getCachedAnalysis("fingerprint-3", "test-model", "1");
  const second = db.getCachedAnalysis("fingerprint-4", "test-model", "1");

  assert.ok(first !== undefined, "Recently used entry should remain");
  assert.equal(
    second,
    undefined,
    "Least recently used entry should be removed",
  );
});

test("uses cached analysis without calling the LLM", async () => {
  const target = createTarget("provider-cache-hit");

  const cachedAnalysis = {
    source: "llm" as const,
    model: "test-model",
    summary: "Cached analysis.",
    exploitability: 85,
    exploitScenario: "Cached scenario.",
    fixSuggestion: "Cached fix.",
  };

  db.saveCachedAnalysis(target.fingerprint, "test-model", "1", cachedAnalysis);

  const originalFetch = globalThis.fetch;
  let fetchCalls = 0;

  globalThis.fetch = (async () => {
    fetchCalls++;
    throw new Error("Fetch should not be called for a cache hit");
  }) as typeof fetch;

  try {
    const result = await llmAnalysisBatch(
      { repo: "test/repo", pr: 1, title: "Test PR" },
      [target],
      testSettings,
    );

    assert.equal(result.cacheHits, 1);
    assert.equal(result.cacheMisses, 0);
    assert.equal(fetchCalls, 0);
    assert.deepEqual(result.analyses.get(target.fingerprint), cachedAnalysis);
  } finally {
    globalThis.fetch = originalFetch;
  }
});
test("calls the LLM and caches the result on a cache miss", async () => {
  const target = createTarget("provider-cache-miss");

  const originalFetch = globalThis.fetch;
  let fetchCalls = 0;

  globalThis.fetch = (async () => {
    fetchCalls++;

    return new Response(
      JSON.stringify({
        choices: [
          {
            message: {
              content: JSON.stringify([
                {
                  fingerprint: target.fingerprint,
                  summary: "New LLM analysis.",
                  exploitability: 90,
                  exploitScenario: "An attacker exploits the vulnerability.",
                  fixSuggestion: "Apply a secure fix.",
                },
              ]),
            },
          },
        ],
      }),
      { status: 200 },
    );
  }) as typeof fetch;

  try {
    const result = await llmAnalysisBatch(
      { repo: "test/repo", pr: 2, title: "Cache miss test" },
      [target],
      testSettings,
    );

    assert.equal(fetchCalls, 1);
    assert.equal(result.cacheHits, 0);
    assert.equal(result.cacheMisses, 1);
    assert.equal(
      result.analyses.get(target.fingerprint)?.summary,
      "New LLM analysis.",
    );

    const cached = db.getCachedAnalysis(target.fingerprint, "test-model", "1");

    assert.equal(cached?.summary, "New LLM analysis.");
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("sends only cache misses to the LLM in a mixed batch", async () => {
  const cachedTarget = createTarget("mixed-cache-hit");
  const uncachedTarget = createTarget("mixed-cache-miss");

  db.saveCachedAnalysis(cachedTarget.fingerprint, "test-model", "1", {
    source: "llm",
    model: "test-model",
    summary: "Already cached.",
    exploitability: 80,
    exploitScenario: "Cached scenario.",
    fixSuggestion: "Cached fix.",
  });

  const originalFetch = globalThis.fetch;
  let sentBody: any;

  globalThis.fetch = (async (_url, options) => {
    sentBody = JSON.parse(String(options?.body));

    return new Response(
      JSON.stringify({
        choices: [
          {
            message: {
              content: JSON.stringify([
                {
                  fingerprint: uncachedTarget.fingerprint,
                  summary: "Fresh analysis.",
                  exploitability: 90,
                  exploitScenario: "Fresh scenario.",
                  fixSuggestion: "Fresh fix.",
                },
              ]),
            },
          },
        ],
      }),
      { status: 200 },
    );
  }) as typeof fetch;

  try {
    const result = await llmAnalysisBatch(
      { repo: "test/repo", pr: 3, title: "Mixed cache test" },
      [cachedTarget, uncachedTarget],
      testSettings,
    );

    assert.equal(result.cacheHits, 1);
    assert.equal(result.cacheMisses, 1);

    const prompt = sentBody.messages.find(
      (message: { role: string }) => message.role === "user",
    );

    assert.ok(prompt);
    assert.ok(prompt.content.includes(uncachedTarget.fingerprint));
    assert.ok(!prompt.content.includes(cachedTarget.fingerprint));

    assert.equal(
      result.analyses.get(cachedTarget.fingerprint)?.summary,
      "Already cached.",
    );
    assert.equal(
      result.analyses.get(uncachedTarget.fingerprint)?.summary,
      "Fresh analysis.",
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("continues analysis when cache lookup fails", async () => {
  const target = createTarget("provider-cache-error");

  const originalFetch = globalThis.fetch;
  const originalGetCachedAnalysis = db.getCachedAnalysis;

  let fetchCalls = 0;

  db.getCachedAnalysis = (() => {
    throw new Error("Simulated cache failure");
  }) as typeof db.getCachedAnalysis;

  globalThis.fetch = (async () => {
    fetchCalls++;

    return new Response(
      JSON.stringify({
        choices: [
          {
            message: {
              content: JSON.stringify([
                {
                  fingerprint: target.fingerprint,
                  summary: "Analysis after cache failure.",
                  exploitability: 80,
                  exploitScenario: "Test scenario.",
                  fixSuggestion: "Test fix.",
                },
              ]),
            },
          },
        ],
      }),
      { status: 200 },
    );
  }) as typeof fetch;

  try {
    const result = await llmAnalysisBatch(
      { repo: "test/repo", pr: 4, title: "Cache failure test" },
      [target],
      testSettings,
    );

    assert.equal(fetchCalls, 1);
    assert.equal(result.cacheMisses, 1);
    assert.equal(
      result.analyses.get(target.fingerprint)?.summary,
      "Analysis after cache failure.",
    );
  } finally {
    db.getCachedAnalysis = originalGetCachedAnalysis;
    globalThis.fetch = originalFetch;
  }
});
