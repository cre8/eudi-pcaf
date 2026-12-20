// The index of report.html: what the landing page needs for every result without loading a shard (design of the
// viewer: one inline index, one shard per result with the full record and its artifacts).
import { faultIds, faultSummary } from './faults';
import { PCAF_SITE, testCaseUrl } from './site';
import type { ArtifactMeta, FaultSummary, IndexResult, ViewerIndex, ViewerRunReport, ViewerStep } from './types';

export interface BuildIndexOptions {
  /** The generation: 10 hex characters, also the suffix of the shard directory. */
  gen: string;
  /**
   * The artifacts of every step as the shards were written, `artifacts[i][s]` for step `s` of result `i`. Left out,
   * every path of the report is listed with size 0 and not inline.
   */
  artifacts?: ArtifactMeta[][][];
  env?: NodeJS.ProcessEnv;
  now?: Date;
}

const REASON_LENGTH = 300;
const MAX_FAILING_CHECKS = 20;

export function buildIndex(report: ViewerRunReport, options: BuildIndexOptions): ViewerIndex {
  const env = options.env ?? process.env;
  const faults: Record<string, FaultSummary> = {};
  for (const result of report.results) {
    for (const step of result.steps) {
      for (const id of faultIds(step.fault)) {
        if (Object.hasOwn(faults, id)) continue;
        const summary = faultSummary(id);
        if (summary) faults[id] = summary;
      }
    }
  }
  const results = report.results.map((result, i): IndexResult => {
    const reason = clip(result.reason);
    const url = testCaseUrl(result.testCase);
    const knownFindingUrl = result.knownFinding ? findingUrl(result.knownFinding) : undefined;
    return {
      i,
      testCase: result.testCase,
      group: result.flow ?? result.variant ?? '',
      verdict: result.verdict,
      ...(reason !== undefined ? { reason } : {}),
      ...(result.knownFinding !== undefined ? { knownFinding: result.knownFinding } : {}),
      ...(knownFindingUrl ? { knownFindingUrl } : {}),
      control: result.control ? { id: result.control.id, verdict: result.control.verdict } : null,
      ...(result.durationMs !== undefined ? { durationMs: result.durationMs } : {}),
      ...(url ? { url } : {}),
      steps: result.steps.map((step, s) => ({
        step: step.step,
        action: step.action,
        expected: step.expected,
        fault: step.fault ?? null,
        verdict: step.verdict,
        reason: clip(step.reason) ?? '',
        failingChecks: failingChecks(step),
        artifacts: options.artifacts?.[i]?.[s] ?? (step.artifacts ?? []).map((path) => ({ path, size: 0, inline: false })),
      })),
    };
  });
  return {
    format: 1,
    gen: options.gen,
    shardDir: `report-data-${options.gen}`,
    suite: report.run.sut === 'issuer' ? 'issuer' : 'rp',
    generatedAt: (options.now ?? new Date()).toISOString(),
    site: PCAF_SITE,
    run: report.run,
    testBook: report.testBook ?? [],
    ci: env.GITHUB_SERVER_URL && env.GITHUB_REPOSITORY && env.GITHUB_RUN_ID ? { url: `${env.GITHUB_SERVER_URL}/${env.GITHUB_REPOSITORY}/actions/runs/${env.GITHUB_RUN_ID}` } : null,
    faults,
    results,
  };
}

const clip = (text: string | undefined) => (typeof text === 'string' && text.length > 0 ? text.slice(0, REASON_LENGTH) : undefined);

/**
 * The checks a step failed: every object anywhere in the step record with a string `check` and `status` `fail`
 * (request checks, credential checks, inspections, ...), unique, in order of first occurrence, at most 20.
 */
export function failingChecks(step: ViewerStep): string[] {
  const found = new Set<string>();
  const seen = new Set<object>();
  const walk = (value: unknown): void => {
    if (found.size >= MAX_FAILING_CHECKS || value === null || typeof value !== 'object' || seen.has(value)) return;
    seen.add(value);
    if (Array.isArray(value)) {
      for (const item of value) walk(item);
      return;
    }
    const record = value as Record<string, unknown>;
    if (typeof record.check === 'string' && record.status === 'fail') found.add(record.check);
    for (const key of Object.keys(record)) walk(record[key]);
  };
  walk(step);
  return [...found].slice(0, MAX_FAILING_CHECKS);
}

/** Where a known finding is tracked: a GitHub URL in its text, or `owner/repo#n` as the issue's URL. */
export function findingUrl(text: string): string | undefined {
  const url = /https:\/\/github\.com\/[A-Za-z0-9._~!$&+,;=:@%/?#-]+/.exec(text)?.[0].replace(/[.,;:!?]+$/, '');
  if (url) return url;
  const ref = /([\w.-]+\/[\w.-]+)#(\d+)/.exec(text);
  return ref ? `https://github.com/${ref[1]}/issues/${ref[2]}` : undefined;
}
