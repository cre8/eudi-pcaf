import { mkdtemp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ManualAdapter } from '@eudi-pcaf/adapter-manual';
import { ReferenceAdapter } from '@eudi-pcaf/adapter-reference';
import type { TestEnvironment } from '@eudi-pcaf/core';
import { executableDefinitions as definitions } from '@eudi-pcaf/definitions';
import { expect, it } from 'vitest';
import { loadIcs } from '../src/ics';
import { runConformance, selectTestCases } from '../src/runner';

/**
 * The manual adapter with a simulated operator, who works through the page's API and drives the reference Relying Party.
 * `thinkMs` is how long the operator takes to start a presentation and to report its result.
 */
class OperatedAdapter extends ManualAdapter {
  private readonly rp = new ReferenceAdapter();
  private readonly loop: { stop: boolean } = { stop: false };
  readonly seen: { kind: string; testCase?: { id: string; run: number; runs: number } }[] = [];

  constructor(private readonly thinkMs: number) {
    super({ port: 0, log: () => {} });
  }

  override async setUp(env: TestEnvironment) {
    await this.rp.setUp(env);
    void this.operate();
    await super.setUp(env);
  }

  override async tearDown() {
    this.loop.stop = true;
    await super.tearDown();
    await this.rp.tearDown();
  }

  private async operate() {
    let transactionId = '';
    while (!this.loop.stop) {
      await new Promise((resolve) => setTimeout(resolve, 10));
      if (!this.url) continue;
      const { prompt, promptId } = await (await fetch(`${this.url}/api/state`)).json();
      if (!prompt) continue;
      this.seen.push(prompt);
      let answer: object = { product: 'reference' };
      if (prompt.kind === 'refresh-trust') await this.rp.refreshTrust();
      if (prompt.kind === 'start') {
        await new Promise((resolve) => setTimeout(resolve, this.thinkMs));
        const started = await this.rp.startPresentation({ query: prompt.query, flow: 'redirect' });
        transactionId = started.transactionId;
        answer = started.invocation;
      }
      if (prompt.kind === 'result') {
        const result = await this.rp.readResult(transactionId, 10_000);
        await new Promise((resolve) => setTimeout(resolve, this.thinkMs));
        const rows = Object.entries(result.releasedAttributes ?? {}).map(([name, value]) => ({ name, value: String(value), type: 'text' }));
        answer = { outcome: result.outcome, attributes: rows };
      }
      await fetch(`${this.url}/api/answer`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ promptId, ...answer }) });
    }
  }
}

const run = async (adapter: ManualAdapter, only: string[], items: Record<string, string | number> = {}) => {
  const ics = await loadIcs(new URL('../../../adapters/manual/ics.yaml', import.meta.url).pathname);
  Object.assign(ics.items, items);
  const { report } = await runConformance({ adapter, ics, definitions, only, reportDir: await mkdtemp(join(tmpdir(), 'eudi-pcaf-')), harnessHost: '127.0.0.1' });
  const redirect = report.results.filter((r) => r.flow === 'redirect');
  return { report, notPassed: redirect.filter((r) => r.verdict !== 'PASS').map((r) => `${r.testCase}: ${r.verdict} ${r.reason ?? r.steps.map((s) => s.reason).join('; ')}`), redirect };
};

it('the default selection passes when a person operates the reference Relying Party', async () => {
  const adapter = new OperatedAdapter(0);
  const { report, notPassed, redirect } = await run(adapter, adapter.defaultSelection);
  expect(notPassed).toEqual([]);
  // The selection names its positive controls, so nothing is added to it.
  expect(redirect.map((r) => r.testCase).sort()).toEqual([...adapter.defaultSelection].sort());
  expect(selectTestCases(definitions, adapter.defaultSelection)).toHaveLength(adapter.defaultSelection.length);
  expect(report.run.rp).toMatchObject({ product: 'reference', operation: expect.stringContaining('manual') });
  const started = adapter.seen.filter((p) => p.kind === 'start');
  expect(started[0].testCase).toMatchObject({ run: 1, runs: adapter.defaultSelection.length });
  expect(started.at(-1)?.testCase?.run).toBe(adapter.defaultSelection.length);
}, 60_000);

it('names the test case for a presentation that a flow step starts', async () => {
  const flowCase = definitions.find((d) => d.steps.some((s) => s.run?.kind === 'flow' && s.run.behaviour === 'request-uri-unknown'))!;
  const adapter = new OperatedAdapter(0);
  const { notPassed } = await run(adapter, [flowCase.id]);
  expect(notPassed).toEqual([]);
  const started = adapter.seen.filter((p) => p.kind === 'start' && p.testCase?.id === flowCase.id);
  expect(started.length).toBeGreaterThan(1);
  expect(adapter.seen.filter((p) => p.kind === 'start' && !p.testCase)).toEqual([]);
}, 60_000);

// With T_skew 6 s a credential within the tolerance expired 3 s ago and leaves it 3 s later. The operator takes longer
// than that both to start the presentation and to report, which must not turn the acceptance into a rejection.
it('a slow operator does not age the artifacts of a step', async () => {
  const { notPassed } = await run(new OperatedAdapter(4000), ['RP_WS_SM_Validity_002'], { 'RP.P.4': 6 });
  expect(notPassed).toEqual([]);
}, 60_000);
