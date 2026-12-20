// Selection of the issuer suite (`eudi-pcaf issuer`): patterns, positive controls first, one definition per
// variant, `--list`, the usage, and the applicability of a definition and its variant to the Provider's ICS.
import { mkdtemp, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { defineIssuerTestCase, type IssuerAdapter, type IssuerIcs, type IssuerTestCaseDefinition, relevancy } from '@eudi-pcaf/core';
import { issuance, iss, pidProfile, preconditions, rej } from '@eudi-pcaf/issuer-definitions';
import { describe, expect, it } from 'vitest';
import { issuerMain, listIssuerTestCases } from '../src/issuer/cli';
import { issuerApplicability, resolveConfigurations, usesTxCode } from '../src/issuer/ics';
import { runIssuerConformance, scheduleIssuer, selectIssuerTestCases, sharesProviderState } from '../src/issuer/runner';

const CONTROL = 'PP_WS_IA_MainInteraction_001';

const make = (id: string, variants: ['SD' | 'MD', 'PA' | 'AC'], control?: string): IssuerTestCaseDefinition =>
  defineIssuerTestCase({
    id,
    variants,
    objective: '',
    references: [],
    profile: pidProfile(...variants),
    relevancy: relevancy.specificRequired,
    technology: [],
    preconditions: [...preconditions.base, ...(control ? [preconditions.control(control)] : [])],
    ...(control ? { control } : {}),
    steps: [{ text: '', run: issuance(...variants), expect: control ? rej() : iss(variants[0]) }],
  });

const all = [
  make('PP_WS_SM_KeyAttestation_004_UF', ['SD', 'PA'], CONTROL),
  make(CONTROL, ['SD', 'PA']),
  make(CONTROL, ['MD', 'PA']),
  make('PP_WS_SM_ProofOfPossession_001_UF', ['SD', 'PA'], CONTROL),
];

const textOnly: IssuerTestCaseDefinition = { ...make('PP_WS_IA_MainInteraction_002', ['SD', 'PA']), steps: [{ text: '', expect: iss('SD') }] };

describe('issuer selection', () => {
  it('adds the positive control in every variant and runs controls first', () => {
    expect(selectIssuerTestCases(all, ['PP_WS_SM_KeyAttestation_004_UF']).map((d) => `${d.id} ${d.variants?.join('+')}`)).toEqual([
      `${CONTROL} SD+PA`,
      `${CONTROL} MD+PA`,
      'PP_WS_SM_KeyAttestation_004_UF SD+PA',
    ]);
  });

  it('selects by pattern', () => {
    expect(selectIssuerTestCases(all, ['PP_WS_SM_*']).map((d) => d.id)).toEqual([CONTROL, CONTROL, 'PP_WS_SM_KeyAttestation_004_UF', 'PP_WS_SM_ProofOfPossession_001_UF']);
  });

  it('selects every executable definition without --only and leaves text-only ones out', () => {
    expect(selectIssuerTestCases([...all, textOnly])).toHaveLength(4);
  });

  it('refuses a pattern that matches nothing executable, naming text-only matches', () => {
    expect(() => selectIssuerTestCases([...all, textOnly], ['PP_WS_IA_MainInteraction_002'])).toThrow(/text only: PP_WS_IA_MainInteraction_002/);
  });

  it('lists one line per test case and variant', () => {
    expect(listIssuerTestCases([all[1], all[0], textOnly])).toEqual([
      `${CONTROL} [SD+PA] (positive control)`,
      'PP_WS_SM_KeyAttestation_004_UF [SD+PA]',
      'PP_WS_IA_MainInteraction_002 [SD+PA] (positive control, text only)',
    ]);
  });

  it('issuer --list prints the issuer definitions; run without an adapter prints the usage', async () => {
    let out = '';
    let err = '';
    const io = { out: (text: string) => void (out += text), err: (text: string) => void (err += text) };
    expect(await issuerMain(['--list'], io)).toBe(0);
    expect(out).toContain(`${CONTROL} [SD+PA] (positive control)`);
    expect(await issuerMain(['run'], io)).toBe(2);
    expect(err).toContain('eudi-pcaf issuer run --adapter <eudiplo|path>');
  });
});

describe('issuer ICS', () => {
  const ics: IssuerIcs = { profiles: ['P-PID', 'P-SD', 'P-PA'], items: { 'ICS-02.SD': 'pid-sd-jwt-vc', 'ICS-03.tx_code': 'with and without' } };

  it('applies a variant the ICS declares, not one it does not', () => {
    expect(issuerApplicability(all[1], ics)).toEqual([]);
    expect(issuerApplicability(all[2], ics).join()).toContain('P-MD');
  });

  it('resolves configuration references against ICS-02', () => {
    expect(resolveConfigurations(['ICS-02.SD', 'literal-id'], ics)).toEqual(['pid-sd-jwt-vc', 'literal-id']);
    expect(() => resolveConfigurations(['ICS-02.MD'], ics)).toThrow(/ICS-02.MD/);
  });

  it('uses a tx_code unless the Provider declares offers without one only', () => {
    expect(usesTxCode(ics)).toBe(true);
    expect(usesTxCode({ ...ics, items: { 'ICS-03.tx_code': 'without' } })).toBe(false);
  });
});

// Issue 27: the ICS of the Provider instance of each category.
describe('category ICS', () => {
  it('takes the top level for its category, and a categories entry over the top level items for another', async () => {
    const { categoryIcs, providerCategories } = await import('../src/issuer/ics');
    const ics: IssuerIcs = {
      profiles: ['P-PID', 'P-SD', 'P-PA'],
      items: { 'ICS-02.SD': 'pid-sd', 'ICS-07': 'Yes', 'ICS-14.T_skew': 'PT5S' },
      categories: { Q: { profiles: ['P-Q', 'P-SD', 'P-PA', 'P-NDB'], items: { 'ICS-02.SD': 'qeaa-sd', 'ICS-07': 'No' } } },
    };
    expect(providerCategories(ics)).toEqual(['PID', 'Q']);
    expect(categoryIcs(ics, 'PID')?.items['ICS-02.SD']).toBe('pid-sd');
    expect(categoryIcs(ics, 'Q')).toEqual({ profiles: ['P-Q', 'P-SD', 'P-PA', 'P-NDB'], items: { 'ICS-02.SD': 'qeaa-sd', 'ICS-07': 'No', 'ICS-14.T_skew': 'PT5S' } });
    expect(categoryIcs(ics, 'E')).toBeUndefined();
    expect(resolveConfigurations(['ICS-02.SD'], categoryIcs(ics, 'Q') as IssuerIcs)).toEqual(['qeaa-sd']);
  });
});

// Issue 27: POLICY (ICS-18) for an unobtainable WIA or KA status, and POLICY (ICS-07) for revocation chaining.
describe('POLICY of an Attestation Provider', () => {
  const expect18 = { codes: ['POLICY' as const], policy: 'ICS-18' as const, text: '' };
  const expect07 = { codes: ['POLICY' as const], policy: 'ICS-07' as const, text: '' };

  it('gives REJ for reject, ISS for accept, and REJ for a PID Provider whatever it declares', async () => {
    const { unobtainableStatusPolicy } = await import('../src/issuer/trust');
    expect(unobtainableStatusPolicy(expect18, { profiles: ['P-Q'], items: { 'ICS-18': 'reject' } }).expect.codes).toEqual(['REJ']);
    expect(unobtainableStatusPolicy(expect18, { profiles: ['P-E'], items: { 'ICS-18': 'accept, with a warning' } }).expect.codes).toEqual(['ISS']);
    expect(unobtainableStatusPolicy(expect18, { profiles: ['P-PID'], items: { 'ICS-18': 'accept' } }).expect.codes).toEqual(['REJ']);
    // An attestation without the status claim itself: with `accept` the outcome is recorded; `reject` and a PID Provider as before.
    const missing = { ...expect18, acceptRecorded: true as const };
    expect(unobtainableStatusPolicy(missing, { profiles: ['P-E'], items: { 'ICS-18': 'accept' } })).toMatchObject({ expect: { codes: ['INFO'] }, reason: expect.stringContaining('the outcome is recorded (INFO)') });
    expect(unobtainableStatusPolicy(missing, { profiles: ['P-Q'], items: { 'ICS-18': 'reject' } }).expect.codes).toEqual(['REJ']);
    expect(unobtainableStatusPolicy(missing, { profiles: ['P-PID'], items: { 'ICS-18': 'accept' } }).expect.codes).toEqual(['REJ']);
    expect(() => unobtainableStatusPolicy(expect18, { profiles: ['P-PB'], items: {} })).toThrow(/declared policy/);
  });

  it('gives REVOKED(T_chain) for a Provider that chains and UNCHANGED for one that does not', async () => {
    const { chainingPolicy } = await import('../src/issuer/trust');
    expect(chainingPolicy(expect07, { profiles: ['P-Q', 'P-CHAIN'], items: { 'ICS-07': 'Yes', 'ICS-07.T_chain': 'PT7M' } })?.expect.codes).toEqual(['REVOKED(T_chain)']);
    expect(chainingPolicy(expect07, { profiles: ['P-E'], items: { 'ICS-07': 'No' } })?.expect.codes).toEqual(['UNCHANGED']);
    expect(chainingPolicy({ codes: ['UNCHANGED'], text: '' }, { profiles: [], items: {} })).toBeUndefined();
  });
});

describe('issuer run report', () => {
  // A run whose ICS declares no Provider instance: every result NOT APPLICABLE without starting a harness, and the
  // report written with report.html next to report.json.
  it('writes report.html with one index entry per result', async () => {
    const reportDir = await mkdtemp(join(tmpdir(), 'eudi-pcaf-issuer-'));
    const { report, reportPath, htmlPath } = await runIssuerConformance({
      adapter: { name: 'none' } as IssuerAdapter,
      ics: { profiles: [], items: {} },
      definitions: all,
      reportDir,
      harnessHost: '127.0.0.1',
    });
    expect(report.results.map((r) => r.verdict)).toEqual(['NOT APPLICABLE', 'NOT APPLICABLE', 'NOT APPLICABLE', 'NOT APPLICABLE']);
    expect(htmlPath).toBe(join(reportPath, '..', 'report.html'));
    const index = JSON.parse(/<script id="pcaf-index" type="application\/json">([\s\S]*?)<\/script>/.exec(await readFile(htmlPath!, 'utf8'))![1]);
    expect(index).toMatchObject({ suite: 'issuer', run: { id: report.run.id } });
    expect(index.results.map((r: { testCase: string; group: string }) => `${r.testCase} ${r.group}`)).toEqual(report.results.map((r) => `${r.testCase} ${r.variant}`));
  });
});

describe('issuer scheduling', () => {
  // A test case that inspects what the Provider sent to the harness services reads state every test case shares.
  const inspecting = (d: IssuerTestCaseDefinition): IssuerTestCaseDefinition => ({ ...d, steps: [...d.steps, { text: '', run: { kind: 'inspect', ofSteps: [1] }, expect: { codes: ['CONF'], text: '' } }] });
  const control = make(CONTROL, ['SD', 'PA']);
  const negative = make('PP_WS_SM_KeyAttestation_004_UF', ['SD', 'PA'], CONTROL);
  const other = make('PP_WS_SM_ProofOfPossession_001_UF', ['SD', 'PA'], CONTROL);
  const sharing = inspecting(make('PP_WS_IA_MainInteraction_009', ['SD', 'PA']));
  const gated = make('PP_WS_SM_ProofOfPossession_002_UF', ['SD', 'PA'], 'PP_WS_IA_MainInteraction_009');

  const trace = async (definitions: IssuerTestCaseDefinition[], concurrency: number) => {
    const events: string[] = [];
    let running = 0;
    let most = 0;
    await scheduleIssuer(definitions, concurrency, async (d) => {
      running += 1;
      most = Math.max(most, running);
      events.push(`start ${d.id}`);
      await new Promise((resolve) => setTimeout(resolve, d.id === CONTROL ? 20 : 5));
      events.push(`end ${d.id}`);
      running -= 1;
    });
    return { events, most };
  };

  it('tells the test cases that share the Provider state', () => {
    expect([control, negative, sharing].map(sharesProviderState)).toEqual([false, false, true]);
  });

  it('runs one at a time in order with concurrency 1', async () => {
    const { events, most } = await trace([control, sharing, negative], 1);
    expect(most).toBe(1);
    expect(events.filter((e) => e.startsWith('start'))).toEqual([`start ${CONTROL}`, 'start PP_WS_IA_MainInteraction_009', 'start PP_WS_SM_KeyAttestation_004_UF']);
  });

  it('overlaps the others, starts a negative after its control, and runs the shared ones and what they gate last, alone', async () => {
    const { events, most } = await trace([control, sharing, negative, other, gated], 4);
    expect(most).toBe(2);
    const at = (event: string) => events.indexOf(event);
    expect(at('start PP_WS_SM_KeyAttestation_004_UF')).toBeGreaterThan(at(`end ${CONTROL}`));
    expect(at('start PP_WS_SM_ProofOfPossession_001_UF')).toBeGreaterThan(at(`end ${CONTROL}`));
    expect(events.slice(-4)).toEqual(['start PP_WS_IA_MainInteraction_009', 'end PP_WS_IA_MainInteraction_009', 'start PP_WS_SM_ProofOfPossession_002_UF', 'end PP_WS_SM_ProofOfPossession_002_UF']);
  });

  it('runs the shared ones after the work alongside, which overlaps the others', async () => {
    const events: string[] = [];
    const alongside = new Promise<void>((resolve) => setTimeout(() => {
      events.push('alongside done');
      resolve();
    }, 40));
    events.push('alongside started');
    await scheduleIssuer([control, sharing, negative], 4, async (d) => {
      events.push(`start ${d.id}`);
      await new Promise((resolve) => setTimeout(resolve, 5));
    }, alongside);
    expect(events.slice(0, 2)).toEqual(['alongside started', `start ${CONTROL}`]);
    expect(events.indexOf('start PP_WS_SM_KeyAttestation_004_UF')).toBeLessThan(events.indexOf('alongside done'));
    expect(events.slice(-2)).toEqual(['alongside done', 'start PP_WS_IA_MainInteraction_009']);
  });

  it('refuses a concurrency that is not a positive integer', async () => {
    await expect(scheduleIssuer([control], 0, async () => {})).rejects.toThrow(/positive integer/);
  });
});
