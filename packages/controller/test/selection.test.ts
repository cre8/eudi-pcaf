import { acc, comments, defineTestCase, flowsOf, ics, pid, preconditions, presentationStep, relevancy, step } from '@eudi-pcaf/core';
import { definitions } from '@eudi-pcaf/definitions';
import { describe, expect, it } from 'vitest';
import { applicability } from '../src/ics';
import { selectTestCases } from '../src/runner';

const CONTROL_A = 'RP_WS_IA_MainInteraction_001a';
const CONTROL_B = 'RP_WS_IA_MainInteraction_001b';

const make = (id: string, control?: string | [string, string]) =>
  defineTestCase({
    id,
    objective: '',
    references: [],
    profile: [ics.requestsSdJwtVc],
    relevancy: relevancy.genericRequired,
    technology: [],
    preconditions: [
      ...preconditions.base,
      ...(typeof control === 'string' ? [preconditions.control(control)] : control ? [preconditions.controlOfFlow(control)] : []),
    ],
    control,
    steps: [step({ ...presentationStep.valid({ query: 'default_query_pid', credential: pid.sdJwtVc() }), expect: acc() })],
  });

const all = [make('RP_WS_SM_Validity_001a_UF', CONTROL_A), make(CONTROL_A), make('RP_WS_SM_Validity_002a', CONTROL_A)];

describe('selection', () => {
  it('adds the positive control of a selected test case and runs it first', () => {
    expect(selectTestCases(all, ['RP_WS_SM_Validity_002a']).map((d) => d.id)).toEqual([CONTROL_A, 'RP_WS_SM_Validity_002a']);
  });

  it('accepts patterns', () => {
    expect(selectTestCases(all, ['RP_WS_SM_Validity_*']).map((d) => d.id)).toEqual([CONTROL_A, 'RP_WS_SM_Validity_001a_UF', 'RP_WS_SM_Validity_002a']);
  });

  it('adds every defined alternative of a control', () => {
    const encryption = make('RP_WS_SM_SessionEncryption_001a_UF', [CONTROL_A, CONTROL_B]);
    expect(selectTestCases([...all, encryption], ['RP_WS_SM_SessionEncryption_*']).map((d) => d.id)).toEqual([
      CONTROL_A,
      'RP_WS_SM_SessionEncryption_001a_UF',
    ]);
  });

  // The positive test case of a feature gates its negative ones and is itself gated by the positive control of the
  // format (RP_WS_SM_Revocation_010 and _009_UF): the controls of every level are added, and each test case comes
  // after its controls, whatever the order of the definitions.
  it('adds the control of a control and orders the test cases by control level', () => {
    const feature = 'RP_WS_SM_Revocation_010';
    const chained = [make('RP_WS_SM_Revocation_009_UF', feature), make(feature, CONTROL_A), ...all];
    expect(selectTestCases(chained, ['RP_WS_SM_Revocation_009_UF']).map((d) => d.id)).toEqual([CONTROL_A, feature, 'RP_WS_SM_Revocation_009_UF']);
    expect(selectTestCases(chained).map((d) => d.id)).toEqual([CONTROL_A, feature, 'RP_WS_SM_Validity_001a_UF', 'RP_WS_SM_Validity_002a', 'RP_WS_SM_Revocation_009_UF']);
  });

  it('every definition comes after all of its controls, through every level', () => {
    const order = selectTestCases(definitions).map((d) => d.id);
    for (const definition of definitions) {
      for (const control of Array.isArray(definition.control) ? definition.control : definition.control ? [definition.control] : []) {
        expect(order.indexOf(control), `${control} before ${definition.id}`).toBeGreaterThanOrEqual(0);
        expect(order.indexOf(control), `${control} before ${definition.id}`).toBeLessThan(order.indexOf(definition.id));
      }
    }
  });

  it('refuses a control that is an unhappy-flow test case, and a test case as its own control', () => {
    expect(() => make('RP_WS_SM_Validity_003a', 'RP_WS_SM_Validity_001a_UF')).toThrow(/control/);
    expect(() => make('RP_WS_SM_Validity_003a', 'RP_WS_SM_Validity_003a')).toThrow(/its own control/);
  });

  it('refuses a selection that matches nothing', () => {
    expect(() => selectTestCases(all, ['nothing'])).toThrow(/no executable test case matches/);
  });

  it('refuses a control that the preconditions do not name, and the reverse', () => {
    expect(() => defineTestCase({ ...make('RP_WS_SM_Validity_003a'), control: CONTROL_A })).toThrow(/control/);
    expect(() =>
      defineTestCase({ ...make('RP_WS_SM_Validity_003a'), preconditions: [...preconditions.base, preconditions.control(CONTROL_A)] }),
    ).toThrow(/control/);
  });

  it('runs a test case in the flow its profile names, otherwise in every flow', () => {
    expect(flowsOf(all[0])).toEqual(['redirect', 'dc-api']);
    expect(flowsOf({ ...all[0], profile: [ics.supportsDcApi] })).toEqual(['dc-api']);
    expect(flowsOf({ ...all[0], profile: [ics.requestsMdoc, ics.supportsRedirects] })).toEqual(['redirect']);
  });

  it('every baseline test case without a flow in its profile says to run once per flow', () => {
    const everyFlow = definitions.filter((d) => flowsOf(d).length === 2);
    expect(everyFlow.filter((d) => !d.comments?.includes(comments.flow)).map((d) => d.id)).toEqual([]);
  });

  it('marks a test case not applicable when the ICS does not meet its profile', () => {
    expect(applicability(all[0], { items: { 'RP.G.1': 'Yes' } })).toEqual([]);
    expect(applicability(all[0], { items: { 'RP.G.1': 'No' } })[0]).toMatch(/RP.G.1/);
  });
});
