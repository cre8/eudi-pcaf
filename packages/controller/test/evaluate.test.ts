import { acc, all, fetched, nofetch, nostat, policyApplicationSpecificStatus, rej } from '@eudi-pcaf/core';
import { PID_QUERY } from '@eudi-pcaf/forge';
import { describe, expect, it } from 'vitest';
import { boundaryVerdict, evaluate, evaluateAccept, type EvaluationInput, evaluateReject } from '../src/evaluate';

const query = PID_QUERY;
const issued = { iss: 'https://pp-a.rp-test', family_name: 'Mustermann', given_name: 'Erika', birthdate: '1964-08-12', nationalities: ['DE'] };
const released = { family_name: 'Mustermann', given_name: 'Erika', birthdate: '1964-08-12' };

describe('ACC', () => {
  it('passes when exactly the requested attributes are released with the issued values', () => {
    expect(evaluateAccept({ outcome: 'success', releasedAttributes: released, raw: {} }, query, issued, 200).verdict).toBe('PASS');
  });

  it('ignores technical claims the Relying Party passes along', () => {
    const withTechnical = { ...released, iss: 'https://pp-a.rp-test', vct: 'urn:eudi:pid:1', iat: 1, exp: 2 };
    expect(evaluateAccept({ outcome: 'success', releasedAttributes: withTechnical, raw: {} }, query, issued, 200).verdict).toBe('PASS');
  });

  it.each([
    ['a missing attribute', { family_name: 'Mustermann', given_name: 'Erika' }, /missing birthdate/],
    ['a wrong value', { ...released, given_name: 'Max' }, /wrong values for given_name/],
    ['an attribute that was not requested', { ...released, nationalities: ['DE'] }, /not requested: nationalities/],
  ])('fails for %s', (_name, attributes, reason) => {
    const evaluation = evaluateAccept({ outcome: 'success', releasedAttributes: attributes, raw: {} }, query, issued, 200);
    expect(evaluation.verdict).toBe('FAIL');
    expect(evaluation.reason).toMatch(reason);
  });

  // Catalogue section 8.10: a byte string of an mdoc (`portrait`) has no JSON form; it is compared by its octets.
  it('compares a released byte string by its octets', () => {
    const portrait = Uint8Array.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0xfb, 0xff]);
    const claims = { ns: { portrait, family_name: 'Mustermann' } };
    const q = { credentials: [{ id: 'pid', format: 'mso_mdoc', claims: [{ path: ['ns', 'portrait'] }] }] };
    const accept = (value: unknown) => evaluateAccept({ outcome: 'success', releasedAttributes: { 'ns.portrait': value }, raw: {} }, q, claims, 200);
    expect(accept(Buffer.from(portrait).toString('base64url')).verdict).toBe('PASS');
    expect(accept(Buffer.from(portrait).toString('base64')).verdict).toBe('PASS');
    expect(accept([...portrait]).verdict).toBe('PASS');
    // Another octet, a truncated value, text that is no encoding, and the object a JSON serialiser makes of the bytes.
    expect(accept(Buffer.from([...portrait.slice(0, 7), 0]).toString('base64url')).reason).toMatch(/wrong values for ns\.portrait/);
    expect(accept(Buffer.from(portrait.slice(0, 7)).toString('base64url')).reason).toMatch(/wrong values for ns\.portrait/);
    expect(accept('a portrait').reason).toMatch(/wrong values for ns\.portrait/);
    expect(accept({ 0: 255, 1: 216 }).verdict).toBe('FAIL');
  });

  // Catalogue section 8.9: a claims path into an array. An index is part of the released name, a `null` is not.
  it('compares the element an index selects, and the array a null selects', () => {
    const claims = { nationalities: ['DE', 'FR'] };
    const first = { credentials: [{ id: 'pid', format: 'dc+sd-jwt', claims: [{ path: ['nationalities', 0] }] }] };
    const all = { credentials: [{ id: 'pid', format: 'dc+sd-jwt', claims: [{ path: ['nationalities', null] }] }] };
    const accept = (q: typeof first | typeof all, releasedAttributes: Record<string, unknown>) => evaluateAccept({ outcome: 'success', releasedAttributes, raw: {} }, q, claims, 200);
    expect(accept(first, { 'nationalities.0': 'DE' }).verdict).toBe('PASS');
    expect(accept(first, { 'nationalities.0': 'FR' }).reason).toMatch(/wrong values for nationalities\.0/);
    // The array itself, released under the path before the index, is read element by element.
    expect(accept(first, { nationalities: ['DE'] }).verdict).toBe('PASS');
    expect(accept(first, { nationalities: ['FR'] }).reason).toMatch(/wrong values for nationalities\.0/);
    expect(accept(first, { nationalities: ['DE', 'FR'] }).reason).toMatch(/not requested: nationalities\.1/);
    expect(accept(first, { nationalities: [] }).reason).toMatch(/missing nationalities\.0/);
    expect(accept(all, { nationalities: ['DE', 'FR'] }).verdict).toBe('PASS');
    expect(accept(all, { nationalities: ['DE'] }).reason).toMatch(/wrong values for nationalities/);
  });

  it('fails when the result is not success, or response_uri answered 4xx', () => {
    expect(evaluateAccept({ outcome: 'failure', raw: {} }, query, issued, 200).verdict).toBe('FAIL');
    expect(evaluateAccept({ outcome: 'success', releasedAttributes: released, raw: {} }, query, issued, 400).verdict).toBe('FAIL');
  });
});

describe('REJ', () => {
  it('passes for a reported failure or HTTP 4xx at response_uri', () => {
    expect(evaluateReject({ outcome: 'failure', raw: {} }, 200).verdict).toBe('PASS');
    expect(evaluateReject({ outcome: 'pending', raw: {} }, 400).verdict).toBe('PASS');
  });

  it('fails for HTTP 5xx, released attributes or success', () => {
    expect(evaluateReject({ outcome: 'failure', raw: {} }, 500).verdict).toBe('FAIL');
    expect(evaluateReject({ outcome: 'failure', releasedAttributes: released, raw: {} }, 400).verdict).toBe('FAIL');
    expect(evaluateReject({ outcome: 'success', raw: {} }, 200).verdict).toBe('FAIL');
  });

  it('is inconclusive when the faulty response was not delivered', () => {
    expect(evaluateReject({ outcome: 'pending', raw: {} }, undefined).verdict).toBe('INCONCLUSIVE');
  });
});

const input = (overrides: Partial<EvaluationInput>): EvaluationInput => ({
  result: { outcome: 'failure', raw: {} },
  query,
  issuedClaims: issued,
  responseStatus: 400,
  ics: { items: { 'RP.R.2': 'Reject', 'RP.R.3': 'None' } },
  category: 'pid',
  statusRequests: 0,
  ...overrides,
});
const success = { outcome: 'success' as const, releasedAttributes: released, raw: {} };

describe('NOFETCH and FETCHED', () => {
  it('read the Test Status Provider log of the step', () => {
    expect(evaluate(all(rej(), nofetch()), input({})).verdict).toBe('PASS');
    expect(evaluate(all(rej(), nofetch()), input({ statusRequests: 1 })).verdict).toBe('FAIL');
    expect(evaluate(all(acc(), fetched()), input({ result: success, responseStatus: 200, statusRequests: 1 })).verdict).toBe('PASS');
    expect(evaluate(all(acc(), fetched()), input({ result: success, responseStatus: 200 })).verdict).toBe('FAIL');
  });
});

describe('NOSTAT', () => {
  it('rejects a PID whatever the declared policy', () => {
    expect(evaluate(nostat(), input({ ics: { items: { 'RP.R.2': 'Accept and flag as status unknown' } } })).verdict).toBe('PASS');
    expect(evaluate(nostat(), input({ result: success, responseStatus: 200 })).verdict).toBe('FAIL');
  });

  it('follows RP.R.2 for other categories, and an accepted credential must be flagged status-unknown', () => {
    const accept = { items: { 'RP.R.2': 'Accept and flag as status unknown' } };
    expect(evaluate(nostat(), input({ category: 'qeaa', ics: accept, result: { ...success, flags: ['status-unknown'] }, responseStatus: 200 })).verdict).toBe('PASS');
    expect(evaluate(nostat(), input({ category: 'qeaa', ics: accept, result: success, responseStatus: 200 })).verdict).toBe('FAIL');
    expect(evaluate(nostat(), input({ category: 'eaa' })).verdict).toBe('PASS');
  });
});

describe('POLICY (RP.R.3)', () => {
  const policy = policyApplicationSpecificStatus('0x03');
  it('rejects when no meaning is declared', () => {
    expect(evaluate(policy, input({})).verdict).toBe('PASS');
    expect(evaluate(policy, input({ result: success, responseStatus: 200 })).verdict).toBe('FAIL');
  });

  it('accepts or rejects as declared, and leaves other meanings to review', () => {
    expect(evaluate(policy, input({ ics: { items: { 'RP.R.3': '0x03=valid' } }, result: success, responseStatus: 200 })).verdict).toBe('PASS');
    expect(evaluate(policy, input({ ics: { items: { 'RP.R.3': '0x03=invalid' } } })).verdict).toBe('PASS');
    expect(evaluate(policy, input({ ics: { items: { 'RP.R.3': '0x03=step-up authentication' } } })).verdict).toBe('REVIEW');
  });
});

describe('a step with a time value at the boundary that failed after the value changed sides is inconclusive', () => {
  const times = { skewSeconds: 60 };

  it.each([
    // A value in the future just outside the tolerance comes inside it after the boundary margin (60 s here).
    ['credential.nbf-just-future', 60],
    ['mdoc.valid-from-just-future', 60],
    ['presentation.kb-iat-just-future', 60],
    ['presentation.kb-nbf-future', 60],
    ['credential.signer-not-yet-valid-just', 60],
    ['mdoc.intermediate-not-yet-valid-just', 60],
    ['status-list.iat-just-future', 60],
    ['status-list-cwt.signer-not-yet-valid-just', 60],
    // A value in the past inside the window leaves it after the other half of the window.
    ['credential.exp-within-skew', 30],
    ['mdoc.valid-until-within-skew', 30],
    ['status-list.exp-within-skew', 30],
    ['status-list-cwt.exp-within-skew', 30],
    ['identifier-list.exp-within-skew', 30],
  ])('%s keeps its side for %i s', (fault, budget) => {
    expect(boundaryVerdict('FAIL', [fault], budget, times)).toBeUndefined();
    expect(boundaryVerdict('FAIL', [fault], budget + 1, times)).toMatch(new RegExp(`keeps its side of the boundary for ${budget} s only`));
    expect(boundaryVerdict('PASS', [fault], budget + 1, times)).toBeUndefined();
  });

  it.each([
    'credential.exp-just-past',
    'credential.exp-past',
    'credential.nbf-within-skew',
    'credential.nbf-future',
    'mdoc.valid-until-just-past',
    'mdoc.valid-from-within-skew',
    'presentation.kb-iat-just-past',
    'presentation.kb-iat-within-skew',
    'presentation.kb-exp-past',
    'presentation.kb-iat-within-kb',
    'credential.signer-expired-just',
    'status-list.exp-just-past',
    'status-list.iat-within-skew',
    'identifier-list.exp-just-past',
    'credential.signature-bitflip',
  ])('%s has no such time: a FAIL stays a FAIL', (fault) => {
    expect(boundaryVerdict('FAIL', [fault], 3600, times)).toBeUndefined();
  });

  it('the margin is at least one minute for a smaller tolerance, and a step without a fault is left alone', () => {
    expect(boundaryVerdict('FAIL', ['credential.nbf-just-future'], 60, { skewSeconds: 5 })).toBeUndefined();
    expect(boundaryVerdict('FAIL', ['credential.nbf-just-future'], 61, { skewSeconds: 5 })).toBeDefined();
    expect(boundaryVerdict('FAIL', ['credential.exp-within-skew'], 4, { skewSeconds: 5 })).toBeDefined();
    expect(boundaryVerdict('FAIL', [], 3600, times)).toBeUndefined();
  });
});
