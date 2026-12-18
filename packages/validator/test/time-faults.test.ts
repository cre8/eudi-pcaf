// The time values of the coverage audit of 2026-12-17 (catalogue section 8.7): the faults that put a time value inside
// the declared clock tolerance, just outside it, of another type, missing, or inconsistent with the value next to it.
// The general self-validation (faults.test.ts) shows that each fails exactly its target check, or none; these tests
// show the reason it fails for, and that the artifact differs from the valid one in the named time value only.
import { BOUNDARY_MARGIN_FLOOR_SECONDS, boundaryMarginSeconds, FAULT_IDS, type FaultId, faultInfo, identifierListToken, pid, pidQueryOf, presentation, statusListToken } from '@eudi-pcaf/core';
import { base64url, type CborMap, dateOf, decodeCbor, EXPIRED_LIFETIME, decodeEmbedded, decodeJws, type ForgedCredential, isSignerFault, mdocValidity, readCose, Tagged } from '@eudi-pcaf/forge';
import { beforeAll, describe, expect, it } from 'vitest';
import { validatePath } from '../src/index';
import { Fixture, KB_MAX_AGE, SKEW } from './fixture';

let fixture: Fixture;

beforeAll(async () => {
  fixture = await Fixture.create();
});

/** `T_skew` plus the boundary margin, and half of `T_skew`, for the tolerance of the self-validation. */
const JUST = SKEW + boundaryMarginSeconds(SKEW);
const HALF = Math.floor(SKEW / 2);
/** Seconds the build of an artifact may take in a test run. */
const SLACK = 20;
const nowSeconds = () => Math.floor(Date.now() / 1000);
const b64 = (der: Uint8Array) => Buffer.from(der).toString('base64');

/** A presentation of the PID with `fault`, in the format and for the query the fault applies to. */
const actionWith = (fault: FaultId) => {
  const info = faultInfo(fault);
  const format = info.format === 'mso_mdoc' || info.format === 'cwt' ? 'mso_mdoc' : 'dc+sd-jwt';
  const only = (point: string) => (info.point === point ? [fault] : []);
  return presentation({
    query: info.query ?? pidQueryOf(format),
    credential: pid.of(format, { faults: only('credential'), ...(info.issuer ? { issuer: info.issuer } : {}) }),
    ...(info.point === 'identifier-list'
      ? { identifierList: identifierListToken.cwt({ contains: false, faults: [fault] }) }
      : { statusList: statusListToken.of(format === 'mso_mdoc' ? 'cwt' : 'jwt', { faults: only('status-list') }) }),
    response: { faults: only('presentation') },
  });
};

/** The reason the reference validator gives in the target check of each time fault that has one. */
const REASONS: Partial<Record<FaultId, RegExp>> = {
  'credential.exp-just-past': /expired: exp/,
  'credential.nbf-just-future': /not yet valid: nbf/,
  'credential.exp-string': /^exp "\d+" is not a NumericDate/,
  'credential.nbf-string': /^nbf "\d+" is not a NumericDate/,
  'credential.iat-string': /^iat "\d+" is not a NumericDate/,
  'credential.exp-before-nbf': /expired: exp/,
  'mdoc.valid-until-just-past': /expired: validUntil/,
  'mdoc.valid-from-just-future': /not yet valid: validFrom/,
  'mdoc.no-signed': /validityInfo\.signed is not a tdate/,
  'mdoc.no-valid-from': /validityInfo\.validFrom is not a tdate/,
  'mdoc.no-valid-until': /validityInfo\.validUntil is not a tdate/,
  'mdoc.valid-until-not-a-date': /validityInfo\.validUntil is not a tdate/,
  'mdoc.signed-not-a-date': /validityInfo\.signed is not a tdate/,
  'mdoc.valid-from-not-a-date': /validityInfo\.validFrom is not a tdate/,
  'mdoc.valid-until-untagged': /validityInfo\.validUntil is not a tdate/,
  'mdoc.valid-until-before-valid-from': /expired: validUntil/,
  'presentation.kb-iat-just-past': /older than T_kb/,
  'presentation.kb-iat-just-future': /in the future/,
  'presentation.kb-iat-string': /KB-JWT iat "\d+" is not a NumericDate/,
  'presentation.kb-nbf-string': /KB-JWT nbf "\d+" is not a NumericDate/,
  'presentation.kb-exp-past': /KB-JWT exp \d+ has passed/,
  'presentation.kb-nbf-future': /KB-JWT nbf \d+ has not come/,
  'credential.signer-expired-just': /expired beyond the tolerance signer,\S* has expired/,
  'credential.signer-not-yet-valid-just': /valid beyond the tolerance signer,\S* is not yet valid/,
  'credential.signer-expired-within-skew': /expired within the tolerance signer,\S* has expired/,
  'credential.signer-not-yet-valid-within-skew': /valid within the tolerance signer,\S* is not yet valid/,
  'credential.intermediate-expired-just': /CA-PP-I-INT expired beyond the tolerance,\S* has expired/,
  'credential.intermediate-not-yet-valid-just': /CA-PP-I-INT valid beyond the tolerance,\S* is not yet valid/,
  'mdoc.signer-expired-just': /expired beyond the tolerance document signer,\S* has expired/,
  'mdoc.signer-expired-within-skew': /expired within the tolerance document signer,\S* has expired/,
  'mdoc.intermediate-expired-just': /CA-PP-I-INT expired beyond the tolerance,\S* has expired/,
  'mdoc.intermediate-not-yet-valid-just': /CA-PP-I-INT valid beyond the tolerance,\S* is not yet valid/,
  'status-list.exp-just-past': /expired: exp/,
  'status-list.exp-string': /exp is not a number/,
  'status-list.iat-string': /missing iat/,
  'status-list.ttl-string': /ttl "300" is not a positive number/,
  'status-list.ttl-negative': /ttl -300 is not a positive number/,
  'status-list.exp-before-iat': /expired: exp/,
  'status-list.iat-just-future': /lies in the future/,
  'status-list.signer-expired-just': /signer expired beyond the tolerance,\S* has expired/,
  'status-list.signer-not-yet-valid-just': /signer valid beyond the tolerance,\S* is not yet valid/,
  'status-list.signer-expired-within-skew': /signer expired within the tolerance,\S* has expired/,
  'status-list.signer-not-yet-valid-within-skew': /signer valid within the tolerance,\S* is not yet valid/,
  'status-list-cwt.exp-just-past': /expired: exp/,
  'status-list-cwt.exp-text': /exp is not a number/,
  'status-list-cwt.iat-text': /missing iat/,
  'status-list-cwt.ttl-text': /ttl "300" is not a positive number/,
  'status-list-cwt.ttl-negative': /ttl -300 is not a positive number/,
  'status-list-cwt.exp-before-iat': /expired: exp/,
  'status-list-cwt.iat-just-future': /lies in the future/,
  'status-list-cwt.signer-expired-just': /signer expired beyond the tolerance,\S* has expired/,
  'status-list-cwt.signer-not-yet-valid-just': /signer valid beyond the tolerance,\S* is not yet valid/,
  'status-list-cwt.signer-expired-within-skew': /signer expired within the tolerance,\S* has expired/,
  'status-list-cwt.signer-not-yet-valid-within-skew': /signer valid within the tolerance,\S* is not yet valid/,
  'identifier-list.exp-just-past': /expired: exp/,
  'identifier-list.no-exp': /missing exp/,
  'identifier-list.exp-text': /missing exp/,
  'credential.expiry-date-impossible': /date_of_expiry is "2031-02-30", not a full-date/,
  'credential.expiry-date-integer': /date_of_expiry is 20310831, not a full-date/,
  'mdoc.expiry-date-impossible': /expiry_date is Tagged, not a full-date/,
  'mdoc.expiry-date-tstr': /expiry_date is "2031-08-31", not a full-date/,
};

/** The time faults that every check passes: a value inside a declared window, or one no rule of the validator refuses. */
const PASSING: FaultId[] = [
  'credential.nbf-within-skew',
  'credential.no-exp',
  'credential.no-iat',
  'mdoc.valid-until-within-skew',
  'mdoc.valid-from-within-skew',
  'mdoc.valid-until-epoch',
  'mdoc.signed-future',
  'mdoc.valid-from-before-signed',
  'presentation.kb-iat-within-kb',
  'presentation.kb-iat-within-skew',
  'status-list.exp-within-skew',
  'status-list.no-exp',
  'status-list.no-exp-no-ttl',
  'status-list.iat-within-skew',
  'status-list-cwt.exp-within-skew',
  'status-list-cwt.no-exp',
  'status-list-cwt.no-exp-no-ttl',
  'status-list-cwt.iat-within-skew',
  'identifier-list.exp-within-skew',
  'credential.expiry-date-future',
];

const TIME_FAULTS = [...(Object.keys(REASONS) as FaultId[]), ...PASSING];

const issuerPayload = (forged: ForgedCredential) => decodeJws((forged.credential as string).split('~')[0]).payload;
const msoOf = (forged: ForgedCredential) => decodeEmbedded<CborMap>(decodeCbor(readCose(decodeCbor<CborMap>(forged.credential as Uint8Array).get('issuerAuth')).payload as Uint8Array));
const validityInfoOf = (forged: ForgedCredential) => msoOf(forged).get('validityInfo') as CborMap;
const cwtClaims = (token: Uint8Array) => decodeCbor<CborMap>(readCose(decodeCbor(token)).payload as Uint8Array);
/** `value` lies `offset` seconds from now, give or take the time the build took. */
const expectAt = (value: number, offset: number, since: number) => {
  expect(value).toBeGreaterThanOrEqual(since + offset - 1);
  expect(value).toBeLessThanOrEqual(nowSeconds() + offset + 1);
};
const without = (value: Record<string, unknown>, ...names: string[]) => Object.fromEntries(Object.entries(value).filter(([name]) => !names.includes(name)));

describe('the boundary margin', () => {
  it('is the greater of the declared clock tolerance and one minute', () => {
    expect(BOUNDARY_MARGIN_FLOOR_SECONDS).toBe(60);
    expect([0, 30, 60, 61, 300].map(boundaryMarginSeconds)).toEqual([60, 60, 60, 61, 300]);
  });

  it('every time fault this file names is a fault of the catalogue, and none is named twice', () => {
    expect(TIME_FAULTS.filter((fault) => !FAULT_IDS.includes(fault))).toEqual([]);
    expect(new Set(TIME_FAULTS).size).toBe(TIME_FAULTS.length);
    expect(TIME_FAULTS).toHaveLength(81);
  });
});

describe('each time fault fails its target check for its own reason, or passes every check', () => {
  it.each(Object.entries(REASONS) as [FaultId, RegExp][])('%s', async (fault, reason) => {
    const result = await fixture.validate(actionWith(fault));
    const target = faultInfo(fault).target;
    expect(result.failures).toEqual([target]);
    expect(result.credential?.checks.find((check) => check.check === target)?.detail).toMatch(reason);
  });

  it.each(PASSING)('%s passes every check', async (fault) => {
    expect(faultInfo(fault).target).toBeNull();
    expect((await fixture.validate(actionWith(fault))).failures).toEqual([]);
  });
});

describe('the time faults of an SD-JWT VC change the named claim only', () => {
  const valid = async () => issuerPayload((await fixture.validate(presentation({ query: 'default_query_pid', credential: pid.sdJwtVc() }))).forged) as Record<string, number>;

  it('credential.exp-just-past: the period ends T_skew plus the margin ago, and iat and nbf lie one hour before exp, within the validity period of the signing certificate', async () => {
    const since = nowSeconds();
    const payload = issuerPayload((await fixture.validate(actionWith('credential.exp-just-past'))).forged) as Record<string, number>;
    expectAt(payload.exp, -JUST, since);
    expect(payload.exp - payload.iat).toBe(EXPIRED_LIFETIME);
    expect(payload.exp - payload.nbf).toBe(EXPIRED_LIFETIME);
  });

  it.each([
    ['credential.nbf-within-skew', HALF],
    ['credential.nbf-just-future', JUST],
  ] as const)('%s: nbf lies %i s ahead, iat and exp stay', async (fault, offset) => {
    const since = nowSeconds();
    const payload = issuerPayload((await fixture.validate(actionWith(fault))).forged) as Record<string, number>;
    expectAt(payload.nbf, offset, since);
    expectAt(payload.iat, 0, since);
    expect(payload.exp).toBeGreaterThan(nowSeconds() + 24 * 3600);
  });

  it.each(['exp', 'nbf', 'iat'] as const)('credential.%s-string: the claim is the string of its number, every other claim is that of a valid credential', async (claim) => {
    const reference = await valid();
    const payload = issuerPayload((await fixture.validate(actionWith(`credential.${claim}-string`))).forged);
    expect(typeof payload[claim]).toBe('string');
    expect(Math.abs(Number(payload[claim]) - reference[claim])).toBeLessThan(SLACK);
    for (const other of ['exp', 'nbf', 'iat'].filter((name) => name !== claim)) expect(typeof payload[other]).toBe('number');
    expect(Object.keys(payload).sort()).toEqual(Object.keys(reference).sort());
  });

  it.each(['exp', 'iat'] as const)('credential.no-%s: only that claim is gone', async (claim) => {
    const reference = await valid();
    const payload = issuerPayload((await fixture.validate(actionWith(`credential.no-${claim}`))).forged);
    expect(Object.keys(payload).sort()).toEqual(Object.keys(reference).filter((name) => name !== claim).sort());
    for (const other of ['exp', 'nbf', 'iat'].filter((name) => name !== claim)) expect(Math.abs((payload[other] as number) - reference[other])).toBeLessThan(SLACK);
  });

  it('credential.exp-before-nbf: iat and nbf are the time of issuance, exp lies before them and beyond the tolerance', async () => {
    const since = nowSeconds();
    const payload = issuerPayload((await fixture.validate(actionWith('credential.exp-before-nbf'))).forged) as Record<string, number>;
    expectAt(payload.iat, 0, since);
    expect(payload.nbf).toBe(payload.iat);
    expect(payload.exp).toBe(payload.iat - 3600 - SKEW);
  });
});

describe('the time faults of an MSO change the named element of validityInfo only', () => {
  const dates = (forged: ForgedCredential) => Object.fromEntries([...validityInfoOf(forged)].map(([key, value]) => [key as string, dateOf(value)?.getTime()]));
  const expected = () => {
    const { signed, validFrom, validUntil } = mdocValidity(new Date());
    return { signed: signed.getTime(), validFrom: validFrom.getTime(), validUntil: validUntil.getTime() };
  };
  const near = (actual: number | undefined, wanted: number) => expect(Math.abs((actual ?? 0) - wanted)).toBeLessThan(SLACK * 1000);

  it.each([
    ['mdoc.valid-until-within-skew', 'validUntil', -HALF],
    ['mdoc.valid-until-just-past', 'validUntil', -JUST],
    ['mdoc.valid-from-within-skew', 'validFrom', HALF],
    ['mdoc.valid-from-just-future', 'validFrom', JUST],
  ] as const)('%s: %s lies %i s from now, the other elements are those of a valid MSO', async (fault, element, offset) => {
    const since = nowSeconds();
    const actual = dates((await fixture.validate(actionWith(fault))).forged);
    expectAt((actual[element] as number) / 1000, offset, since);
    for (const other of (['signed', 'validFrom', 'validUntil'] as const).filter((name) => name !== element)) near(actual[other], expected()[other]);
    // The MSO stays consistent in itself: signed is not after validFrom, validFrom is before validUntil.
    expect(actual.signed).toBeLessThanOrEqual(actual.validFrom as number);
    expect(actual.validFrom).toBeLessThan(actual.validUntil as number);
  });

  it.each([
    ['mdoc.no-signed', 'signed'],
    ['mdoc.no-valid-from', 'validFrom'],
    ['mdoc.no-valid-until', 'validUntil'],
  ] as const)('%s: only %s is gone', async (fault, element) => {
    const actual = dates((await fixture.validate(actionWith(fault))).forged);
    expect(Object.keys(actual).sort()).toEqual(['signed', 'validFrom', 'validUntil'].filter((name) => name !== element).sort());
    for (const other of Object.keys(actual) as (keyof ReturnType<typeof expected>)[]) near(actual[other], expected()[other]);
  });

  it('the encodings of validUntil spell the valid time, or no time, and nothing else changes', async () => {
    const wanted = expected();
    const of = async (fault: FaultId) => validityInfoOf((await fixture.validate(actionWith(fault))).forged);
    const untagged = await of('mdoc.valid-until-untagged');
    expect(typeof untagged.get('validUntil')).toBe('string');
    near(new Date(untagged.get('validUntil') as string).getTime(), wanted.validUntil);
    const epoch = (await of('mdoc.valid-until-epoch')).get('validUntil') as Tagged;
    expect(epoch.tag).toBe(1);
    near((epoch.value as number) * 1000, wanted.validUntil);
    const text = (await of('mdoc.valid-until-not-a-date')).get('validUntil') as Tagged;
    expect([text.tag, text.value]).toEqual([0, 'not a date']);
    for (const info of [untagged, await of('mdoc.valid-until-epoch'), await of('mdoc.valid-until-not-a-date')]) {
      near(dateOf(info.get('signed'))?.getTime(), wanted.signed);
      near(dateOf(info.get('validFrom'))?.getTime(), wanted.validFrom);
    }
    // The same text in `signed` and in `validFrom`: the two other elements are those of a valid MSO.
    for (const element of ['signed', 'validFrom'] as const) {
      const info = await of(element === 'signed' ? 'mdoc.signed-not-a-date' : 'mdoc.valid-from-not-a-date');
      const changed = info.get(element) as Tagged;
      expect([changed.tag, changed.value]).toEqual([0, 'not a date']);
      for (const other of (['signed', 'validFrom', 'validUntil'] as const).filter((name) => name !== element)) near(dateOf(info.get(other))?.getTime(), wanted[other]);
    }
  });

  it('mdoc.signed-future: signed lies an hour beyond the tolerance and within the validity of the document signer certificate', async () => {
    const since = nowSeconds();
    const { forged } = await fixture.validate(actionWith('mdoc.signed-future'));
    const actual = dates(forged);
    expectAt((actual.signed as number) / 1000, SKEW + 3600, since);
    near(actual.validFrom, expected().validFrom);
    near(actual.validUntil, expected().validUntil);
    expect(forged.signer.certificate.notAfter.getTime()).toBeGreaterThan(actual.signed as number);
  });

  it('mdoc.valid-from-before-signed and mdoc.valid-until-before-valid-from move one element by a day', async () => {
    const before = dates((await fixture.validate(actionWith('mdoc.valid-from-before-signed'))).forged);
    expect(before.validFrom).toBe((before.signed as number) - 24 * 3600_000);
    near(before.signed, expected().signed);
    near(before.validUntil, expected().validUntil);
    const empty = dates((await fixture.validate(actionWith('mdoc.valid-until-before-valid-from'))).forged);
    expect(empty.validUntil).toBe((empty.validFrom as number) - 24 * 3600_000);
    near(empty.signed, expected().signed);
    near(empty.validFrom, expected().validFrom);
  });

  it('the expiry date faults change the value of expiry_date, and the MSO digests the changed item', async () => {
    const elementOf = async (fault: FaultId) => {
      const { forged, failures } = await fixture.validate(actionWith(fault));
      // `claims` is the only failed check: the digest of the changed item is the one in the MSO.
      expect(failures).toEqual(['claims']);
      const items = [...(decodeCbor<CborMap>(forged.credential as Uint8Array).get('nameSpaces') as Map<string, unknown[]>).values()][0];
      return items.map((item) => decodeEmbedded<CborMap>(item)).find((item) => item.get('elementIdentifier') === 'expiry_date')?.get('elementValue');
    };
    const impossible = (await elementOf('mdoc.expiry-date-impossible')) as Tagged;
    expect([impossible.tag, impossible.value]).toEqual([1004, '2031-02-30']);
    expect(await elementOf('mdoc.expiry-date-tstr')).toBe('2031-08-31');
  });
});

describe('the time faults of the KB-JWT change its time claims only', () => {
  const kbPayload = async (fault: FaultId) => {
    const since = nowSeconds();
    const result = await fixture.validate(actionWith(fault));
    return { since, payload: base64url.decodeJson<Record<string, unknown>>((result.presentation.split('~').at(-1) ?? '').split('.')[1]) };
  };

  it.each([
    ['presentation.kb-iat-within-kb', -Math.floor(KB_MAX_AGE / 2)],
    ['presentation.kb-iat-within-skew', HALF],
    ['presentation.kb-iat-just-past', -KB_MAX_AGE - JUST],
    ['presentation.kb-iat-just-future', JUST],
  ] as const)('%s: iat lies %i s from now, and the KB-JWT carries neither exp nor nbf', async (fault, offset) => {
    const { since, payload } = await kbPayload(fault);
    expectAt(payload.iat as number, offset, since);
    expect(Object.keys(payload).sort()).toEqual(['aud', 'iat', 'nonce', 'sd_hash']);
  });

  it('presentation.kb-exp-past: exp lies T_skew plus the margin ago, iat is the current time, and nothing else is added', async () => {
    const { since, payload } = await kbPayload('presentation.kb-exp-past');
    expectAt(payload.exp as number, -JUST, since);
    expectAt(payload.iat as number, 0, since);
    expect(Object.keys(payload).sort()).toEqual(['aud', 'exp', 'iat', 'nonce', 'sd_hash']);
  });

  it('presentation.kb-nbf-future: nbf lies T_skew plus the margin ahead, iat is the current time', async () => {
    const { since, payload } = await kbPayload('presentation.kb-nbf-future');
    expectAt(payload.nbf as number, JUST, since);
    expectAt(payload.iat as number, 0, since);
    expect(Object.keys(payload).sort()).toEqual(['aud', 'iat', 'nbf', 'nonce', 'sd_hash']);
  });

  it('the string faults hold the digits of the time of the presentation', async () => {
    const iat = await kbPayload('presentation.kb-iat-string');
    expect(typeof iat.payload.iat).toBe('string');
    expectAt(Number(iat.payload.iat), 0, iat.since);
    const nbf = await kbPayload('presentation.kb-nbf-string');
    expect(nbf.payload.nbf).toBe(String(nbf.payload.iat));
    expect(typeof nbf.payload.iat).toBe('number');
  });
});

describe('the time faults of a Status List Token and an identifier list change their time claims only', () => {
  const jwtPayloads = async (fault: FaultId) => {
    const since = nowSeconds();
    const { forged } = await fixture.validate(actionWith(fault));
    return {
      since,
      valid: decodeJws(forged.statusList?.validToken as string).payload,
      served: decodeJws(forged.statusList?.served.body as string).payload,
      header: [decodeJws(forged.statusList?.validToken as string).header, decodeJws(forged.statusList?.served.body as string).header],
    };
  };
  const cwtPayloads = async (fault: FaultId) => {
    const since = nowSeconds();
    const { forged } = await fixture.validate(actionWith(fault));
    const list = faultInfo(fault).point === 'identifier-list' ? forged.identifierList : forged.statusList;
    return { since, valid: cwtClaims(list?.validToken as Uint8Array), served: cwtClaims(list?.served.body as Uint8Array) };
  };
  const others = (claims: CborMap, ...changed: number[]) => [...claims].filter(([key]) => !changed.includes(key as number));

  it.each([
    ['status-list.exp-within-skew', -HALF],
    ['status-list.exp-just-past', -JUST],
  ] as const)('%s: exp lies %i s from now, iat 300 s before it, and the rest is the valid token', async (fault, offset) => {
    const { since, valid, served, header } = await jwtPayloads(fault);
    expectAt(served.exp as number, offset, since);
    expect(served.iat).toBe((served.exp as number) - 300);
    expect(without(served, 'iat', 'exp')).toEqual(without(valid, 'iat', 'exp'));
    expect(header[1]).toEqual(header[0]);
  });

  it.each([
    ['status-list.iat-within-skew', HALF],
    ['status-list.iat-just-future', JUST],
  ] as const)('%s: iat lies %i s ahead, and the rest is the valid token', async (fault, offset) => {
    const { since, valid, served } = await jwtPayloads(fault);
    expectAt(served.iat as number, offset, since);
    expect(without(served, 'iat')).toEqual(without(valid, 'iat'));
  });

  it('the JWT faults of a missing, mistyped or inconsistent claim change that claim only', async () => {
    const of = async (fault: FaultId, ...changed: string[]) => {
      const { valid, served } = await jwtPayloads(fault);
      expect(without(served, ...changed)).toEqual(without(valid, ...changed));
      return { valid, served };
    };
    expect('exp' in (await of('status-list.no-exp', 'exp')).served).toBe(false);
    const neither = (await of('status-list.no-exp-no-ttl', 'exp', 'ttl')).served;
    expect('exp' in neither || 'ttl' in neither).toBe(false);
    for (const claim of ['exp', 'iat', 'ttl'] as const) {
      const { valid, served } = await of(`status-list.${claim}-string`, claim);
      expect(served[claim]).toBe(String(valid[claim]));
    }
    const negative = await of('status-list.ttl-negative', 'ttl');
    expect(negative.served.ttl).toBe(-(negative.valid.ttl as number));
    const empty = await of('status-list.exp-before-iat', 'exp');
    expect(empty.served.exp).toBe((empty.served.iat as number) - 3600 - SKEW);
  });

  it.each([
    ['status-list-cwt.exp-within-skew', -HALF],
    ['status-list-cwt.exp-just-past', -JUST],
    ['identifier-list.exp-within-skew', -HALF],
    ['identifier-list.exp-just-past', -JUST],
  ] as const)('%s: the expiration time lies %i s from now, issued at 300 s before it, and the rest is the valid list', async (fault, offset) => {
    const { since, valid, served } = await cwtPayloads(fault);
    expectAt(served.get(4) as number, offset, since);
    expect(served.get(6)).toBe((served.get(4) as number) - 300);
    expect(others(served, 4, 6)).toEqual(others(valid, 4, 6));
  });

  it('the CWT faults of a missing, mistyped or inconsistent claim change that claim only', async () => {
    const of = async (fault: FaultId, ...changed: number[]) => {
      const { since, valid, served } = await cwtPayloads(fault);
      expect(others(served, ...changed)).toEqual(others(valid, ...changed));
      return { since, valid, served };
    };
    expect((await of('status-list-cwt.no-exp', 4)).served.has(4)).toBe(false);
    const neither = (await of('status-list-cwt.no-exp-no-ttl', 4, 65534)).served;
    expect(neither.has(4) || neither.has(65534)).toBe(false);
    for (const [name, claim] of [['exp', 4], ['iat', 6], ['ttl', 65534]] as const) {
      const { valid, served } = await of(`status-list-cwt.${name}-text`, claim);
      expect(served.get(claim)).toBe(String(valid.get(claim)));
    }
    const negative = await of('status-list-cwt.ttl-negative', 65534);
    expect(negative.served.get(65534)).toBe(-(negative.valid.get(65534) as number));
    const empty = await of('status-list-cwt.exp-before-iat', 4);
    expect(empty.served.get(4)).toBe((empty.served.get(6) as number) - 3600 - SKEW);
    for (const [fault, offset] of [['status-list-cwt.iat-within-skew', HALF], ['status-list-cwt.iat-just-future', JUST]] as const) {
      const { since, served } = await of(fault, 6);
      expectAt(served.get(6) as number, offset, since);
    }
    expect((await of('identifier-list.no-exp', 4)).served.has(4)).toBe(false);
    const text = await of('identifier-list.exp-text', 4);
    expect(text.served.get(4)).toBe(String(text.valid.get(4)));
  });
});

describe('the certificates at the boundary of the clock tolerance differ from a valid one in one end of their validity period', () => {
  const leafFaults = FAULT_IDS.filter((fault) => /\.signer-(expired|not-yet-valid)-(just|within-skew)$/.test(fault));

  it('they exist for the signing certificate of both credential formats, for the signer of both Status List Token formats and, just outside the tolerance, for that of the identifier list', () => {
    expect(leafFaults.sort()).toEqual(
      [
        ...['credential', 'status-list', 'status-list-cwt'].flatMap((prefix) => ['expired-just', 'expired-within-skew', 'not-yet-valid-just', 'not-yet-valid-within-skew'].map((name) => `${prefix}.signer-${name}`)),
        // An MSO cannot be signed within a validity period that has not started (packages/forge/src/signers.ts).
        'mdoc.signer-expired-just',
        'mdoc.signer-expired-within-skew',
        // The identifier list has the two with a verdict (catalogue section 8.12); those inside the tolerance are recorded for the Status List Token.
        'identifier-list.signer-expired-just',
        'identifier-list.signer-not-yet-valid-just',
      ].sort(),
    );
  });

  it.each(leafFaults)('%s', async (fault) => {
    const now = Date.now();
    const { forged } = await fixture.validate(actionWith(fault));
    const info = faultInfo(fault);
    let certificate: { notBefore: Date; notAfter: Date };
    let chain: string[];
    let anchor = fixture.pki.entities['PP-A'].anchors.issuance.certificate;
    if (info.point === 'credential') {
      expect(isSignerFault(fault)).toBe(true);
      certificate = forged.signer.certificate;
      chain = forged.signer.chain.map((c) => b64(c.der));
    } else {
      anchor = fixture.pki.entities['PP-A'].anchors.revocation.certificate;
      if (info.format === 'jwt') chain = decodeJws(forged.statusList?.served.body as string).header.x5c as string[];
      else {
        const list = info.point === 'identifier-list' ? forged.identifierList : forged.statusList;
        const x5chain = readCose(decodeCbor(list?.served.body as Uint8Array)).protectedHeader.get(33);
        chain = (x5chain instanceof Uint8Array ? [x5chain] : (x5chain as Uint8Array[])).map(b64);
      }
      const { X509Certificate } = await import('node:crypto');
      const parsed = new X509Certificate(Buffer.from(chain[0], 'base64'));
      certificate = { notBefore: new Date(parsed.validFrom), notAfter: new Date(parsed.validTo) };
    }
    const offset = (/-just$/.test(fault) ? JUST : HALF) * 1000;
    const edge = /signer-expired/.test(fault) ? certificate.notAfter.getTime() - (now - offset) : certificate.notBefore.getTime() - (now + offset);
    expect(Math.abs(edge)).toBeLessThan(SLACK * 1000);
    // The other end of the period is far away, and the path is sound at a time inside the period: the certificate is
    // issued under the right anchor, and the time is the only reason to refuse it.
    const inside = /signer-expired/.test(fault) ? new Date(certificate.notAfter.getTime() - 3600_000) : new Date(certificate.notBefore.getTime() + 3600_000);
    expect((await validatePath(chain, [anchor], inside)).ok).toBe(true);
    expect((await validatePath(chain, [anchor], new Date())).ok).toBe(false);
  });

  it.each(['credential', 'mdoc'] as const)('%s.intermediate-*-just: the signing certificate is valid now, the intermediate CA is outside its period by T_skew plus the margin', async (prefix) => {
    const anchor = fixture.pki.entities['PP-I'].anchors.issuance.certificate;
    for (const name of ['intermediate-expired-just', 'intermediate-not-yet-valid-just'] as const) {
      const now = Date.now();
      const { forged } = await fixture.validate(actionWith(`${prefix}.${name}` as FaultId));
      const [leaf, intermediate] = forged.signer.chain;
      expect(forged.signer.chain).toHaveLength(2);
      expect(leaf.notBefore.getTime()).toBeLessThan(mdocValidity(new Date(now)).signed.getTime());
      expect(leaf.notAfter.getTime()).toBeGreaterThan(now);
      const expired = name === 'intermediate-expired-just';
      const edge = expired ? intermediate.notAfter.getTime() - (now - JUST * 1000) : intermediate.notBefore.getTime() - (now + JUST * 1000);
      expect(Math.abs(edge)).toBeLessThan(SLACK * 1000);
      const chain = forged.signer.chain.map((c) => b64(c.der));
      const inside = expired ? new Date(intermediate.notAfter.getTime() - 3600_000) : new Date(intermediate.notBefore.getTime() + 3600_000);
      expect((await validatePath(chain, [anchor], inside)).ok).toBe(true);
    }
  });
});
