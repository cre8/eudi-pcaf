import { type FaultId, faultInfo, pid, pidQueryOf, presentation } from '@eudi-pcaf/core';
import { AWKWARD_VALUES, base64url, encryptRaw, PICTURE_DATA_URL, selectedClaimsOf, URI_CLAIM } from '@eudi-pcaf/forge';
import { compactDecrypt, exportJWK, generateKeyPair } from 'jose';
import { beforeAll, describe, expect, it } from 'vitest';
import { satisfiedClaims, validateAuthorizationResponse, valueAt } from '../src/index';
import { Fixture } from './fixture';

// Catalogue section 8.9, what the Relying Party receives beyond the credential. faults.test.ts shows that each of these
// faults fails exactly its target check; here, that it fails it for its own defect, and what it leaves as it was.

let fixture: Fixture;

beforeAll(async () => {
  fixture = await Fixture.create();
});

const actionWith = (fault: FaultId) => {
  const info = faultInfo(fault);
  const format = info.format === 'mso_mdoc' ? 'mso_mdoc' : 'dc+sd-jwt';
  const of = (point: string) => (info.point === point ? [fault] : []);
  return presentation({
    query: info.query ?? pidQueryOf(format),
    credential: pid.of(format, { faults: of('credential') }),
    response: { faults: [...of('response'), ...of('presentation'), ...of('vp-token')], ...(fault === 'response.state-other-transaction' ? { stateOfStep: 1 } : {}) },
  });
};

const RESPONSE_REASONS: Partial<Record<FaultId, RegExp>> = {
  'response.vp-token-missing': /vp_token is missing or not a DCQL presentation object/,
  'response.vp-token-string': /vp_token is missing or not a DCQL presentation object/,
  'response.vp-token-array': /vp_token is missing or not a DCQL presentation object/,
  'response.alg-missing': /alg undefined, expected ECDH-ES/,
  'response.alg-rsa-oaep-256': /alg RSA-OAEP-256, expected ECDH-ES/,
  'response.alg-dir': /alg dir, expected ECDH-ES/,
  'response.enc-missing': /enc undefined is not one the request listed/,
  'response.epk-missing': /epk is not an EC P-256 key/,
  'response.header-not-json': /protected header cannot be decoded/,
  'response.iv-bitflip': /decryption failed/,
  'response.header-changed': /decryption failed/,
  'response.tag-truncated': /decryption failed/,
  'response.crit-unknown': /decryption failed: .*rp_conformance_ext/,
  'response.kid-other': /no encryption key of this transaction has kid enc-/,
  'response.plaintext-not-json': /the plaintext of the JWE is not JSON/,
  'response.plaintext-array': /the payload is not a JSON object/,
  'response.plaintext-invalid-utf8': /the plaintext of the JWE is not valid UTF-8/,
  'response.state-other-transaction': /state does not match the request/,
};

const CREDENTIAL_REASONS: Partial<Record<FaultId, RegExp>> = {
  'credential.vct-missing': /the issuer-signed JWT has no vct/,
  'credential.vct-number': /vct 1 is not a string/,
  'credential.vct-array': /vct \["urn:eudi:pid:1"\] is not a string/,
  'credential.iss-number': /the signing certificate names the URI .*, not iss 1/,
  'credential.family-name-case': /the value "MUSTERMANN" of family_name is none of the values the query allows \("Mustermann"\)/,
  'credential.family-name-trailing-space': /the value "Mustermann " of family_name is none of the values/,
  'mdoc.family-name-case': /the value "MUSTERMANN" of eu\.europa\.ec\.eudi\.pid\.1\.family_name is none of the values/,
  'mdoc.family-name-trailing-space': /the value "Mustermann " of eu\.europa\.ec\.eudi\.pid\.1\.family_name is none of the values/,
  'credential.age-in-years-string': /the value "60" of age_in_years is none of the values the query allows \(60\)/,
  'mdoc.age-in-years-string': /the value "60" of eu\.europa\.ec\.eudi\.pid\.1\.age_in_years is none of the values the query allows \(60\)/,
  'credential.nationality-element-withheld': /the requested claim nationalities\.0 is not disclosed/,
  'credential.nationalities-elements-withheld': /the requested claim nationalities\.null is not disclosed/,
  'presentation.device-response-not-base64url': /the vp_token entry is not base64url/,
  'vp-token.other-format-mdoc': /not an SD-JWT: no ~ separator/,
  'vp-token.other-format-sd-jwt': /the vp_token entry is not base64url/,
};

describe('faults of the Authorization Response', () => {
  it.each(Object.entries(RESPONSE_REASONS) as [FaultId, RegExp][])('%s fails its check for its own defect', async (fault, reason) => {
    const other = fault === 'response.state-other-transaction' ? await fixture.transaction() : undefined;
    const result = await fixture.validate(actionWith(fault), { other });
    const target = faultInfo(fault).target;
    expect(result.failures).toEqual([target]);
    expect(result.response.find((check) => check.check === target)?.detail).toMatch(reason);
  });

  it('a JWE assembled by hand is the JWE a JOSE library reads: it decrypts to the plaintext, with the header as sent', async () => {
    const { publicKey, privateKey } = await generateKeyPair('ECDH-ES', { crv: 'P-256', extractable: true });
    const recipient = { ...(await exportJWK(publicKey)), kid: 'enc-1' };
    for (const enc of ['A128GCM', 'A256GCM']) {
      const jwe = await encryptRaw(new TextEncoder().encode('{"vp_token":{}}'), recipient, { enc });
      const { plaintext, protectedHeader } = await compactDecrypt(jwe, privateKey);
      expect(new TextDecoder().decode(plaintext)).toBe('{"vp_token":{}}');
      expect(protectedHeader).toMatchObject({ alg: 'ECDH-ES', enc, kid: 'enc-1' });
    }
  });

  // The JWE of a header fault is encrypted as the valid one: with the member put back, a JOSE library cannot decrypt it
  // (the header is the additional authenticated data), and the validator never reaches the decryption.
  it.each(['response.alg-missing', 'response.enc-missing', 'response.epk-missing'] as const)('%s lacks exactly that member of the protected header', async (fault) => {
    const result = await fixture.validate(actionWith(fault), { mode: 'first-failure' });
    expect(result.failures).toEqual([faultInfo(fault).target]);
    const tx = await fixture.transaction();
    const jwe = await encryptRaw(new TextEncoder().encode('{}'), tx.key.publicJwk, { enc: 'A128GCM', header: (h) => void delete h[fault.split('.')[1].split('-')[0]] });
    const header = base64url.decodeJson<Record<string, unknown>>(jwe.split('.')[0] ?? '');
    const member = fault.split('.')[1].split('-')[0];
    expect(Object.keys(header).sort()).toEqual(['alg', 'enc', 'epk', 'kid'].filter((name) => name !== member));
  });

  it('the plaintext faults leave the JWE valid: a response with a byte order mark, without kid or compressed passes every check', async () => {
    for (const fault of ['response.plaintext-bom', 'response.kid-missing', 'response.zip-def'] as const) {
      expect(faultInfo(fault).target).toBeNull();
      expect((await fixture.validate(actionWith(fault))).failures, fault).toEqual([]);
    }
  });

  it('a response whose kid names no key of the transaction is not decrypted with another key', async () => {
    const tx = await fixture.transaction();
    const jwe = await encryptRaw(new TextEncoder().encode('{"vp_token":{"pid":["x"]}}'), tx.key.publicJwk, { enc: 'A128GCM', header: (h) => void (h.kid = 'other') });
    const result = await validateAuthorizationResponse({ response: jwe }, { keys: [tx.key], encValues: ['A128GCM'], mode: 'all' });
    expect(result.failures).toEqual(['response-decryption']);
    expect(result.payload).toBeUndefined();
  });
});

describe('faults of the credential, the presentation and the vp_token', () => {
  it.each(Object.entries(CREDENTIAL_REASONS) as [FaultId, RegExp][])('%s fails its check for its own defect', async (fault, reason) => {
    const result = await fixture.validate(actionWith(fault));
    const target = faultInfo(fault).target;
    expect(result.failures).toEqual([target]);
    expect(result.credential?.checks.find((check) => check.check === target)?.detail).toMatch(reason);
  });

  it('the variants of the SD-JWT VC have the shape their wording names', async () => {
    const parts = async (fault: FaultId) => {
      const forged = await fixture.forge(actionWith(fault));
      const [jwt, ...disclosures] = (forged.credential as string).split('~').filter(Boolean);
      return { payload: base64url.decodeJson<Record<string, unknown>>(jwt.split('.')[1] ?? ''), disclosures: disclosures.map((d) => base64url.decodeJson<unknown[]>(d)) };
    };
    const plain = await parts('credential.no-selective-disclosure');
    expect(plain.disclosures).toEqual([]);
    expect(plain.payload).not.toHaveProperty('_sd');
    expect(plain.payload).toMatchObject({ family_name: 'Mustermann', given_name: 'Erika', birthdate: '1964-08-12', nationalities: ['DE'] });
    const familyName = await parts('credential.family-name-plain');
    expect(familyName.payload.family_name).toBe('Mustermann');
    expect(familyName.disclosures.map((d) => d[1])).not.toContain('family_name');
    expect(familyName.disclosures.map((d) => d[1])).toContain('given_name');
    expect((await parts('credential.uri-claim')).disclosures.find((d) => d[1] === URI_CLAIM)?.[2]).toBe('M-4711');
    expect((await parts('credential.picture-data-url')).disclosures.find((d) => d[1] === 'picture')?.[2]).toBe(PICTURE_DATA_URL);
    expect((await parts('credential.family-name-control-characters')).disclosures.find((d) => d[1] === 'family_name')?.[2]).toBe(AWKWARD_VALUES.controlCharacters);
    expect(AWKWARD_VALUES.controlCharacters).toBe('Muster\u0000\u001b\r\nmann');
    expect(AWKWARD_VALUES.long).toHaveLength(100_000);
    // An array element disclosure has two members; the withheld variants carry the array disclosure without them.
    const elements = (p: Awaited<ReturnType<typeof parts>>) => p.disclosures.filter((d) => d.length === 2).map((d) => d[1]);
    const arrayOf = (p: Awaited<ReturnType<typeof parts>>) => p.disclosures.find((d) => d[1] === 'nationalities')?.[2] as unknown[];
    const one = await parts('credential.nationality-element');
    expect(elements(one)).toEqual(['DE']);
    const two = await parts('credential.nationalities-elements');
    expect(elements(two).sort()).toEqual(['DE', 'FR']);
    for (const [fault, count] of [['credential.nationality-element-withheld', 1], ['credential.nationalities-elements-withheld', 2]] as const) {
      const withheld = await parts(fault);
      expect(elements(withheld)).toEqual([]);
      expect(arrayOf(withheld)).toHaveLength(count);
      expect(arrayOf(withheld).every((element) => typeof (element as Record<string, unknown>)['...'] === 'string')).toBe(true);
    }
  });

  it('the released values of the awkward attribute values are the issued ones', async () => {
    for (const fault of ['credential.family-name-markup', 'credential.family-name-control-characters', 'credential.family-name-long', 'mdoc.family-name-markup', 'mdoc.family-name-control-characters', 'mdoc.family-name-long'] as const) {
      const result = await fixture.validate(actionWith(fault));
      expect(result.failures, fault).toEqual([]);
      const claims = result.credential?.claims as Record<string, unknown>;
      const value = fault.startsWith('mdoc') ? (claims['eu.europa.ec.eudi.pid.1'] as Record<string, unknown>).family_name : claims.family_name;
      const expected = fault.endsWith('markup') ? AWKWARD_VALUES.markup : fault.endsWith('long') ? AWKWARD_VALUES.long : AWKWARD_VALUES.controlCharacters;
      expect(value, fault).toBe(expected);
    }
  });
});

describe('claims of a credential query', () => {
  const claims = { family_name: 'Mustermann', given_name: 'Erika', nationalities: ['DE', 'FR'], address: { locality: 'Köln' }, empty: [] };

  it('a claims path selects a member, an array element, or every element of an array', () => {
    expect(valueAt(claims, ['address', 'locality'])).toBe('Köln');
    expect(valueAt(claims, ['nationalities', 1])).toBe('FR');
    expect(valueAt(claims, ['nationalities', 2])).toBeUndefined();
    expect(valueAt(claims, ['nationalities', null])).toEqual(['DE', 'FR']);
    expect(valueAt(claims, ['empty', null])).toBeUndefined();
    expect(valueAt(claims, ['family_name', null])).toBeUndefined();
    expect(valueAt(claims, ['family_name', 0])).toBeUndefined();
  });

  it('values are compared by type and value, for every element a null selects', () => {
    expect(() => satisfiedClaims(claims, [{ path: ['nationalities', null], values: ['DE', 'FR'] }])).not.toThrow();
    expect(() => satisfiedClaims(claims, [{ path: ['nationalities', null], values: ['DE'] }])).toThrow(/none of the values/);
    expect(() => satisfiedClaims({ age: '60' }, [{ path: ['age'], values: [60] }])).toThrow(/none of the values/);
    expect(() => satisfiedClaims({ age: 60 }, [{ path: ['age'], values: [60] }])).not.toThrow();
  });

  const requested = [
    { id: 'fn', path: ['family_name'] },
    { id: 'gn', path: ['given_name'] },
    { id: 'nat', path: ['nationalities'] },
    { id: 'bd', path: ['birthdate'] },
  ];

  it('with claim_sets the first satisfied option is the one released', () => {
    expect(satisfiedClaims(claims, requested, [['fn', 'gn', 'bd'], ['fn', 'gn', 'nat'], ['fn']]).map((c) => c.id)).toEqual(['fn', 'gn', 'nat']);
    expect(satisfiedClaims(claims, requested, [['fn'], ['fn', 'gn']]).map((c) => c.id)).toEqual(['fn']);
    expect(() => satisfiedClaims(claims, requested, [['fn', 'bd'], ['bd']])).toThrow(/satisfy no option of claim_sets; option 1 \(fn, bd\): the requested claim birthdate is not disclosed; option 2/);
    expect(() => satisfiedClaims(claims, requested, [['fn', 'x']])).toThrow(/it names x, the id of no claim/);
    // Without claim_sets every claim is required.
    expect(() => satisfiedClaims(claims, requested)).toThrow(/the requested claim birthdate is not disclosed/);
  });

  it('the Conformance Wallet returns the first option its credential can satisfy', () => {
    const query = { id: 'pid', format: 'dc+sd-jwt', claims: requested, claim_sets: [['fn', 'gn', 'bd', 'nat'], ['fn', 'gn', 'nat'], ['fn']] };
    const has = (names: string[]) => ({ disclose: names, elements: {} });
    expect(selectedClaimsOf(query, has(['family_name', 'given_name', 'birthdate', 'nationalities'])).map((c) => c.id)).toEqual(['fn', 'gn', 'bd', 'nat']);
    expect(selectedClaimsOf(query, has(['family_name', 'given_name', 'nationalities'])).map((c) => c.id)).toEqual(['fn', 'gn', 'nat']);
    expect(selectedClaimsOf(query, has(['given_name'])).map((c) => c.id)).toEqual(['fn', 'gn', 'bd', 'nat']);
    expect(selectedClaimsOf({ ...query, claim_sets: undefined }, has([])).map((c) => c.id)).toEqual(['fn', 'gn', 'nat', 'bd']);
  });
});
