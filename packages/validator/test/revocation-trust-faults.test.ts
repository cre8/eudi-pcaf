// The faults of revocation and trust (catalogue section 8.8) change one property. The self-validation (faults.test.ts,
// definitions.test.ts) shows that each faulty artifact fails exactly one check of the reference validator; these tests
// look at the artifacts themselves: a status reference fault leaves every other claim of the credential as it was, an
// identifier list with another signer or signature carries the valid claims set, a forged trust list is the version of
// the step with the signature of another content, and the endpoint of a list fails without a list being served.
import { type FaultId, FAULT_IDS, faultInfo, identifierListToken, pid, presentation, type TrustListAction } from '@eudi-pcaf/core';
import {
  base64url,
  buildTrustListVersion,
  type CborMap,
  decodeCbor,
  decodeEmbedded,
  decodeJws,
  defaultEntitiesOf,
  defaultEntitiesOfList,
  type ForgedCredential,
  readCose,
  trustedListEntitiesOf,
  verifyEs256,
} from '@eudi-pcaf/forge';
import { TrustInfrastructure } from '@eudi-pcaf/trust-infrastructure';
import { getPointerSigningCertificates, loadTrustedList } from '@owf/eudi-tl';
import { beforeAll, describe, expect, it } from 'vitest';
import { checkTrustedList, signatureCoversList, TRUST_RULES } from '../src/index';
import { Fixture, GRACE_MS, TRUSTED_LIST_LOCATIONS } from './fixture';

let fixture: Fixture;

beforeAll(async () => {
  fixture = await Fixture.create();
});

const STATUS_FAULTS = FAULT_IDS.filter((fault) => /^(credential|mdoc)\.status-(empty|not-|list-not-|idx-fraction|uri-(empty|no-scheme|space|bad-escape|bstr))/.test(fault));
const IDENTIFIER_LIST_FAULTS = FAULT_IDS.filter((fault) => faultInfo(fault).point === 'identifier-list');

/** The claims of an issued credential without its status reference: the payload of an SD-JWT VC, or the MSO of an mdoc. */
function withoutStatus(forged: ForgedCredential): { claims: unknown; status: unknown } {
  if (typeof forged.credential === 'string') {
    const { status, ...claims } = decodeJws(forged.credential.split('~')[0] ?? '').payload;
    return { claims, status };
  }
  const issuerAuth = readCose(decodeCbor<CborMap>(forged.credential).get('issuerAuth'));
  const mso = decodeEmbedded<CborMap>(decodeCbor(issuerAuth.payload as Uint8Array));
  const status = mso.get('status');
  mso.delete('status');
  return { claims: mso, status };
}

describe('a status reference fault changes the status reference and nothing else', () => {
  it('there are seventeen: eight of the SD-JWT VC and nine of the mdoc', () => {
    expect(STATUS_FAULTS).toHaveLength(17);
  });

  it.each(STATUS_FAULTS)('%s', async (fault) => {
    const format = faultInfo(fault).format === 'mso_mdoc' ? 'mso_mdoc' : 'dc+sd-jwt';
    const query = format === 'mso_mdoc' ? 'default_query_pid_mdoc' : 'default_query_pid';
    const now = new Date();
    // The same issuance time for both, so the time claims are those of one credential.
    const forge = (faults: FaultId[]) => fixture.forge(presentation({ query, credential: pid.of(format, { faults }) }), now);
    const forged = await forge([fault]);
    const valid = withoutStatus(await forge([]));
    const faulty = withoutStatus(forged);
    // Salts, digests and the status list URI are new with every issuance; the names and the structure are not.
    const shape = (value: unknown): unknown =>
      value instanceof Map
        ? [...value.keys()].every((k) => typeof k === 'number')
          ? [...value.values()].map(shape)
          : Object.fromEntries([...value].map(([k, v]) => [String(k), shape(v)]))
        : Array.isArray(value)
          ? value.map(shape)
          : value && typeof value === 'object' && !(value instanceof Uint8Array)
            ? Object.fromEntries(Object.entries(value).map(([k, v]) => [k, shape(v)]))
            : typeof value;
    expect(shape(faulty.claims)).toEqual(shape(valid.claims));
    expect(faulty.status).not.toEqual(valid.status);
    expect(valid.status).toBeDefined();
    // The Status List Token the Test Status Provider serves is the valid one.
    expect(forged.statusList?.served.body).toEqual(forged.statusList?.validToken);
  });
});

describe('an identifier list fault changes one property of the valid identifier list', () => {
  const claimsOf = (token: Uint8Array) => readCose(decodeCbor(token)).payload as Uint8Array;
  /** The faults that change the signer or the signature, and so leave the claims set as it is. */
  const SAME_CLAIMS = IDENTIFIER_LIST_FAULTS.filter((fault) => ['identifier-list-trust', 'identifier-list-signature'].includes(faultInfo(fault).target ?? '') || fault.startsWith('identifier-list.typ-'));

  it.each(SAME_CLAIMS)('%s carries the claims set of the valid list', async (fault) => {
    // A fault of the certificate path under an intermediate CA is one of the identifier list of `PP-I` (catalogue section 8.11).
    const issuer = faultInfo(fault).issuer;
    const { forged } = await fixture.validate(presentation({ query: 'default_query_pid_mdoc', credential: pid.mdoc(issuer ? { issuer } : {}), identifierList: identifierListToken.cwt({ contains: false, faults: [fault] }) }));
    const list = forged.identifierList;
    expect(Buffer.from(claimsOf(list?.served.body as Uint8Array))).toEqual(Buffer.from(claimsOf(list?.validToken as Uint8Array)));
  });

  it.each([
    ['identifier-list.sub-other', 2],
    ['identifier-list.no-sub', 2],
    ['identifier-list.no-iat', 6],
    ['identifier-list.no-identifier-list', 65530],
  ] as const)('%s differs from the valid list in claim %i only', async (fault, claim) => {
    const { forged } = await fixture.validate(presentation({ query: 'default_query_pid_mdoc', credential: pid.mdoc(), identifierList: identifierListToken.cwt({ contains: false, faults: [fault] }) }));
    const valid = decodeCbor<CborMap>(claimsOf(forged.identifierList?.validToken as Uint8Array));
    const served = decodeCbor<CborMap>(claimsOf(forged.identifierList?.served.body as Uint8Array));
    expect(served.get(claim)).not.toEqual(valid.get(claim));
    valid.delete(claim);
    served.delete(claim);
    expect(served).toEqual(valid);
  });

  it('an identifier list whose endpoint fails is not served: the reference validator fails identifier-list-fetch and nothing else', async () => {
    const action = presentation({ query: 'default_query_pid_mdoc', credential: pid.mdoc(), identifierList: identifierListToken.cwt({ contains: false, endpoint: { kind: 'status', status: 500 } }) });
    expect((await fixture.validate(action)).failures).toEqual(['identifier-list-fetch']);
  });
});

describe('a forged trust list is the version of the step under a signature that does not cover it', () => {
  const context = (list: TrustListAction['list'], entities: string[]) => ({
    pki: fixture.pki,
    entities,
    sequenceNumber: 500,
    previousSequenceNumber: 499,
    location: `https://trust.rp-test/self-validation/${list}`,
    locations: TRUSTED_LIST_LOCATIONS,
    graceMs: GRACE_MS,
  });
  const names = (payload: unknown) =>
    ((payload as { LoTE: { TrustedEntitiesList: { TrustedEntityInformation: { TEName: { value: string }[] } }[] } }).LoTE.TrustedEntitiesList ?? []).map((e) => e.TrustedEntityInformation.TEName[0]?.value);

  it('trust-list.content-modified: the content names PP-C, and the signature is that of the scheme operator over the content without it', async () => {
    const entities = [...defaultEntitiesOf(fixture.pki, 'TL-PID'), 'PP-C'];
    const action: TrustListAction = { kind: 'trust-list', list: 'TL-PID', add: ['PP-C'], faults: ['trust-list.content-modified'] };
    const { body } = await buildTrustListVersion(action, context('TL-PID', entities));
    const [header, payload, signature] = body.split('.') as [string, string, string];
    expect(names(base64url.decodeJson(payload))).toContain('PP-C');
    const operator = fixture.pki.schemeOperators['TL-PID'];
    expect(base64url.decodeJson<{ x5c: string[] }>(header).x5c[0]).toBe(Buffer.from(operator.certificate.der).toString('base64'));
    const jwk = operator.key.publicJwk;
    expect(await verifyEs256(jwk, `${header}.${payload}`, base64url.decode(signature))).toBe(false);
    // The same content without the entry of PP-C is what the signature covers.
    const document = base64url.decodeJson<{ LoTE: { TrustedEntitiesList: { TrustedEntityInformation: { TEName: { value: string }[] } }[] } }>(payload);
    document.LoTE.TrustedEntitiesList = document.LoTE.TrustedEntitiesList.filter((e) => e.TrustedEntityInformation.TEName[0]?.value !== 'PP-C');
    expect(await verifyEs256(jwk, `${header}.${base64url.encode(JSON.stringify(document))}`, base64url.decode(signature))).toBe(true);
  });

  it.each(['trust-list.alg-none', 'trust-list.hs256-public-key', 'trust-list.unsigned-json'] as const)('%s carries the LoTE document of the valid version of the step', async (fault) => {
    const entities = [...defaultEntitiesOf(fixture.pki, 'TL-PUB'), 'CA-X'];
    const now = new Date();
    const build = (faults: FaultId[]) => buildTrustListVersion({ kind: 'trust-list', list: 'TL-PUB', add: ['CA-X'], faults }, { ...context('TL-PUB', entities), now });
    // The builder of `@owf/eudi-lote` gives a Pub-EAA service the time of the build as `StatusStartingTime`.
    const timeless = (document: unknown) => JSON.parse(JSON.stringify(document).replace(/"StatusStartingTime":"[^"]*"/g, '"StatusStartingTime":""'));
    const valid = base64url.decodeJson((await build([])).body.split('.')[1] ?? '');
    const forged = await build([fault]);
    const document = fault === 'trust-list.unsigned-json' ? JSON.parse(forged.body) : base64url.decodeJson(forged.body.split('.')[1] ?? '');
    expect(timeless(document)).toEqual(timeless(valid));
    expect(names(document)).toContain('CA-X');
  });

  it('trusted-list.reference-partial: the signature of the pointer certificate verifies, and no reference of it names the list', async () => {
    const action: TrustListAction = { kind: 'trust-list', list: 'TL-QEAA', grantQualified: ['QP-N'], faults: ['trusted-list.reference-partial'] };
    const { body } = await buildTrustListVersion(action, context('TL-QEAA', trustedListEntitiesOf(fixture.pki)));
    const anchors = [fixture.pki.trustedListOperators['TL-QEAA'].certificate.der];
    // A verifier that only asks whether the signature verifies loads the list, with QP-N granted.
    const loaded = await loadTrustedList(body, { trustAnchors: anchors });
    const qpN = loaded.providers.find((provider) => provider.name === 'QP-N');
    expect(qpN?.services[0]?.serviceStatus).toMatch(/granted$/);
    expect(signatureCoversList(body)).toBe(false);
    const valid = await buildTrustListVersion({ ...action, faults: [] }, context('TL-QEAA', trustedListEntitiesOf(fixture.pki)));
    expect(signatureCoversList(valid.body)).toBe(true);
  });

  it('a version of the LOTL comes with a TL-QEAA that is valid under its new pointer, and under no other', async () => {
    const version = await buildTrustListVersion({ kind: 'trust-list', list: 'LOTL', grantQualified: ['QP-N'] }, context('LOTL', defaultEntitiesOfList(fixture.pki, 'LOTL')));
    const lotl = await loadTrustedList(version.body, { trustAnchors: [fixture.pki.trustedListOperators.LOTL.certificate.der] });
    const pointed = getPointerSigningCertificates(lotl, { location: TRUSTED_LIST_LOCATIONS['TL-QEAA'] });
    expect(pointed).toHaveLength(1);
    expect(Buffer.from(pointed[0] as Uint8Array).equals(Buffer.from(fixture.pki.trustedListOperators['TL-QEAA'].certificate.der))).toBe(false);
    const companion = version.companion?.body as string;
    expect((await checkTrustedList(companion, { id: 'TL DE', anchors: pointed, schemeTerritory: 'DE' }, { mode: 'all' })).failures).toEqual([]);
    const inUse = { id: 'TL DE', anchors: [fixture.pki.trustedListOperators['TL-QEAA'].certificate.der], schemeTerritory: 'DE' };
    expect((await checkTrustedList(companion, inUse)).failures).toEqual(['trust-list-signer']);
  });

  // The faults of each format on the other list of that format: `TL-PUB` for a LoTE, the LOTL for a Trusted List.
  const OTHER_LIST = FAULT_IDS.filter((fault) => faultInfo(fault).point === 'trust-list' && !['trust-list.wrong-type', 'trusted-list.signer-ca-x', 'trusted-list.signer-lookalike', 'trusted-list.reference-partial'].includes(fault));

  it.each(OTHER_LIST)('%s fails exactly its target check on the other list of its format', async (fault) => {
    const lotl = faultInfo(fault).format === 'trusted-list';
    const list = lotl ? 'LOTL' : 'TL-PUB';
    const rule = lotl ? TRUST_RULES.qeaa : TRUST_RULES['pub-eaa'];
    const added = lotl ? 'QP-N' : 'CA-X';
    if (fault.endsWith('.rollback')) await fixture.publishVersion({ kind: 'trust-list', list }, defaultEntitiesOfList(fixture.pki, list));
    const action: TrustListAction = { kind: 'trust-list', list, faults: [fault], ...(lotl ? { grantQualified: ['QP-N'] } : { add: ['CA-X'] }) };
    try {
      const refused = await fixture.publishVersion(action, lotl ? defaultEntitiesOfList(fixture.pki, list) : [...defaultEntitiesOfList(fixture.pki, list), 'CA-X']);
      const target = faultInfo(fault).target;
      expect(refused.map((r) => r.failed ?? r.error)).toEqual(target ? [target] : []);
      const chainOf = (entity: string) => [Buffer.from(fixture.pki.entities[entity].signers.issuance.certificate.der).toString('base64')];
      expect((await fixture.trust.match(rule, chainOf(added))).ok, `${added} trusted`).toBe(!target);
      // The version in use stays.
      expect((await fixture.trust.match(rule, chainOf(lotl ? 'QP-A' : 'PB-A'))).ok).toBe(true);
    } finally {
      await fixture.restore();
    }
  });
});

describe('the Test Trust Infrastructure answers for a list as a step says', () => {
  it('serves a version, answers with another status or body, or closes the connection, and logs every request', async () => {
    const trust = await new TrustInfrastructure().start({ host: '127.0.0.1' });
    try {
      const { url } = trust.publish('ns', 'TL-PID', 'version-1');
      expect(await (await fetch(url)).text()).toBe('version-1');
      trust.publish('ns', 'TL-PID', 'version-2', 'application/jwt', { status: 500 });
      const failed = await fetch(url);
      expect([failed.status, await failed.text()]).toEqual([500, 'version-2']);
      trust.publish('ns', 'TL-PID', 'version-3', 'application/jwt', { contentType: 'text/html', body: '<p>no list</p>' });
      const html = await fetch(url);
      expect([html.status, html.headers.get('content-type'), await html.text()]).toEqual([200, 'text/html', '<p>no list</p>']);
      trust.publish('ns', 'TL-PID', 'version-4', 'application/jwt', { unreachable: true });
      await expect(fetch(url)).rejects.toThrow();
      // The next version is served again.
      trust.publish('ns', 'TL-PID', 'version-5');
      expect(await (await fetch(url)).text()).toBe('version-5');
      expect(trust.retrievalsOf('ns', 'TL-PID').map((entry) => [entry.version, entry.status])).toEqual([
        [1, 200],
        [2, 500],
        [3, 200],
        [4, 0],
        [5, 200],
      ]);
    } finally {
      await trust.stop();
    }
  });
});
