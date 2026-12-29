// The faults of the follow-up of the coverage audit (catalogue section 8.11). The self-validation (faults.test.ts,
// definitions.test.ts) shows that each faulty artifact fails exactly one check of the reference validator. These tests
// look at the artifacts themselves, for the one property each fault is meant to change:
// - a Status List Token of `PP-I` with a fault of its certificate path carries the claims of the valid token and a
//   signature of the key in its signer certificate; the path fails for the reason the fault names; the valid token of
//   `PP-I` (the positive control `RP_PP_SM_Revocation_050`) passes every check;
// - an intermediate CA certificate with a signature the anchor did not make leaves the signing certificate valid;
// - a signing certificate with `cA` true keeps the key usage of the valid one;
// - a look-alike of a scheme operator certificate has its subject and another key, and the seal or signature verifies
//   with the key in it.
import { X509Certificate } from 'node:crypto';
import { FAULT_IDS, type FaultId, faultInfo, pid, pidQueryOf, presentation, statusListToken, type TrustListAction } from '@eudi-pcaf/core';
import {
  LIST_PROFILES,
  base64url,
  buildTrustListVersion,
  type CborMap,
  COSE,
  createSchemeOperatorLookalike,
  decodeCbor,
  decodeJws,
  defaultEntitiesOfList,
  faultySigner,
  readCose,
  verifyEs256,
  x5chainOf,
} from '@eudi-pcaf/forge';
import { parseCertificate } from '@owf/x509';
import { beforeAll, describe, expect, it } from 'vitest';
import { checkLote, validatePath } from '../src/index';
import { Fixture, GRACE_MS, TRUSTED_LIST_LOCATIONS } from './fixture';

let fixture: Fixture;

beforeAll(async () => {
  fixture = await Fixture.create();
});

const b64 = (der: Uint8Array) => Buffer.from(der).toString('base64');
const PATH_FAULT = /^status-list(-cwt)?\.(intermediate-|path-length-exceeded|issuer-not-ca)/;
const STATUS_PATH_FAULTS = FAULT_IDS.filter((fault) => PATH_FAULT.test(fault));

/** A presentation of the PID of `PP-I` whose Status List Token carries `fault` (none: the valid token). */
const ofPpI = (format: 'dc+sd-jwt' | 'mso_mdoc', fault?: FaultId) =>
  presentation({
    query: pidQueryOf(format),
    credential: pid.of(format, { issuer: 'PP-I' }),
    statusList: statusListToken.of(format === 'mso_mdoc' ? 'cwt' : 'jwt', { faults: fault ? [fault] : [] }),
  });

/** The certificate chain (base64 DER, signer first) and the claims of a served Status List Token. */
function chainAndClaims(body: string | Uint8Array): { chain: string[]; claims: unknown } {
  if (typeof body === 'string') {
    const { header, payload } = decodeJws(body);
    return { chain: header.x5c as string[], claims: payload };
  }
  const cose = readCose(decodeCbor(body));
  return { chain: (x5chainOf(cose.protectedHeader.get(COSE.x5chain) ?? cose.unprotectedHeader.get(COSE.x5chain)) ?? []).map((der) => b64(der)), claims: decodeCbor<CborMap>(cose.payload as Uint8Array) };
}

/** Why the path of each fault does not validate, as `validatePath` words it. */
const REASON: Record<string, RegExp> = {
  'intermediate-missing': /no trust anchor named .*CA-PP-I-INT/,
  'intermediate-certificate-bitflip': /no trust anchor named .*CA-PP-I.* verifies the chain/,
  'intermediate-lookalike-ca': /no trust anchor named .*CA-PP-I.* verifies the chain/,
  'path-length-exceeded': /CA-PP-I-INT.* allows 0 intermediate CA certificate\(s\) below it/,
  'intermediate-no-key-cert-sign': /does not allow keyCertSign/,
  'issuer-not-ca': /is not a CA certificate/,
  'intermediate-expired': /INT outside its validity period.* has expired/,
  'intermediate-not-yet-valid': /INT outside its validity period.* is not yet valid/,
  'intermediate-expired-just': /INT outside its validity period.* has expired/,
  'intermediate-not-yet-valid-just': /INT outside its validity period.* is not yet valid/,
};

describe('the certificate path of a Status List Token whose signer is under an intermediate CA', () => {
  it('there are twenty faults: ten of the path in each token format, each for a credential of PP-I', () => {
    expect(STATUS_PATH_FAULTS).toHaveLength(20);
    for (const fault of STATUS_PATH_FAULTS) expect(faultInfo(fault)).toMatchObject({ point: 'status-list', target: 'status-list-trust', issuer: 'PP-I' });
  });

  it.each(['dc+sd-jwt', 'mso_mdoc'] as const)('the valid token of PP-I for a %s credential passes every check: signer, CA-PP-I-INT, anchor (positive control)', async (format) => {
    const result = await fixture.validate(ofPpI(format));
    expect(result.failures).toEqual([]);
    const { chain } = chainAndClaims(result.forged.statusList?.served.body as string | Uint8Array);
    expect(chain).toHaveLength(2);
    expect(chain[1]).toBe(b64(fixture.pki.entities['PP-I'].intermediate?.certificate.der as Uint8Array));
    expect((await validatePath(chain, [fixture.pki.entities['PP-I'].anchors.revocation.certificate])).ok).toBe(true);
  });

  it.each(STATUS_PATH_FAULTS)('%s: the claims are those of the valid token, the signer certificate is valid, and the path fails at the CA above it', async (fault) => {
    const format = faultInfo(fault).format === 'cwt' ? 'mso_mdoc' : 'dc+sd-jwt';
    const result = await fixture.validate(ofPpI(format, fault));
    expect(result.failures).toEqual(['status-list-trust']);
    const list = result.forged.statusList;
    const served = chainAndClaims(list?.served.body as string | Uint8Array);
    const valid = chainAndClaims(list?.validToken as string | Uint8Array);
    expect(served.claims).toEqual(valid.claims);
    // The signer certificate is within its validity period, is no CA certificate and allows digitalSignature.
    const now = new Date();
    const signer = parseCertificate(served.chain[0] as string);
    expect(signer.notBefore.getTime()).toBeLessThan(now.getTime());
    expect(signer.notAfter.getTime()).toBeGreaterThan(now.getTime());
    expect(signer.basicConstraints?.cA ?? false).toBe(false);
    expect(signer.keyUsage).toContain('digitalSignature');
    const path = await validatePath(served.chain, [fixture.pki.entities['PP-I'].anchors.revocation.certificate], now);
    expect(path.ok).toBe(false);
    const name = fault.replace(/^status-list(-cwt)?\./, '');
    if (!path.ok) expect(path.reason).toMatch(REASON[name] as RegExp);
    // With the certificate directly above it as the anchor, the signer certificate validates: the defect lies above.
    if (served.chain.length > 1 && !/expired|not-yet-valid|no-key-cert-sign|issuer-not-ca/.test(name)) {
      expect((await validatePath([served.chain[0] as string], [parseCertificate(served.chain[1] as string)], now)).ok).toBe(true);
    }
  });
});

describe('an intermediate CA certificate the anchor did not sign, below a valid signing certificate', () => {
  it.each(['dc+sd-jwt', 'mso_mdoc'] as const)('%s: both faults keep a signing certificate that its intermediate CA signed', async (format) => {
    const issuer = fixture.pki.entities['PP-I'];
    const prefix = format === 'mso_mdoc' ? 'mdoc' : 'credential';
    const now = new Date();
    for (const name of ['intermediate-certificate-bitflip', 'intermediate-lookalike-ca']) {
      const signer = await faultySigner(`${prefix}.${name}` as FaultId, issuer, format, fixture.pki, now);
      const chain = signer.chain.map((c) => b64(c.der));
      expect(chain).toHaveLength(2);
      const intermediate = new X509Certificate(Buffer.from(chain[1] as string, 'base64'));
      // The signing certificate carries the signature of the key in the intermediate CA certificate of the chain.
      expect(new X509Certificate(Buffer.from(chain[0] as string, 'base64')).verify(intermediate.publicKey)).toBe(true);
      // The intermediate CA certificate names the anchor and does not carry its signature.
      const anchor = new X509Certificate(Buffer.from(issuer.anchors.issuance.certificate.der));
      expect(intermediate.issuer).toBe(anchor.subject);
      expect(intermediate.verify(anchor.publicKey)).toBe(false);
      const path = await validatePath(chain, [issuer.anchors.issuance.certificate], now);
      expect(path.ok).toBe(false);
    }
  });

  it('the bitflip keeps the valid signing certificate and the subject and key of CA-PP-I-INT', async () => {
    const issuer = fixture.pki.entities['PP-I'];
    const signer = await faultySigner('credential.intermediate-certificate-bitflip', issuer, 'dc+sd-jwt', fixture.pki, new Date());
    expect(b64(signer.certificate.der)).toBe(b64(issuer.signers.issuance.certificate.der));
    const broken = new X509Certificate(Buffer.from(signer.chain[1]?.der as Uint8Array));
    const valid = new X509Certificate(Buffer.from(issuer.intermediate?.certificate.der as Uint8Array));
    expect(broken.subject).toBe(valid.subject);
    expect(broken.publicKey.equals(valid.publicKey)).toBe(true);
    expect(b64(broken.raw)).not.toBe(b64(valid.raw));
  });
});

describe('a signing certificate that differs from the valid one in cA only', () => {
  it.each(['credential.signer-ca-flag', 'mdoc.signer-ca-flag'] as const)('%s: cA true, key usage digitalSignature only, and only issuer-trust fails', async (fault) => {
    const format = faultInfo(fault).format === 'mso_mdoc' ? 'mso_mdoc' : 'dc+sd-jwt';
    const result = await fixture.validate(presentation({ query: pidQueryOf(format), credential: pid.of(format, { faults: [fault] }) }));
    expect(result.failures).toEqual(['issuer-trust']);
    const certificate = result.forged.signer.certificate;
    expect(certificate.basicConstraints?.cA).toBe(true);
    expect(certificate.keyUsage).toEqual(['digitalSignature']);
  });
});

describe('a look-alike of a scheme operator certificate', () => {
  const context = (list: TrustListAction['list'], entities: string[]) => ({
    pki: fixture.pki,
    entities,
    sequenceNumber: 600,
    previousSequenceNumber: 599,
    location: `https://trust.rp-test/self-validation/${list}`,
    locations: TRUSTED_LIST_LOCATIONS,
    graceMs: GRACE_MS,
  });
  const subjectOf = (der: Uint8Array | string) => new X509Certificate(typeof der === 'string' ? Buffer.from(der, 'base64') : Buffer.from(der)).subject;

  it.each(['TL-PID', 'TL-PUB'] as const)('%s: the seal carries a certificate with the subject of the scheme operator certificate and another key, and verifies with it', async (list) => {
    const operator = fixture.pki.schemeOperators[list].certificate;
    const version = await buildTrustListVersion({ kind: 'trust-list', list, faults: ['trust-list.sealed-by-lookalike'] }, context(list, defaultEntitiesOfList(fixture.pki, list)));
    const [header, payload, signature] = version.body.split('.') as [string, string, string];
    const x5c = base64url.decodeJson<{ x5c: string[] }>(header).x5c;
    expect(x5c).toHaveLength(1);
    const carried = parseCertificate(x5c[0] as string);
    expect(subjectOf(x5c[0] as string)).toBe(subjectOf(operator.der));
    expect(carried.keyUsage).toEqual(operator.keyUsage);
    expect(b64(carried.der)).not.toBe(b64(operator.der));
    expect(carried.publicKey.jwk).not.toEqual(operator.publicKey.jwk);
    const data = new TextEncoder().encode(`${header}.${payload}`);
    expect(await verifyEs256(carried.publicKey.jwk as JsonWebKey, data, base64url.decode(signature))).toBe(true);
    expect(await verifyEs256(operator.publicKey.jwk as JsonWebKey, data, base64url.decode(signature))).toBe(false);
  });

  // Otherwise a Relying Party that trusts the certificate a list brings could refuse the forgery for its pointer.
  it.each(['trust-list.sealed-by-lookalike', 'trust-list.sealed-by-ca-x'] as const)('%s: the pointer of the list to itself names the forger, so its seal is the only defect', async (fault) => {
    const list = 'TL-PID';
    const version = await buildTrustListVersion({ kind: 'trust-list', list, faults: [fault] }, context(list, defaultEntitiesOfList(fixture.pki, list)));
    const [embedded] = base64url.decodeJson<{ x5c: string[] }>(version.body.split('.')[0] as string).x5c;
    const source = { id: list, url: `https://trust.rp-test/self-validation/${list}`, loteType: LIST_PROFILES[list].loteType };
    const asBrought = await checkLote(version.body, { ...source, schemeOperatorCertificatePem: parseCertificate(embedded as string).pem });
    expect(asBrought.checks.filter((c) => c.status !== 'pass')).toEqual([]);
    const asConfigured = await checkLote(version.body, { ...source, schemeOperatorCertificatePem: fixture.pki.schemeOperators[list].certificate.pem });
    expect(asConfigured.failed).toBe('trust-list-signer');
  });

  it.each(['TL-QEAA', 'LOTL'] as const)('%s: the signing certificate has the subject, key usage and extended key usage of the scheme operator certificate and another key', async (list) => {
    const operator = fixture.pki.trustedListOperators[list].certificate;
    const lookalike = (await createSchemeOperatorLookalike(list, new Date())).certificate;
    expect(subjectOf(lookalike.der)).toBe(subjectOf(operator.der));
    expect(lookalike.keyUsage).toEqual(operator.keyUsage);
    expect(lookalike.extendedKeyUsage).toEqual(operator.extendedKeyUsage);
    expect(lookalike.publicKey.jwk).not.toEqual(operator.publicKey.jwk);
    const fault = list === 'LOTL' ? 'trusted-list.lotl-signer-lookalike' : 'trusted-list.signer-lookalike';
    const version = await buildTrustListVersion({ kind: 'trust-list', list, grantQualified: ['QP-N'], faults: [fault] }, context(list, defaultEntitiesOfList(fixture.pki, list)));
    const carried = /<(?:\w+:)?X509Certificate>([^<]+)</.exec(version.body.slice(version.body.search(/<(?:\w+:)?Signature[\s>]/)))?.[1]?.replace(/\s+/g, '') as string;
    expect(subjectOf(carried)).toBe(subjectOf(operator.der));
    expect(carried).not.toBe(b64(operator.der));
  });
});
