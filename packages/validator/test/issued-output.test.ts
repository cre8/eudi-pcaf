// Output-side self-validation of the checks of issuer catalogue section 8.7 on an issued credential (issuer harness
// design section 7): the issuer signature with each agreed ECDSA algorithm (`issuer-signature`), the validity period
// against the signer certificate (`validity-signer`), the `iss` claim (`issuer-identifier`) and the PID portrait
// (`pid-picture`). A credential the forge issues valid passes; one with a single defect fails exactly its check.
import { generateKeyPairSync, type KeyObject, sign as nodeSign } from 'node:crypto';
import { PID_TEST_SUBJECTS, pidClaimsOf } from '@eudi-pcaf/core';
import {
  base64url,
  buildSealedLote,
  type CertifiedKey,
  createCertificateForKey,
  createTestPki,
  type EcKeyPair,
  generateEcKeyPair,
  issueMdoc,
  issueSdJwtVc,
  LIST_PROFILES,
  PID_VCT,
  type TestPki,
} from '@eudi-pcaf/forge';
import { beforeAll, describe, expect, it } from 'vitest';
import {
  checkIssuerIdentifier,
  checkPidMdocPicture,
  checkPidSdJwtPicture,
  checkValiditySigner,
  type IssuedOutputOptions,
  TRUST_RULES,
  TrustStore,
  validateIssuedMdoc,
  validateIssuedSdJwtVc,
} from '../src/index';

const URL_TL_PID = 'https://trust.rp-test/issued-output/TL-PID';
const DOCTYPE = 'eu.europa.ec.eudi.pid.1';
const DAY = 24 * 60 * 60;
const SUBJECT = PID_TEST_SUBJECTS['SUBJ-1'];

const keyAttestation = (keys: JsonWebKey[]) =>
  [{ alg: 'ES256', typ: 'key-attestation+jwt' }, { attested_keys: keys }].map((part) => Buffer.from(JSON.stringify(part)).toString('base64url')).join('.') + '.c2ln';

let pki: TestPki;
let trust: TrustStore;
let holder: EcKeyPair;

beforeAll(async () => {
  pki = await createTestPki();
  holder = await generateEcKeyPair();
  const { jws } = await buildSealedLote({ list: 'TL-PID', pki, distributionPoint: URL_TL_PID });
  trust = new TrustStore(
    [{ id: 'TL-PID', url: URL_TL_PID, loteType: LIST_PROFILES['TL-PID'].loteType, schemeOperatorCertificatePem: pki.schemeOperators['TL-PID'].certificate.pem }],
    (async () => new Response(jws, { status: 200 })) as unknown as typeof fetch,
  );
  await trust.refresh();
});

const issueSd = async (options: { claims?: Record<string, unknown>; signer?: CertifiedKey; issuer?: string | null; validitySeconds?: number } = {}) =>
  (
    await issueSdJwtVc({
      signer: options.signer ?? pki.entities['PP-T'].signers.issuance,
      issuer: options.issuer ?? 'https://pp-t.rp-test',
      holderPublicJwk: holder.publicJwk,
      vct: PID_VCT,
      claims: { ...pidClaimsOf(SUBJECT, 'SD'), ...(options.claims ?? {}), ...(options.issuer === null ? { iss: undefined } : {}) },
      ...(options.validitySeconds ? { validitySeconds: options.validitySeconds } : {}),
      disclosureFrame: { _sd: [...Object.keys(pidClaimsOf(SUBJECT, 'SD')), ...Object.keys(options.claims ?? {}).filter((name) => name !== 'iss')] },
    })
  ).compact;

const validateSd = (credential: string, checks: IssuedOutputOptions['checks'] = []) =>
  validateIssuedSdJwtVc(credential, {
    trust,
    trustRule: TRUST_RULES.pid,
    issuerEntity: 'PP-T',
    expectedVct: [PID_VCT],
    proofKeys: [holder.publicJwk],
    keyAttestations: [keyAttestation([holder.publicJwk])],
    skewSeconds: 60,
    requireStatus: false,
    maxStatusListBytes: 1 << 20,
    fetchStatusList: async () => ({ status: 404, body: '' }),
    output: { checks },
  });

const issueMd = async (claims: Record<string, unknown> = {}) =>
  base64url.encode(
    (
      await issueMdoc({
        signer: pki.entities['PP-T'].signers.mdoc,
        holderPublicJwk: holder.publicJwk,
        docType: DOCTYPE,
        namespace: DOCTYPE,
        claims: { ...pidClaimsOf(SUBJECT, 'MD'), ...claims },
        fullDates: new Set(['birth_date']),
      })
    ).issuerSigned,
  );

const validateMd = (credential: string, checks: IssuedOutputOptions['checks']) =>
  validateIssuedMdoc(credential, {
    trust,
    trustRule: TRUST_RULES.pid,
    issuerEntity: 'PP-T',
    expectedDocType: DOCTYPE,
    proofKeys: [holder.publicJwk],
    keyAttestations: [keyAttestation([holder.publicJwk])],
    skewSeconds: 60,
    requireStatus: false,
    maxStatusListBytes: 1 << 20,
    fetchStatusList: async () => ({ status: 404, body: new Uint8Array() }),
    output: { checks },
  });

const detailOf = (result: { checks: { check: string; detail?: string }[] }, check: string) => result.checks.find((c) => c.check === check)?.detail ?? '';

// ---------------------------------------------------------------------------------------------------------------------
// `issuer-signature` with ES384 and ES512

const CURVES = { ES256: ['prime256v1', 'sha256'], ES384: ['secp384r1', 'sha384'], ES512: ['secp521r1', 'sha512'] } as const;

/** A signer on the curve of `alg`, certified under the issuance anchor of `PP-T` as its own signer is. */
async function signerOn(curveOf: keyof typeof CURVES): Promise<{ x5c: string[]; privateKey: KeyObject }> {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: CURVES[curveOf][0] });
  const issuer = pki.entities['PP-T'];
  const certificate = await createCertificateForKey(
    issuer.anchors.issuance,
    'PP-T',
    `PP-T ${curveOf} signer`,
    new Uint8Array(publicKey.export({ type: 'spki', format: 'der' })),
    { notBefore: new Date(Date.now() - DAY * 1000), notAfter: new Date(Date.now() + 365 * DAY * 1000) },
    { dnsNames: [issuer.spec.host], uris: [issuer.issuerUri] },
  );
  return { x5c: [Buffer.from(certificate.der).toString('base64')], privateKey };
}

/** The credential signed again: `alg` in the header, the certificate of `signer` in `x5c`, hashed with the hash of `hashOf`. */
function resign(credential: string, alg: string, signer: { x5c: string[]; privateKey: KeyObject }, hashOf: keyof typeof CURVES = alg as keyof typeof CURVES): string {
  const [jwt, ...rest] = credential.split('~');
  const [h, p] = jwt.split('.');
  const header = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(h, 'base64url').toString()), alg, x5c: signer.x5c })).toString('base64url');
  const signature = nodeSign(CURVES[hashOf][1], Buffer.from(`${header}.${p}`), { key: signer.privateKey, dsaEncoding: 'ieee-p1363' });
  return [`${header}.${p}.${signature.toString('base64url')}`, ...rest].join('~');
}

describe('issuer-signature: the agreed ECDSA algorithms', () => {
  it.each(['ES384', 'ES512'] as const)('an SD-JWT VC signed with %s by a key on its curve passes every check', async (alg) => {
    const result = await validateSd(resign(await issueSd(), alg, await signerOn(alg)));
    expect(result.failures).toEqual([]);
    expect(detailOf(result, 'issuer-signature')).toBe(`${alg} with the key ${alg === 'ES384' ? 'P-384' : 'P-521'} of the signing certificate`);
    expect(result.issuer).toBe('PP-T');
  });

  it('fails exactly issuer-signature: ES384 by a key on P-256, ES384 over a changed payload, ES512 with the SHA-384 hash, ES256 by a key on P-384', async () => {
    const credential = await issueSd();
    const p384 = await signerOn('ES384');
    const onP256 = await validateSd(resign(credential, 'ES384', await signerOn('ES256'), 'ES384'));
    expect(onP256.failures).toEqual(['issuer-signature']);
    expect(detailOf(onP256, 'issuer-signature')).toMatch(/alg ES384 needs a key on P-384/);
    // One character of the signature changed.
    const signed = resign(credential, 'ES384', p384);
    const [jwt, ...rest] = signed.split('~');
    const tampered = [`${jwt.slice(0, -2)}${jwt.at(-2) === 'A' ? 'B' : 'A'}${jwt.at(-1)}`, ...rest].join('~');
    const changed = await validateSd(tampered);
    expect(changed.failures).toEqual(['issuer-signature']);
    expect(detailOf(changed, 'issuer-signature')).toBe('the issuer signature does not verify');
    expect((await validateSd(resign(credential, 'ES512', await signerOn('ES512'), 'ES384'))).failures).toEqual(['issuer-signature']);
    const es256OnP384 = await validateSd(resign(credential, 'ES256', p384, 'ES256'));
    expect(es256OnP384.failures).toEqual(['issuer-signature']);
    expect(detailOf(es256OnP384, 'issuer-signature')).toMatch(/holds a key P-384, not on P-256/);
  });

  it('still fails an algorithm outside the agreed set', async () => {
    const result = await validateSd(resign(await issueSd(), 'ES256K', await signerOn('ES256'), 'ES256'));
    expect(result.failures).toEqual(['issuer-signature']);
    expect(detailOf(result, 'issuer-signature')).toBe('alg ES256K is not supported');
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// `validity-signer`

describe('validity-signer', () => {
  it('passes an SD-JWT VC and an mdoc whose validity period lies within that of the signer certificate', async () => {
    const sd = await validateSd(await issueSd(), ['validity-signer']);
    expect(sd.failures).toEqual([]);
    expect(detailOf(sd, 'validity-signer')).toMatch(/^iat and exp lie within the validity period of the signer certificate/);
    const md = await validateMd(await issueMd(), ['validity-signer']);
    expect(md.failures).toEqual([]);
    expect(detailOf(md, 'validity-signer')).toMatch(/^signed and validUntil lie within the validity period of the signer certificate/);
  });

  it('records, and does not fail, an SD-JWT VC that outlives the certificate that signed it', async () => {
    const result = await validateSd(await issueSd({ validitySeconds: 20 * 365 * DAY }), ['validity-signer']);
    expect(result.failures).toEqual([]);
    expect(detailOf(result, 'validity-signer')).toMatch(/exp \d+ lies \d+ s after the notAfter of the signer certificate, so the credential outlives the certificate that signed it \(recorded: no specification requires otherwise\)/);
  });

  it('compares with notBefore and notAfter of the certificate: recorded for iat, failed for signed of an MSO', () => {
    const certificate = pki.entities['PP-T'].signers.issuance.certificate;
    const [notBefore, notAfter] = [Math.floor(certificate.notBefore.getTime() / 1000), Math.floor(certificate.notAfter.getTime() / 1000)];
    const sd = { issued: 'iat', until: 'exp' };
    expect(checkValiditySigner(certificate.der, notBefore, notAfter, sd)).toMatch(/^iat and exp lie within/);
    expect(checkValiditySigner(certificate.der, notBefore - 3600, notAfter, sd)).toMatch(/iat \d+ lies outside the validity period of the signer certificate .*\(recorded/);
    expect(checkValiditySigner(certificate.der, notBefore, notAfter + 1, sd)).toMatch(/exp \d+ lies 1 s after the notAfter/);
    expect(checkValiditySigner(certificate.der, undefined, undefined, sd)).toMatch(/the credential has no iat; the credential has no exp \(recorded/);
    const md = { issued: 'signed', until: 'validUntil', signedMustBeWithin: true };
    expect(() => checkValiditySigner(certificate.der, notBefore - 1, notAfter, md)).toThrow(/signed \d+ lies outside the validity period of the signer certificate/);
    expect(() => checkValiditySigner(certificate.der, notAfter + 1, notAfter + 2, md)).toThrow(/signed/);
    expect(checkValiditySigner(certificate.der, notBefore, notAfter + 86400, md)).toMatch(/validUntil \d+ lies 86400 s after the notAfter.*\(recorded/);
    expect(() => checkValiditySigner(new Uint8Array([1, 2, 3]), 1, 2, sd)).toThrow(/the signer certificate cannot be read/);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// `issuer-identifier`

describe('issuer-identifier', () => {
  it('passes an iss the signing certificate names, an iss it does not name, and a credential without iss', async () => {
    const named = await validateSd(await issueSd(), ['issuer-identifier']);
    expect(named.failures).toEqual([]);
    expect(detailOf(named, 'issuer-identifier')).toMatch(/iss https:\/\/pp-t.rp-test is a StringOrURI and (a URI|the DNS name) among the subject alternative names/);
    const other = await validateSd(await issueSd({ issuer: 'https://another-issuer.example' }), ['issuer-identifier']);
    expect(other.failures).toEqual([]);
    expect(detailOf(other, 'issuer-identifier')).toMatch(/the signing certificate names neither it nor its host .* \(recorded\)/);
    const none = await validateSd(await issueSd({ issuer: null }), ['issuer-identifier']);
    expect(none.failures).toEqual([]);
    expect(detailOf(none, 'issuer-identifier')).toMatch(/^no iss: the issuer is the subject of the signing certificate, .*\(SD-JWT VC section 2.5\)/);
  });

  const faulty: [string, unknown][] = [
    ['a number', 42],
    ['an array of one URI', ['https://pp-t.rp-test']],
    ['an object', { id: 'https://pp-t.rp-test' }],
    ['the empty string', ''],
    ['a value with ":" that is no URI', 'pp-t: the provider'],
    ['a value with ":" that starts with a digit', '1:2'],
  ];
  it.each(faulty)('fails exactly issuer-identifier for an iss that is %s', async (_name, iss) => {
    const result = await validateSd(await issueSd({ claims: { iss } }), ['issuer-identifier']);
    expect(result.failures).toEqual(['issuer-identifier']);
  });

  it('accepts a string without ":" and a URN (RFC 7519: StringOrURI)', () => {
    expect(checkIssuerIdentifier({ iss: 'pid-provider' }, undefined)).toBe('iss pid-provider is a StringOrURI');
    expect(checkIssuerIdentifier({ iss: 'urn:example:issuer' }, undefined)).toBe('iss urn:example:issuer is a StringOrURI');
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// `pid-picture`

const JPEG = Buffer.concat([Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10]), Buffer.from('JFIF\0'), Buffer.alloc(64, 7), Buffer.from([0xff, 0xd9])]);
const PNG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0]);
const JP2 = Buffer.from([0x00, 0x00, 0x00, 0x0c, 0x6a, 0x50, 0x20, 0x20, 0x0d, 0x0a, 0x87, 0x0a]);
const dataUrl = (bytes: Buffer, mediaType = 'image/jpeg') => `data:${mediaType};base64,${bytes.toString('base64')}`;

describe('pid-picture', () => {
  it('passes a JPEG as data URL in the SD-JWT VC and as byte string in the mdoc', async () => {
    const sd = await validateSd(await issueSd({ claims: { picture: dataUrl(JPEG) } }), ['pid-picture']);
    expect(sd.failures).toEqual([]);
    expect(detailOf(sd, 'pid-picture')).toBe(`picture is a data URL of media type image/jpeg with a JPEG of ${JPEG.length} bytes`);
    const md = await validateMd(await issueMd({ portrait: new Uint8Array(JPEG) }), ['pid-picture']);
    expect(md.failures).toEqual([]);
    expect(detailOf(md, 'pid-picture')).toBe(`portrait is a JPEG of ${JPEG.length} bytes`);
  });

  it('records a PID without portrait, the empty value of an opt-out, and a JPEG 2000 image', async () => {
    for (const [claims, reason] of [
      [{}, /the PID carries no picture \(recorded\)/],
      [{ picture: '' }, /empty string of a portrait opt-out \(PID_03; recorded\)/],
      [{ picture: dataUrl(JP2) }, /a JPEG 2000 image of 12 bytes \(recorded/],
    ] as const) {
      const result = await validateSd(await issueSd({ claims }), ['pid-picture']);
      expect(result.failures).toEqual([]);
      expect(detailOf(result, 'pid-picture')).toMatch(reason);
    }
    expect((await validateMd(await issueMd(), ['pid-picture'])).failures).toEqual([]);
    expect(checkPidMdocPicture(new Uint8Array(), true)).toMatch(/empty byte string of a portrait opt-out/);
    expect(checkPidMdocPicture(new Uint8Array(JP2), true)).toMatch(/JPEG 2000/);
  });

  const faulty: [string, unknown, RegExp][] = [
    ['raw base64 without the data URL', JPEG.toString('base64'), /picture is not a data URL/],
    ['an https URL', 'https://pp-t.rp-test/portraits/1.jpg', /picture is not a data URL/],
    ['the media type image/png', dataUrl(JPEG, 'image/png'), /media type image\/png, not image\/jpeg/],
    ['no media type', `data:;base64,${JPEG.toString('base64')}`, /media type none, not image\/jpeg/],
    ['data that is not base64-encoded', `data:image/jpeg,${encodeURIComponent('ÿØÿ')}`, /not base64-encoded/],
    ['data that is no base64', 'data:image/jpeg;base64,@@@@', /the data of picture is not base64/],
    ['a PNG under the media type image/jpeg', dataUrl(PNG), /does not start with the JPEG start-of-image marker FF D8 FF \(first bytes 89504e47\)/],
    ['no image data', 'data:image/jpeg;base64,', /picture carries no image data/],
    ['an object', { uri: dataUrl(JPEG) }, /picture is not a string/],
  ];
  it.each(faulty)('fails exactly pid-picture for a picture that is %s', async (_name, picture, reason) => {
    const result = await validateSd(await issueSd({ claims: { picture } }), ['pid-picture']);
    expect(result.failures).toEqual(['pid-picture']);
    expect(detailOf(result, 'pid-picture')).toMatch(reason);
  });

  it('fails exactly pid-picture for an mdoc portrait that is a PNG, or text', async () => {
    const png = await validateMd(await issueMd({ portrait: new Uint8Array(PNG) }), ['pid-picture']);
    expect(png.failures).toEqual(['pid-picture']);
    const text = await validateMd(await issueMd({ portrait: dataUrl(JPEG) }), ['pid-picture']);
    expect(text.failures).toEqual(['pid-picture']);
    expect(detailOf(text, 'pid-picture')).toBe('portrait is not a byte string');
  });

  it('notes an image above 1 MiB', () => {
    const large = Buffer.concat([JPEG, Buffer.alloc(1024 * 1024)]);
    expect(checkPidSdJwtPicture({ picture: dataUrl(large) })).toMatch(/above 1048576 bytes; recorded/);
  });
});
