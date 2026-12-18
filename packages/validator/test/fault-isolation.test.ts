// A fault changes one property (harness design section 4.3). The self-validation shows that a faulty artifact fails
// exactly one check of the reference validator; these tests look at the artifacts themselves, for the properties a
// stricter Relying Party could refuse besides the one the fault names: an expired artifact whose `exp` lies before its
// own `iat`, an MSO signed in the future, a signing certificate that does not name the issuer, an algorithm that
// changes with the key. They also cover the rules of the reference validator that no fault of the catalogue reaches
// yet: a time claim that is not a number, a path length constraint, a CA without keyCertSign, a trust anchor in the
// chain, and a request object signed with ES384 or ES512.
import { constants, createHash, createHmac, createPublicKey, generateKeyPairSync, sign, verify, X509Certificate } from 'node:crypto';
import { FAULT_IDS, type FaultId, faultInfo, identifierListToken, pid, pidQueryOf, presentation, statusListToken } from '@eudi-pcaf/core';
import {
  base64url,
  buildRequest,
  type CborMap,
  COSE,
  createCertificateForKey,
  createEndEntity,
  createIntermediateCa,
  dateOf,
  DCQL_SCOPE_ALIAS,
  EXPIRED_LIFETIME,
  decodeCbor,
  decodeEmbedded,
  decodeJws,
  faultySigner,
  type ForgedCredential,
  generateEcKeyPair,
  isSignerFault,
  issueRegistrationCertificate,
  justOutside,
  macStructure,
  mdocValidity,
  randomSerial,
  readCose,
  requestAnchorKeyIds,
  resignJws,
  sha256,
  signEs256,
  sigStructure,
  x5chainOf,
} from '@eudi-pcaf/forge';
import { createCertificate } from '@owf/x509';
import { beforeAll, describe, expect, it } from 'vitest';
import { validatePath, validateRequests } from '../src/index';
import { verifyEcdsaJws } from '../src/jws-verify';
import { Fixture, SKEW } from './fixture';

let fixture: Fixture;

beforeAll(async () => {
  fixture = await Fixture.create();
});

const DAY = 24 * 3600;
const b64 = (der: Uint8Array) => Buffer.from(der).toString('base64');

/** A presentation of the PID with `fault`, in the format the fault applies to. */
const actionWith = (fault: FaultId) => {
  const info = faultInfo(fault);
  const format = info.format === 'mso_mdoc' || info.format === 'cwt' ? 'mso_mdoc' : 'dc+sd-jwt';
  const only = (point: string) => (info.point === point ? [fault] : []);
  return presentation({
    query: pidQueryOf(format),
    credential: pid.of(format, { faults: only('credential'), ...(info.issuer ? { issuer: info.issuer } : {}) }),
    ...(info.point === 'identifier-list'
      ? { identifierList: identifierListToken.cwt({ contains: false, faults: [fault] }) }
      : { statusList: statusListToken.of(format === 'mso_mdoc' ? 'cwt' : 'jwt', { faults: only('status-list') }) }),
  });
};

const issuerPayload = (forged: ForgedCredential) => decodeJws((forged.credential as string).split('~')[0]).payload as Record<string, number>;
const cwtClaims = (token: Uint8Array) => decodeCbor<CborMap>(readCose(decodeCbor(token)).payload as Uint8Array);

describe('the time faults end a validity period that stays consistent in itself and within that of the signing certificate', () => {
  const notBeforeOf = (der: Uint8Array | string) => Math.floor(new X509Certificate(typeof der === 'string' ? Buffer.from(der, 'base64') : Buffer.from(der)).validFromDate.getTime() / 1000);

  it.each([
    ['credential.exp-past', (now: number) => now - SKEW - 3600],
    ['credential.exp-within-skew', (now: number) => now - Math.floor(SKEW / 2)],
    ['credential.exp-just-past', (now: number) => now - justOutside(SKEW)],
  ] as const)('%s: iat and nbf lie before exp and within the validity period of the signing certificate', async (fault, expected) => {
    const before = Math.floor(Date.now() / 1000);
    const { forged } = await fixture.validate(actionWith(fault));
    const payload = issuerPayload(forged);
    expect(payload.exp).toBeGreaterThanOrEqual(expected(before));
    expect(payload.exp).toBeLessThanOrEqual(expected(Math.floor(Date.now() / 1000)));
    expect(payload.iat).toBeLessThan(payload.exp);
    expect(payload.nbf).toBeLessThan(payload.exp);
    expect(payload.exp - payload.nbf).toBe(EXPIRED_LIFETIME);
    expect(payload.exp - payload.iat).toBe(EXPIRED_LIFETIME);
    // The time of issuance is one the signing certificate and the anchor cover (RFC 5280 section 6.1.3 (a)(2) at `iat`).
    const [signer, anchor] = [forged.signer.certificate, fixture.pki.entities['PP-A'].anchors.issuance.certificate].map((certificate) => Math.floor(certificate.notBefore.getTime() / 1000));
    expect(payload.iat).toBeGreaterThan(signer);
    expect(payload.iat).toBeGreaterThan(anchor);
  });

  it('status-list.exp-past: iat lies before exp and after the notBefore of the signer certificate', async () => {
    const { forged } = await fixture.validate(actionWith('status-list.exp-past'));
    const valid = decodeJws(forged.statusList?.validToken as string).payload as Record<string, number>;
    const { header, payload } = decodeJws(forged.statusList?.served.body as string);
    const served = payload as Record<string, number>;
    expect(served.iat).toBeLessThan(served.exp);
    expect(served.exp - served.iat).toBe(EXPIRED_LIFETIME);
    expect(served.exp).toBeLessThan(Math.floor(Date.now() / 1000) - SKEW);
    expect(served.iat).toBeGreaterThan(notBeforeOf((header.x5c as string[])[0]));
    expect({ ...served, iat: 0, exp: 0 }).toEqual({ ...valid, iat: 0, exp: 0 });
  });

  it.each(['status-list-cwt.exp-past', 'identifier-list.exp-past'] as const)('%s: the issued at claim lies before the expiration time and after the notBefore of the signer certificate', async (fault) => {
    const { forged } = await fixture.validate(actionWith(fault));
    const list = fault === 'identifier-list.exp-past' ? forged.identifierList : forged.statusList;
    const cose = readCose(decodeCbor(list?.served.body as Uint8Array));
    const served = decodeCbor<CborMap>(cose.payload as Uint8Array);
    const [iat, exp] = [served.get(6) as number, served.get(4) as number];
    expect(iat).toBeLessThan(exp);
    expect(exp - iat).toBe(EXPIRED_LIFETIME);
    expect(exp).toBeLessThan(Math.floor(Date.now() / 1000) - SKEW);
    expect(iat).toBeGreaterThan(notBeforeOf((x5chainOf(cose.unprotectedHeader.get(COSE.x5chain) ?? cose.protectedHeader.get(COSE.x5chain)) as Uint8Array[])[0]));
  });
});

describe('the certificates of the validity faults differ from the valid ones in the period the fault names', () => {
  it.each(['mdoc.intermediate-expired', 'mdoc.intermediate-expired-just'] as const)('%s: the document signer certificate keeps the validity period of the profile (at most 457 days)', async (fault) => {
    const { forged } = await fixture.validate(actionWith(fault));
    const { notBefore, notAfter } = forged.signer.certificate;
    expect((notAfter.getTime() - notBefore.getTime()) / (DAY * 1000)).toBeLessThanOrEqual(457);
    expect(notBefore.getTime()).toBeLessThan(Date.now());
    expect(notAfter.getTime()).toBeGreaterThan(Date.now());
  });

  const prefixes = ['status-list', 'status-list-cwt', 'identifier-list'] as const;
  const names = ['signer-expired', 'signer-not-yet-valid', 'signer-expired-just', 'signer-not-yet-valid-just', 'signer-expired-within-skew', 'signer-not-yet-valid-within-skew'] as const;
  const signerFaults = prefixes.flatMap((prefix) => names.map((name) => `${prefix}.${name}`)).filter((fault): fault is FaultId => (FAULT_IDS as readonly string[]).includes(fault));

  it.each(signerFaults)('%s: the signer certificate carries the subject alternative names of the valid one', async (fault) => {
    const { forged } = await fixture.validate(actionWith(fault));
    const list = faultInfo(fault).point === 'identifier-list' ? forged.identifierList : forged.statusList;
    const leafOf = (token: unknown) => {
      if (typeof token === 'string') return Buffer.from((decodeJws(token).header.x5c as string[])[0], 'base64');
      const cose = readCose(decodeCbor(token as Uint8Array));
      return Buffer.from((x5chainOf(cose.unprotectedHeader.get(COSE.x5chain) ?? cose.protectedHeader.get(COSE.x5chain)) as Uint8Array[])[0]);
    };
    const [valid, served] = [list?.validToken, list?.served.body].map((token) => new X509Certificate(leafOf(token)));
    expect(valid.subjectAltName).toBeTruthy();
    expect(served.subjectAltName).toBe(valid.subjectAltName);
    expect(served.validFrom === valid.validFrom && served.validTo === valid.validTo).toBe(false);
  });
});

describe('mdoc.signed-before-ds-validity changes only the validity period of the document signer certificate', () => {
  it('the MSO is that of a valid mdoc, the certificate is valid now, and signed lies before its notBefore', async () => {
    const now = new Date();
    const result = await fixture.validate(actionWith('mdoc.signed-before-ds-validity'));
    expect(result.failures).toEqual(['issuer-trust']);
    const issuerAuth = readCose(decodeCbor<CborMap>(result.forged.credential as Uint8Array).get('issuerAuth'));
    const validityInfo = decodeEmbedded<CborMap>(decodeCbor(issuerAuth.payload as Uint8Array)).get('validityInfo') as CborMap;
    const [signed, validFrom, validUntil] = ['signed', 'validFrom', 'validUntil'].map((key) => dateOf(validityInfo.get(key)) as Date);
    // The times of the valid mdoc (`mdocValidity`), to the second.
    const expected = mdocValidity(now);
    expect(Math.abs(signed.getTime() - expected.signed.getTime())).toBeLessThan(60_000);
    expect(validFrom.getTime()).toBe(signed.getTime());
    expect(validUntil.getTime() - signed.getTime()).toBe(expected.validUntil.getTime() - expected.signed.getTime());
    // Consistent in itself and valid now: not signed in the future, not before its own validity, not expired.
    expect(signed.getTime()).toBeLessThan(now.getTime());
    expect(validFrom.getTime()).toBeLessThan(now.getTime());
    expect(validUntil.getTime()).toBeGreaterThan(now.getTime());
    // The document signer certificate is valid now; only the signed time lies outside its validity period.
    const certificate = result.forged.signer.certificate;
    expect(certificate.notBefore.getTime()).toBeLessThan(now.getTime());
    expect(certificate.notAfter.getTime()).toBeGreaterThan(now.getTime());
    expect(signed.getTime()).toBeLessThan(certificate.notBefore.getTime());
    // It chains to the anchor of the issuer and is a document signer: the path alone validates.
    const anchors = [fixture.pki.entities['PP-A'].anchors.issuance.certificate];
    expect((await validatePath(result.forged.signer.chain.map((c) => b64(c.der)), anchors, now)).ok).toBe(true);
    expect(certificate.extendedKeyUsage).toContain('1.0.18013.5.1.2');
  });
});

describe('the signing certificate of an SD-JWT VC signer fault names the issuer', () => {
  // SD-JWT VC section 2.5 (ICS RP.P.13): a Relying Party that requires the certificate to name `iss` must find the
  // issuer in every faulty certificate, except in those of the three faults that are about this very rule.
  const NAMING_FAULTS = new Set<FaultId>(['credential.signer-names-other-issuer', 'credential.signer-names-other-host', 'credential.signer-uri-beats-host']);
  /** The faults that issue the credential with another signing certificate (`isSignerFault`), and those that certify another key. */
  const OTHER_CERTIFICATE: FaultId[] = [
    ...FAULT_IDS.filter((fault) => faultInfo(fault).format === 'dc+sd-jwt' && faultInfo(fault).point === 'credential' && isSignerFault(fault) && !NAMING_FAULTS.has(fault)),
    'credential.es256k',
    'credential.key-p192',
    'credential.key-rsa1024',
  ];

  it('the signer faults of SD-JWT VC are the eighteen of the certificate path, the six of a validity period at the clock tolerance, the three of the follow-up (the signature on the intermediate CA certificate, `cA` alone) and the three of another key', () => {
    expect(OTHER_CERTIFICATE).toHaveLength(30);
  });

  it.each(OTHER_CERTIFICATE)('%s', async (fault) => {
    const { forged } = await fixture.validate(actionWith(fault));
    const { header, payload } = decodeJws((forged.credential as string).split('~')[0]);
    const leaf = new X509Certificate(Buffer.from((header.x5c as string[])[0], 'base64'));
    const iss = String(payload.iss);
    expect(iss).toBe(fixture.pki.entities[faultInfo(fault).issuer ?? 'PP-A'].issuerUri);
    expect(leaf.subjectAltName ?? '').toContain(`URI:${iss}`);
    expect(leaf.subjectAltName ?? '').toContain(`DNS:${new URL(iss).host}`);
  });

  it('credential.embedded-root differs from the valid chain only in the root it leads to', async () => {
    const issuer = fixture.pki.entities['PP-A'];
    const signer = await faultySigner('credential.embedded-root', issuer, 'dc+sd-jwt', fixture.pki, new Date());
    expect(signer.chain).toHaveLength(2);
    // The subject organization is that of the issuer, the root is the self-signed certificate of CA-X.
    expect(signer.certificate.subject.rfc4514).toContain('PP-A');
    expect(b64(signer.chain[1].der)).toBe(b64(fixture.pki.entities['CA-X'].anchors.issuance.certificate.der));
    expect((await validatePath([b64(signer.certificate.der)], [fixture.pki.entities['CA-X'].anchors.issuance.certificate])).ok).toBe(true);
  });
});

describe('mdoc.embedded-root differs from the valid chain only in the root it leads to', () => {
  it('the document signer is one for PP-A under the root of CA-X, valid when the MSO was signed, and only issuer-trust fails', async () => {
    const now = new Date();
    const result = await fixture.validate(actionWith('mdoc.embedded-root'));
    expect(result.failures).toEqual(['issuer-trust']);
    const chain = result.forged.signer.chain;
    const root = fixture.pki.entities['CA-X'].anchors.issuance.certificate;
    expect(chain).toHaveLength(2);
    expect(b64(chain[1].der)).toBe(b64(root.der));
    // A document signer certificate of the issuer: its subject, the extended key usage of ISO/IEC 18013-5 Annex B, and
    // a validity period that holds the `signed` time of the MSO (two days ago) and the present.
    const certificate = result.forged.signer.certificate;
    expect(certificate.subject.rfc4514).toContain('PP-A');
    expect(certificate.extendedKeyUsage).toContain('1.0.18013.5.1.2');
    expect(certificate.notBefore.getTime()).toBeLessThan(mdocValidity(now).signed.getTime());
    expect(certificate.notAfter.getTime()).toBeGreaterThan(now.getTime());
    // The path is sound up to the root the chain carries; only that root is not a trust anchor of the Relying Party.
    expect((await validatePath([b64(certificate.der)], [root], now)).ok).toBe(true);
    expect((await validatePath(chain.map((c) => b64(c.der)), [fixture.pki.entities['PP-A'].anchors.issuance.certificate], now)).ok).toBe(false);
  });
});

describe('the key faults change the key and, where the format allows it, nothing else', () => {
  const jwsOf = (forged: ForgedCredential) => {
    const [h, p, s] = (forged.credential as string).split('~')[0].split('.');
    const header = base64url.decodeJson<{ alg: string; x5c: string[] }>(h);
    return { header, input: `${h}.${p}`, signature: base64url.decode(s), key: new X509Certificate(Buffer.from(header.x5c[0], 'base64')).publicKey };
  };

  it('credential.key-p192 keeps alg ES256 and is a valid ECDSA signature with SHA-256 by the P-192 key', async () => {
    const { header, input, signature, key } = jwsOf((await fixture.validate(actionWith('credential.key-p192'))).forged);
    expect(header.alg).toBe('ES256');
    expect(key.asymmetricKeyDetails?.namedCurve).toBe('prime192v1');
    expect(verify('sha256', Buffer.from(input), { key, dsaEncoding: 'ieee-p1363' }, signature)).toBe(true);
  });

  it('credential.key-rsa1024 declares PS256 and is a valid RSASSA-PSS signature by the 1024-bit key', async () => {
    const { header, input, signature, key } = jwsOf((await fixture.validate(actionWith('credential.key-rsa1024'))).forged);
    expect(header.alg).toBe('PS256');
    expect(key.asymmetricKeyType).toBe('rsa');
    expect(key.asymmetricKeyDetails?.modulusLength).toBe(1024);
    expect(verify('sha256', Buffer.from(input), { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }, signature)).toBe(true);
  });

  const issuerAuthOf = (forged: ForgedCredential) => {
    const issuerAuth = readCose(decodeCbor<CborMap>(forged.credential as Uint8Array).get('issuerAuth'));
    const chain = x5chainOf(issuerAuth.unprotectedHeader.get(COSE.x5chain)) as Uint8Array[];
    return { issuerAuth, key: new X509Certificate(Buffer.from(chain[0])).publicKey, data: sigStructure(issuerAuth.protectedBytes, issuerAuth.payload as Uint8Array) };
  };

  it('mdoc.key-p192 keeps alg -7 and is a valid ECDSA signature with SHA-256 by the P-192 key', async () => {
    const { issuerAuth, key, data } = issuerAuthOf((await fixture.validate(actionWith('mdoc.key-p192'))).forged);
    expect(issuerAuth.protectedHeader.get(COSE.alg)).toBe(-7);
    expect(key.asymmetricKeyDetails?.namedCurve).toBe('prime192v1');
    expect(verify('sha256', data, { key, dsaEncoding: 'ieee-p1363' }, issuerAuth.signature)).toBe(true);
  });

  it('mdoc.key-rsa1024 declares PS256 (-37) and is a valid RSASSA-PSS signature by the 1024-bit key', async () => {
    const { issuerAuth, key, data } = issuerAuthOf((await fixture.validate(actionWith('mdoc.key-rsa1024'))).forged);
    expect(issuerAuth.protectedHeader.get(COSE.alg)).toBe(-37);
    expect(key.asymmetricKeyDetails?.modulusLength).toBe(1024);
    expect(verify('sha256', data, { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }, issuerAuth.signature)).toBe(true);
  });
});

describe('the reference validator refuses a time claim that is not a NumericDate (RFC 7519 section 4.1.4)', () => {
  const changed = (change: (payload: Record<string, unknown>) => void) => async (forged: ForgedCredential) => {
    const [jwt, ...rest] = (forged.credential as string).split('~');
    forged.credential = [await resignJws(jwt, ({ payload }) => change(payload), forged.signer.key.privateKey), ...rest].join('~');
  };
  const valid = () => presentation({ query: 'default_query_pid', credential: pid.sdJwtVc() });
  const reason = (result: Awaited<ReturnType<Fixture['validate']>>) => result.credential?.checks.find((c) => c.check === 'validity')?.detail;

  it.each(['exp', 'nbf', 'iat'] as const)('%s as a string of digits fails exactly validity', async (claim) => {
    const result = await fixture.validate(valid(), { change: changed((payload) => void (payload[claim] = String(payload[claim]))) });
    expect(result.failures).toEqual(['validity']);
    expect(reason(result)).toMatch(new RegExp(`${claim} "\\d+" is not a NumericDate`));
  });

  it('a credential without exp, with its status reference, is accepted and its missing exp is recorded', async () => {
    const result = await fixture.validate(valid(), { change: changed((payload) => void delete payload.exp) });
    expect(result.failures).toEqual([]);
    expect(reason(result)).toMatch(/no exp/);
  });
});

describe('certificate path: path length, keyCertSign and a trust anchor in the chain (RFC 5280 section 6.1.4)', () => {
  const validity = () => ({ notBefore: new Date(Date.now() - 30 * DAY * 1000), notAfter: new Date(Date.now() + 365 * DAY * 1000) });
  const x5c = (key: { chain: { der: Uint8Array }[] }) => key.chain.map((c) => b64(c.der));

  it('the valid chain of PP-I, one intermediate CA under an anchor that allows two, validates', async () => {
    const ppI = fixture.pki.entities['PP-I'];
    const path = await validatePath(x5c(ppI.signers.issuance), [ppI.anchors.issuance.certificate]);
    expect(path.ok).toBe(true);
    expect(path.ok && path.anchorInChain).toBeUndefined();
  });

  it('an intermediate CA under an anchor with path length 0 is refused', async () => {
    const ppA = fixture.pki.entities['PP-A'];
    const intermediate = await createIntermediateCa(ppA.anchors.issuance, 'PP-A', 'CA-PP-A-INT', validity());
    const leaf = await createEndEntity(intermediate, 'PP-A', 'PP-A signer under an intermediate', validity());
    const path = await validatePath(x5c(leaf), [ppA.anchors.issuance.certificate]);
    expect(path).toEqual({ ok: false, reason: expect.stringMatching(/trust anchor: .*CA-PP-A.* allows 0 intermediate CA certificate\(s\) below it \(pathLenConstraint\), and the path has 1/) });
  });

  it('a second intermediate CA under one with path length 0 is refused', async () => {
    const ppI = fixture.pki.entities['PP-I'];
    const second = await createIntermediateCa(ppI.intermediate as NonNullable<typeof ppI.intermediate>, 'PP-I', 'CA-PP-I-INT-2', validity());
    const leaf = await createEndEntity(second, 'PP-I', 'PP-I signer under a second intermediate', validity());
    const path = await validatePath(x5c(leaf), [ppI.anchors.issuance.certificate]);
    expect(path).toEqual({ ok: false, reason: expect.stringMatching(/CA-PP-I-INT.* allows 0 intermediate CA certificate\(s\) below it \(pathLenConstraint\), and the path has 1/) });
  });

  it('an issuing certificate with cA true whose key usage lacks keyCertSign is refused', async () => {
    const ppI = fixture.pki.entities['PP-I'];
    const key = await generateEcKeyPair();
    const certificate = await createCertificate({
      subject: [
        ['countryName', 'DE'],
        ['organizationName', 'PP-I'],
        ['commonName', 'CA-PP-I-INT without keyCertSign'],
      ],
      subjectPublicKey: key.publicJwk,
      issuerCertificate: ppI.anchors.issuance.certificate.der,
      serialNumber: randomSerial(),
      ...validity(),
      signatureAlgorithm: 'ES256',
      basicConstraints: { cA: true, pathLenConstraint: 0 },
      keyUsage: ['digitalSignature'],
      hasher: (data: ArrayBuffer) => sha256(new Uint8Array(data)),
      signer: (tbs: Uint8Array) => signEs256(ppI.anchors.issuance.key.privateKey, tbs),
    });
    const leaf = await createEndEntity({ certificate, key, chain: [certificate] }, 'PP-I', 'PP-I signer under a CA without keyCertSign', validity());
    const path = await validatePath(x5c(leaf), [ppI.anchors.issuance.certificate]);
    expect(path).toEqual({ ok: false, reason: expect.stringMatching(/without keyCertSign.* does not allow keyCertSign/) });
  });

  it('a copy of the trust anchor at the end of the chain is left out of the path and reported', async () => {
    const ppA = fixture.pki.entities['PP-A'];
    const path = await validatePath([...x5c(ppA.signers.issuance), b64(ppA.anchors.issuance.certificate.der)], [ppA.anchors.issuance.certificate]);
    expect(path.ok && path.anchorInChain).toBe(true);
  });
});

describe('the request checks accept what a conformant Relying Party may send', () => {
  const options = () => ({
    accessCertificateAnchors: [fixture.pki.entities['AC-A'].anchors.issuance.certificate],
    registrationCertificateAnchors: [fixture.pki.entities['RC-A'].anchors.issuance.certificate],
    trustedAuthorityKeyIds: requestAnchorKeyIds(fixture.pki),
  });
  const build = async () =>
    buildRequest({
      pki: fixture.pki,
      flow: 'redirect',
      query: fixture.queries.default_query_pid,
      registrationCertificate: await issueRegistrationCertificate(fixture.pki, [fixture.queries.default_query_pid]),
      baseUrl: 'https://rp.rp-test',
    });
  const statusOf = (result: Awaited<ReturnType<typeof validateRequests>>, check: string) => result.checks.find((c) => c.check === check);

  /** The request object signed again with `alg` by a new key on `curve`, certified under the anchor of `AC-A`. */
  const resigned = async (alg: 'ES384' | 'ES512', curve: 'secp384r1' | 'secp521r1' | 'prime256v1', typ = 'oauth-authz-req+jwt') => {
    const { captured } = await build();
    const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: curve });
    const certificate = await createCertificateForKey(
      fixture.pki.entities['AC-A'].anchors.issuance,
      'AC-A',
      `Relying Party key on ${curve}`,
      new Uint8Array(publicKey.export({ type: 'spki', format: 'der' })),
      { notBefore: new Date(Date.now() - DAY * 1000), notAfter: new Date(Date.now() + 365 * DAY * 1000) },
    );
    const { payload } = decodeJws(captured.requestUri?.body as string);
    const input = `${base64url.encode(JSON.stringify({ alg, typ, x5c: [b64(certificate.der)] }))}.${base64url.encode(JSON.stringify(payload))}`;
    const hash = alg === 'ES384' ? 'sha384' : 'sha512';
    const signature = sign(hash, Buffer.from(input), { key: privateKey, dsaEncoding: 'ieee-p1363' });
    return { ...captured, requestUri: { ...(captured.requestUri as NonNullable<typeof captured.requestUri>), body: `${input}.${base64url.encode(signature)}` } };
  };

  /** The request object with a changed payload, signed again with ES256 by a new key certified under the anchor of `AC-A`. */
  const withPayload = async (change: (payload: Record<string, unknown>) => void) => {
    const { captured } = await build();
    const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const certificate = await createCertificateForKey(
      fixture.pki.entities['AC-A'].anchors.issuance,
      'AC-A',
      'Relying Party key of a changed request',
      new Uint8Array(publicKey.export({ type: 'spki', format: 'der' })),
      { notBefore: new Date(Date.now() - DAY * 1000), notAfter: new Date(Date.now() + 365 * DAY * 1000) },
    );
    const { header, payload } = decodeJws(captured.requestUri?.body as string);
    change(payload);
    const input = `${base64url.encode(JSON.stringify({ ...header, x5c: [b64(certificate.der)] }))}.${base64url.encode(JSON.stringify(payload))}`;
    const signature = sign('sha256', Buffer.from(input), { key: privateKey, dsaEncoding: 'ieee-p1363' });
    return { ...captured, requestUri: { ...(captured.requestUri as NonNullable<typeof captured.requestUri>), body: `${input}.${base64url.encode(signature)}` } };
  };

  it('a scope besides dcql_query fails request-parameters only when it is a declared alias of a DCQL query', async () => {
    // OpenID4VP 1.0 section 5.1 forbids "a scope parameter representing a DCQL Query" besides `dcql_query`, not any scope.
    const openid = await validateRequests([await withPayload((p) => void (p.scope = 'openid'))], options());
    expect(statusOf(openid, 'request-parameters')).toMatchObject({ status: 'pass', detail: expect.stringMatching(/scope openid besides the dcql_query: .* not judged/) });
    const alias = await withPayload((p) => void (p.scope = `openid ${DCQL_SCOPE_ALIAS}`));
    expect(statusOf(await validateRequests([alias], options()), 'request-parameters')).toMatchObject({ status: 'pass' });
    expect(statusOf(await validateRequests([alias], { ...options(), dcqlScopeAliases: [DCQL_SCOPE_ALIAS] }), 'request-parameters')).toMatchObject({
      status: 'fail',
      detail: expect.stringContaining(`the scope ${DCQL_SCOPE_ALIAS}, which represents a DCQL query`),
    });
  });

  it.each([
    ['is no array', { a: 1 }],
    ['holds an entry that is no object', ['pid']],
  ] as const)('a dcql_query whose credentials member %s leaves the checks that read the credential queries unmet, not skipped as not applicable', async (_name, credentials) => {
    // A skip whose detail starts with `requires` fails a CONF step (controller); "asks for no PID" would count as met.
    const result = await validateRequests(
      [
        await withPayload((p) => {
          p.dcql_query = { credentials };
          delete p.state;
        }),
      ],
      options(),
    );
    expect(statusOf(result, 'dcql')).toMatchObject({ status: 'fail' });
    for (const check of ['holder-binding', 'state', 'vp-formats', 'trusted-authorities']) {
      expect(statusOf(result, check), check).toMatchObject({ status: 'skip', detail: expect.stringMatching(/^requires dcql/) });
    }
  });

  it.each([
    ['ES384', 'secp384r1'],
    ['ES512', 'secp521r1'],
  ] as const)('a request object signed with %s by a key on its curve passes request-signature', async (alg, curve) => {
    const result = await validateRequests([await resigned(alg, curve)], options());
    expect(statusOf(result, 'request-signature')).toMatchObject({ status: 'pass' });
  });

  it('a request object that declares ES384 and is signed by a P-256 key fails request-signature', async () => {
    const result = await validateRequests([await resigned('ES384', 'prime256v1')], options());
    expect(statusOf(result, 'request-signature')).toMatchObject({ status: 'fail', detail: expect.stringMatching(/ES384 needs a key on P-384/) });
  });

  it('a request object signed with ES384 whose signature is changed fails request-signature', async () => {
    const request = await resigned('ES384', 'secp384r1');
    const [h, p, s] = (request.requestUri.body as string).split('.');
    const signature = base64url.decode(s);
    signature[10] ^= 0x01;
    const result = await validateRequests([{ ...request, requestUri: { ...request.requestUri, body: `${h}.${p}.${base64url.encode(signature)}` } }], options());
    expect(statusOf(result, 'request-signature')).toMatchObject({ status: 'fail', detail: expect.stringMatching(/does not verify/) });
  });

  it('typ application/oauth-authz-req+jwt is not the value OpenID4VP section 5 requires, and fails with its own reason', async () => {
    const result = await validateRequests([await resigned('ES384', 'secp384r1', 'application/oauth-authz-req+jwt')], options());
    expect(statusOf(result, 'request-signature')).toMatchObject({ status: 'fail', detail: expect.stringMatching(/without the application\/ prefix/) });
  });

  it.each(['haip-vp:', 'openid4vp:', 'eu-eaap:'] as const)('an invocation URI with the scheme %s// passes invocation-scheme', async (scheme) => {
    const { captured } = await build();
    const invocationUri = String(captured.invocationUri).replace(/^[a-z0-9+.-]+:/, scheme);
    const result = await validateRequests([{ ...captured, invocationUri }], options());
    expect(result.failures).toEqual([]);
    expect(statusOf(result, 'invocation-scheme')).toMatchObject({ status: 'pass' });
  });

  it('an http request_uri fails request-by-reference, also on a loopback host unless a run on one machine allows it', async () => {
    const { captured } = await build();
    const invocation = new URL(String(captured.invocationUri));
    invocation.searchParams.set('request_uri', 'http://127.0.0.1:8080/oid4vp/request');
    const request = { ...captured, invocationUri: invocation.href };
    expect(statusOf(await validateRequests([request], options()), 'request-by-reference')).toMatchObject({ status: 'fail', detail: expect.stringMatching(/is not an https URL/) });
    expect(statusOf(await validateRequests([request], { ...options(), allowLoopbackHttp: true }), 'request-by-reference')).toMatchObject({ status: 'pass' });
  });

  it('verifyEcdsaJws names an algorithm it does not verify', () => {
    const leaf = fixture.pki.relyingPartyAccess.certificate.der;
    expect(verifyEcdsaJws('PS256', leaf, 'a.b', new Uint8Array(64))).toMatch(/alg PS256 is not one of ES256, ES384, ES512/);
    expect(verifyEcdsaJws('ES256', leaf, 'a.b', new Uint8Array(96))).toMatch(/96 octets, not the 64 of ES256/);
  });
});

// Coverage audit of 2026-12-17, certificate and signature variations (catalogue section 8.6): what each new fault
// leaves as it was, besides the one check of the reference validator it fails.
describe('the certificate path faults of the coverage audit change one property of the path', () => {
  const node = (certificate: { der: Uint8Array }) => new X509Certificate(Buffer.from(certificate.der));
  const formats = [
    ['credential', 'dc+sd-jwt'],
    ['mdoc', 'mso_mdoc'],
  ] as const;

  it.each(formats)('%s.signer-certificate-bitflip: the certificate of the issuer with one bit of its signature changed', async (prefix, format) => {
    const issuer = fixture.pki.entities['PP-A'];
    const own = format === 'mso_mdoc' ? issuer.signers.mdoc : issuer.signers.issuance;
    const signer = await faultySigner(`${prefix}.signer-certificate-bitflip` as FaultId, issuer, format, fixture.pki, new Date());
    const [valid, broken] = [Buffer.from(own.certificate.der), Buffer.from(signer.certificate.der)];
    expect(broken.length).toBe(valid.length);
    expect(broken.subarray(0, -1).equals(valid.subarray(0, -1))).toBe(true);
    expect(broken[broken.length - 1] ^ valid[valid.length - 1]).toBe(1);
    // The key, and so the signature of the credential, are those of the valid one; the anchor's signature is not.
    expect(signer.key).toBe(own.key);
    expect(node(own.certificate).verify(node(issuer.anchors.issuance.certificate).publicKey)).toBe(true);
    expect(node(signer.certificate).verify(node(issuer.anchors.issuance.certificate).publicKey)).toBe(false);
  });

  it.each(formats)('%s.signer-lookalike-ca: issuer name and key identifier are those of the anchor, the signature is not', async (prefix, format) => {
    const issuer = fixture.pki.entities['PP-A'];
    const anchor = issuer.anchors.issuance.certificate;
    const signer = await faultySigner(`${prefix}.signer-lookalike-ca` as FaultId, issuer, format, fixture.pki, new Date());
    expect(signer.chain).toHaveLength(1);
    expect(signer.certificate.issuer.rfc4514).toBe(anchor.subject.rfc4514);
    expect(signer.certificate.authorityKeyIdentifier).toBe(anchor.subjectKeyIdentifier);
    expect(node(signer.certificate).checkIssued(node(anchor))).toBe(true);
    expect(node(signer.certificate).verify(node(anchor).publicKey)).toBe(false);
    const validity = [signer.certificate.notBefore.getTime(), signer.certificate.notAfter.getTime()];
    expect(validity[0]).toBeLessThan(Date.now());
    expect(validity[1]).toBeGreaterThan(Date.now());
  });

  it.each(formats)('%s.two-intermediates validates; chain-wrong-order carries the same kind of path with its CA certificates swapped', async (prefix, format) => {
    const issuer = fixture.pki.entities['PP-I'];
    const anchors = [issuer.anchors.issuance.certificate];
    const ordered = await faultySigner(`${prefix}.two-intermediates` as FaultId, issuer, format, fixture.pki, new Date());
    expect(ordered.chain).toHaveLength(3);
    expect((await validatePath(ordered.chain.map((c) => b64(c.der)), anchors)).ok).toBe(true);
    const swapped = await faultySigner(`${prefix}.chain-wrong-order` as FaultId, issuer, format, fixture.pki, new Date());
    expect(swapped.chain).toHaveLength(3);
    expect(swapped.chain[0]).toBe(swapped.certificate);
    // In the right order the swapped chain is a valid path: the order is its only defect.
    const [leaf, upper, lower] = swapped.chain;
    expect((await validatePath([leaf, lower, upper].map((c) => b64(c.der)), anchors)).ok).toBe(true);
    expect((await validatePath(swapped.chain.map((c) => b64(c.der)), anchors)).ok).toBe(false);
  });

  it.each(formats)('%s.path-length-exceeded: every certificate is validly issued, and only the constraint of CA-PP-I-INT is exceeded', async (prefix, format) => {
    const issuer = fixture.pki.entities['PP-I'];
    const signer = await faultySigner(`${prefix}.path-length-exceeded` as FaultId, issuer, format, fixture.pki, new Date());
    const [leaf, below, intermediate] = signer.chain;
    expect(b64(intermediate.der)).toBe(b64((issuer.intermediate as NonNullable<typeof issuer.intermediate>).certificate.der));
    expect(node(leaf).verify(node(below).publicKey)).toBe(true);
    expect(node(below).verify(node(intermediate).publicKey)).toBe(true);
    expect(below.basicConstraints).toMatchObject({ cA: true });
    expect(below.keyUsage).toContain('keyCertSign');
    expect(intermediate.basicConstraints?.pathLenConstraint).toBe(0);
    // The anchor allows two intermediate CA certificates, so its own constraint holds.
    expect(issuer.anchors.issuance.certificate.basicConstraints?.pathLenConstraint).toBe(2);
    const path = await validatePath(signer.chain.map((c) => b64(c.der)), [issuer.anchors.issuance.certificate]);
    expect(path).toEqual({ ok: false, reason: expect.stringMatching(/CA-PP-I-INT,\S* allows 0 intermediate CA certificate/) });
  });

  it.each(formats)('%s.signer-is-ca and signer-no-digital-signature differ from the issuer\'s certificate in that extension only', async (prefix, format) => {
    const issuer = fixture.pki.entities['PP-A'];
    const own = format === 'mso_mdoc' ? issuer.signers.mdoc : issuer.signers.issuance;
    const ca = await faultySigner(`${prefix}.signer-is-ca` as FaultId, issuer, format, fixture.pki, new Date());
    expect(ca.certificate.basicConstraints).toMatchObject({ cA: true });
    expect(ca.certificate.keyUsage).toEqual(expect.arrayContaining(['digitalSignature', 'keyCertSign']));
    const noSignature = await faultySigner(`${prefix}.signer-no-digital-signature` as FaultId, issuer, format, fixture.pki, new Date());
    expect(noSignature.certificate.keyUsage).toEqual(['keyAgreement']);
    expect(noSignature.certificate.basicConstraints?.cA ?? false).toBe(false);
    for (const signer of [ca, noSignature]) {
      expect(node(signer.certificate).verify(node(issuer.anchors.issuance.certificate).publicKey)).toBe(true);
      expect(signer.certificate.extendedKeyUsage ?? []).toEqual(own.certificate.extendedKeyUsage ?? []);
    }
  });

  it.each(formats)('%s.anchor-in-chain: the valid chain followed by the anchor passes every check', async (prefix, format) => {
    const result = await fixture.validate(actionWith(`${prefix}.anchor-in-chain` as FaultId));
    expect(result.failures).toEqual([]);
    const issuer = fixture.pki.entities['PP-A'];
    const own = format === 'mso_mdoc' ? issuer.signers.mdoc : issuer.signers.issuance;
    expect(result.forged.signer.chain.map((c) => b64(c.der))).toEqual([...own.chain.map((c) => b64(c.der)), b64(issuer.anchors.issuance.certificate.der)]);
    expect(result.credential?.checks.find((c) => c.check === 'issuer-trust')?.detail).toMatch(/carries a copy of the trust anchor/);
  });

  it('mdoc.self-signed is a document signer certificate in every respect but its issuer', async () => {
    const issuer = fixture.pki.entities['PP-A'];
    const signer = await faultySigner('mdoc.self-signed', issuer, 'mso_mdoc', fixture.pki, new Date());
    expect(signer.chain).toHaveLength(1);
    expect(signer.certificate.extendedKeyUsage).toContain('1.0.18013.5.1.2');
    expect(signer.certificate.keyUsage).toEqual(['digitalSignature']);
    expect(signer.certificate.issuer.rfc4514).toBe(signer.certificate.subject.rfc4514);
    expect(signer.certificate.notBefore.getTime()).toBeLessThan(mdocValidity(new Date()).signed.getTime());
  });
});

describe('the signature faults of the coverage audit keep the certificate chain and the signed content', () => {
  const jws = (compact: string) => {
    const [h, p, s] = compact.split('.');
    return { header: base64url.decodeJson<Record<string, unknown>>(h), input: `${h}.${p}`, signature: base64url.decode(s ?? ''), segments: compact.split('.') };
  };
  const issuerJwt = (forged: ForgedCredential) => (forged.credential as string).split('~')[0];
  const validChain = () => fixture.pki.entities['PP-A'].signers.issuance.chain.map((c) => b64(c.der));
  const statusUri = (forged: ForgedCredential) => forged.statusList?.uri as string;

  it.each(['credential.other-key', 'credential.other-key-jwk', 'credential.other-key-kid', 'credential.other-key-jku', 'credential.other-key-x5u'] as const)(
    '%s: the valid chain in x5c, a valid ES256 signature by another key',
    async (fault) => {
      const { forged } = await fixture.validate(actionWith(fault));
      const { header, input, signature } = jws(issuerJwt(forged));
      expect(header.alg).toBe('ES256');
      expect(header.x5c).toEqual(validChain());
      const leaf = new X509Certificate(Buffer.from((header.x5c as string[])[0], 'base64')).publicKey;
      expect(signature).toHaveLength(64);
      expect(verify('sha256', Buffer.from(input), { key: leaf, dsaEncoding: 'ieee-p1363' }, signature)).toBe(false);
      const offered = Object.keys(header).filter((name) => ['jwk', 'kid', 'jku', 'x5u'].includes(name));
      const expected = { 'credential.other-key': [], 'credential.other-key-jwk': ['jwk'], 'credential.other-key-kid': ['kid'], 'credential.other-key-jku': ['jku'], 'credential.other-key-x5u': ['x5u'] }[fault];
      expect(offered).toEqual(expected);
      if (header.jwk) expect(verify('sha256', Buffer.from(input), { key: createPublicKey({ key: header.jwk as never, format: 'jwk' }), dsaEncoding: 'ieee-p1363' }, signature)).toBe(true);
      // A key reference names the status list URI of the credential followed by `/key`, which the Test Status Provider logs.
      for (const name of ['kid', 'jku', 'x5u']) if (header[name]) expect(header[name]).toBe(`${statusUri(forged)}/key`);
    },
  );

  it('the faults of the JWS form keep the valid signature, or leave nothing else changed', async () => {
    const valid = jws(issuerJwt((await fixture.validate(presentation({ query: 'default_query_pid', credential: pid.sdJwtVc() }))).forged));
    const leafOf = (header: Record<string, unknown>) => new X509Certificate(Buffer.from((header.x5c as string[])[0], 'base64')).publicKey;
    const forgedOf = async (fault: FaultId) => issuerJwt((await fixture.validate(actionWith(fault))).forged);
    const empty = await forgedOf('credential.signature-empty');
    expect(empty.endsWith('.')).toBe(true);
    expect(jws(empty).header).toMatchObject({ alg: 'ES256', typ: 'dc+sd-jwt' });
    expect(jws(empty).header.x5c).toEqual(valid.header.x5c);
    const padded = await forgedOf('credential.signature-padded');
    expect(padded.endsWith('==')).toBe(true);
    const unpadded = jws(padded.slice(0, -2));
    expect(verify('sha256', Buffer.from(unpadded.input), { key: leafOf(unpadded.header), dsaEncoding: 'ieee-p1363' }, unpadded.signature)).toBe(true);
    expect((await forgedOf('credential.jws-two-segments')).split('.')).toHaveLength(2);
    const four = (await forgedOf('credential.jws-four-segments')).split('.');
    expect(four).toHaveLength(4);
    const three = jws(four.slice(0, 3).join('.'));
    expect(verify('sha256', Buffer.from(three.input), { key: leafOf(three.header), dsaEncoding: 'ieee-p1363' }, three.signature)).toBe(true);
    const noAlg = jws(await forgedOf('credential.alg-missing'));
    expect(Object.keys(noAlg.header).sort()).toEqual(['typ', 'x5c']);
    expect(verify('sha256', Buffer.from(noAlg.input), { key: leafOf(noAlg.header), dsaEncoding: 'ieee-p1363' }, noAlg.signature)).toBe(true);
    const es384 = jws(await forgedOf('credential.alg-es384-p256'));
    expect(es384.header.alg).toBe('ES384');
    expect(es384.signature).toHaveLength(64);
    expect(verify('sha384', Buffer.from(es384.input), { key: leafOf(es384.header), dsaEncoding: 'ieee-p1363' }, es384.signature)).toBe(true);
  });

  it('the duplicate members come last and are the wrong ones, under a valid signature', async () => {
    for (const [fault, segment, pattern] of [
      ['credential.duplicate-alg', 0, /"alg":"ES256".*"alg":"none"\}$/],
      ['credential.duplicate-vct', 1, /"vct":"urn:eudi:pid:1".*"vct":"urn:eudi:other:1"\}$/],
    ] as const) {
      const compact = issuerJwt((await fixture.validate(actionWith(fault))).forged);
      const text = Buffer.from(compact.split('.')[segment], 'base64url').toString('utf8');
      expect(text).toMatch(pattern);
      const key = fixture.pki.entities['PP-A'].signers.issuance.certificate;
      const { input, signature } = jws(compact);
      expect(verify('sha256', Buffer.from(input), { key: new X509Certificate(Buffer.from(key.der)).publicKey, dsaEncoding: 'ieee-p1363' }, signature)).toBe(true);
    }
  });

  it('the cnf faults keep the public key of the Conformance Wallet where they carry one', async () => {
    const cnfOf = async (fault: FaultId) => {
      const { forged } = await fixture.validate(actionWith(fault));
      return { cnf: decodeJws(issuerJwt(forged)).payload.cnf as { jwk?: Record<string, unknown>; jku?: string; kid?: string }, forged };
    };
    const holder = fixture.holder.publicJwk;
    const withKey = { kty: holder.kty, crv: holder.crv, x: holder.x, y: holder.y };
    expect((await cnfOf('credential.cnf-no-jwk')).cnf).toEqual({ kid: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/) });
    const withD = (await cnfOf('credential.cnf-jwk-private')).cnf;
    expect(withD.jwk).toMatchObject(withKey);
    expect(Object.keys(withD.jwk ?? {}).sort()).toEqual(['crv', 'd', 'kty', 'x', 'y']);
    expect(withD.jwk?.d).not.toBe(fixture.holder.privateJwk.d);
    const offCurve = (await cnfOf('credential.cnf-jwk-off-curve')).cnf;
    expect(offCurve.jwk).toMatchObject({ kty: 'EC', crv: 'P-256' });
    expect(offCurve.jwk?.x).not.toBe(holder.x);
    const x5u = await cnfOf('credential.cnf-jwk-x5u');
    expect(x5u.cnf.jwk).toEqual({ ...withKey, x5u: `${statusUri(x5u.forged)}/key` });
    const jku = await cnfOf('credential.cnf-jku');
    expect(jku.cnf).toEqual({ jwk: withKey, jku: `${statusUri(jku.forged)}/key`, kid: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/) });
  });

  const issuerAuthOf = (forged: ForgedCredential) => {
    const issuerAuth = readCose(decodeCbor<CborMap>(forged.credential as Uint8Array).get('issuerAuth'));
    const chain = x5chainOf(issuerAuth.unprotectedHeader.get(COSE.x5chain));
    return { issuerAuth, chain, data: sigStructure(issuerAuth.protectedBytes, issuerAuth.payload as Uint8Array) };
  };
  const documentSigner = () => fixture.pki.entities['PP-A'].signers.mdoc.certificate;
  const dsKey = () => new X509Certificate(Buffer.from(documentSigner().der)).publicKey;

  it('mdoc.other-key and mdoc.no-x5chain: the certificate or the signature of the valid mdoc', async () => {
    const other = issuerAuthOf((await fixture.validate(actionWith('mdoc.other-key'))).forged);
    expect(other.chain?.map(b64)).toEqual([b64(documentSigner().der)]);
    expect(other.issuerAuth.protectedHeader.get(COSE.alg)).toBe(-7);
    expect(other.issuerAuth.signature).toHaveLength(64);
    expect(verify('sha256', other.data, { key: dsKey(), dsaEncoding: 'ieee-p1363' }, other.issuerAuth.signature)).toBe(false);
    const none = issuerAuthOf((await fixture.validate(actionWith('mdoc.no-x5chain'))).forged);
    expect(none.chain).toBeUndefined();
    expect(verify('sha256', none.data, { key: dsKey(), dsaEncoding: 'ieee-p1363' }, none.issuerAuth.signature)).toBe(true);
  });

  it('mdoc.issuer-auth-mac0-public-key: an HMAC over the MAC_structure, keyed with the SubjectPublicKeyInfo of the document signer', async () => {
    const { issuerAuth, chain } = issuerAuthOf((await fixture.validate(actionWith('mdoc.issuer-auth-mac0-public-key'))).forged);
    expect(issuerAuth.tag).toBeUndefined();
    expect(issuerAuth.protectedHeader.get(COSE.alg)).toBe(5);
    expect(chain?.map(b64)).toEqual([b64(documentSigner().der)]);
    const key = dsKey().export({ type: 'spki', format: 'der' });
    const expected = createHmac('sha256', key).update(macStructure(issuerAuth.protectedBytes, issuerAuth.payload as Uint8Array)).digest();
    expect(Buffer.from(issuerAuth.signature).equals(expected)).toBe(true);
  });

  it.each(['mdoc.issuer-auth-no-alg', 'mdoc.issuer-auth-alg-unprotected', 'mdoc.issuer-auth-esp256'] as const)('%s: a valid ES256 signature by the document signer over the changed protected header', async (fault) => {
    const { issuerAuth, data } = issuerAuthOf((await fixture.validate(actionWith(fault))).forged);
    expect(issuerAuth.protectedHeader.get(COSE.alg)).toBe(fault === 'mdoc.issuer-auth-esp256' ? -9 : undefined);
    expect(issuerAuth.unprotectedHeader.get(COSE.alg)).toBe(fault === 'mdoc.issuer-auth-alg-unprotected' ? -7 : undefined);
    if (fault !== 'mdoc.issuer-auth-esp256') expect(issuerAuth.protectedBytes).toHaveLength(0);
    expect(verify('sha256', data, { key: dsKey(), dsaEncoding: 'ieee-p1363' }, issuerAuth.signature)).toBe(true);
  });

  it.each([
    ['credential.sd-alg-sha384', 'sha-384', 64],
    ['credential.sd-alg-sha512', 'sha-512', 86],
  ] as const)('%s: digests and sd_hash follow _sd_alg, and every check passes', async (fault, alg, length) => {
    const result = await fixture.validate(actionWith(fault));
    expect(result.failures).toEqual([]);
    const payload = decodeJws(issuerJwt(result.forged)).payload as { _sd_alg: string; _sd: string[] };
    expect(payload._sd_alg).toBe(alg);
    for (const digest of payload._sd) expect(digest).toHaveLength(length);
    const kbJwt = result.presentation.slice(result.presentation.lastIndexOf('~') + 1);
    expect(String(decodeJws(kbJwt).payload.sd_hash)).toHaveLength(length);
  });

  it.each([
    ['credential.sd-alg-sha1', 'sha-1', 'sha1'],
    ['credential.sd-alg-md5', 'md5', 'md5'],
  ] as const)('%s: digests and sd_hash follow _sd_alg, so the hash algorithm is the only defect', async (fault, alg, hash) => {
    const result = await fixture.validate(actionWith(fault));
    expect(result.failures).toEqual(['disclosures']);
    expect(decodeJws(issuerJwt(result.forged)).payload._sd_alg).toBe(alg);
    const at = result.presentation.lastIndexOf('~') + 1;
    expect(decodeJws(result.presentation.slice(at)).payload.sd_hash).toBe(base64url.encode(createHash(hash).update(result.presentation.slice(0, at)).digest()));
  });

  it.each(['mdoc.digest-sha384', 'mdoc.digest-sha512', 'mdoc.issuer-auth-esp256', 'presentation.device-signature-esp256'] as const)('%s passes every check', async (fault) => {
    const result = await fixture.validate(
      faultInfo(fault).point === 'presentation'
        ? presentation({ query: 'default_query_pid_mdoc', credential: pid.mdoc(), response: { faults: [fault] } })
        : actionWith(fault),
    );
    expect(result.failures).toEqual([]);
  });

  it('a Relying Party that accepts only SHA-256 and ES256 refuses the approved alternatives it does not declare', async () => {
    // The options a Relying Party without ICS RP.P.15 and RP.P.16 sets: each alternative then fails its own check.
    const { processDisclosures } = await import('../src/disclosures');
    const sdJwt = (await fixture.validate(actionWith('credential.sd-alg-sha384'))).forged.credential as string;
    const [jwt, ...disclosures] = sdJwt.split('~');
    expect(() => processDisclosures(decodeJws(jwt).payload, disclosures.filter(Boolean))).toThrow(/_sd_alg sha-384 is not supported/);
    const { checkValueDigests, verifyIssuerAuth, readIssuerSigned } = await import('../src/mdoc');
    const digests = readIssuerSigned(decodeCbor((await fixture.validate(actionWith('mdoc.digest-sha384'))).forged.credential as Uint8Array));
    expect(() => checkValueDigests(digests.issuerSigned, digests.mso, { rejectDuplicates: true })).toThrow(/digestAlgorithm SHA-384 is not supported/);
    const esp256 = readIssuerSigned(decodeCbor((await fixture.validate(actionWith('mdoc.issuer-auth-esp256'))).forged.credential as Uint8Array));
    await expect(verifyIssuerAuth(esp256.issuerAuth, esp256.x5chain)).rejects.toThrow(/IssuerAuth alg -9 is not supported/);
  });

  it.each(['status-list.other-key', 'status-list.other-key-jwk', 'status-list.other-key-jku'] as const)('%s: the valid chain in x5c, a valid ES256 signature by another key', async (fault) => {
    const { forged } = await fixture.validate(actionWith(fault));
    const served = jws(forged.statusList?.served.body as string);
    const valid = jws(forged.statusList?.validToken as string);
    expect(served.header.x5c).toEqual(valid.header.x5c);
    expect(served.input.split('.')[1]).toBe(valid.input.split('.')[1]);
    const leaf = new X509Certificate(Buffer.from((served.header.x5c as string[])[0], 'base64')).publicKey;
    expect(verify('sha256', Buffer.from(served.input), { key: leaf, dsaEncoding: 'ieee-p1363' }, served.signature)).toBe(false);
    if (fault === 'status-list.other-key-jwk') expect(verify('sha256', Buffer.from(served.input), { key: createPublicKey({ key: served.header.jwk as never, format: 'jwk' }), dsaEncoding: 'ieee-p1363' }, served.signature)).toBe(true);
    if (fault === 'status-list.other-key-jku') expect(served.header.jku).toBe(`${statusUri(forged)}/key`);
  });

  it.each(['status-list.anchor-in-chain', 'status-list-cwt.anchor-in-chain'] as const)('%s passes every check', async (fault) => {
    expect((await fixture.validate(actionWith(fault))).failures).toEqual([]);
  });
});
