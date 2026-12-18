// Signing certificates with one deliberate defect, for the certificate path faults of IssuerIntegrity: the credential
// is issued with such a signer instead of the entity's own, so the chain it carries is the only difference.
import { constants, generateKeyPairSync, type KeyObject, sign as nodeSign } from 'node:crypto';
import { boundaryMarginSeconds, type CredentialFormat, type FaultId } from '@eudi-pcaf/core';
import type { X509Extension } from '@owf/x509';
import {
  type CertificateVariation,
  type CertifiedKey,
  createCertificateForKey,
  createDocumentSigner,
  createEndEntity,
  createIntermediateCa,
  createSelfSignedCa,
  createSelfSignedDocumentSigner,
  createSelfSignedSigner,
  documentSignerValidity,
  type TestEntity,
  type TestPki,
  withBrokenSignature,
} from './pki';
import type { Certificate } from '@owf/x509';

const HOUR_MS = 60 * 60 * 1000;
const DAY_MS = 24 * HOUR_MS;
const YEAR_MS = 365 * DAY_MS;

/** The private extension the critical-extension faults add, with an empty value (DER NULL). */
export const PRIVATE_CRITICAL_EXTENSION: X509Extension = { oid: '1.3.6.1.4.1.55555.1.1', critical: true, value: new Uint8Array([0x05, 0x00]) };

/** The fault name without its format prefix: `signer-expired` for `credential.signer-expired` and `mdoc.signer-expired`. */
const nameOf = (fault: FaultId) => fault.replace(/^(credential|mdoc)\./, '');

/** The faults whose credential is issued with another signing certificate. */
export const SIGNER_FAULTS = new Set([
  'embedded-root',
  'self-signed',
  'signer-expired',
  'signer-not-yet-valid',
  'intermediate-expired',
  'intermediate-missing',
  'issuer-not-ca',
  'critical-extension',
  'ds-no-eku',
  'signed-before-ds-validity',
  'signer-names-other-issuer',
  'signer-names-other-host',
  'signer-uri-beats-host',
  // Coverage audit of 2026-12-17 (catalogue section 8.6).
  'signer-certificate-bitflip',
  'signer-lookalike-ca',
  'two-intermediates',
  'chain-wrong-order',
  'path-length-exceeded',
  'intermediate-no-key-cert-sign',
  'intermediate-not-yet-valid',
  'signer-is-ca',
  'signer-no-digital-signature',
  'anchor-in-chain',
  // Validity periods that end or start just outside, or inside, the clock tolerance (catalogue section 8.7).
  'signer-expired-just',
  'signer-not-yet-valid-just',
  'signer-expired-within-skew',
  'signer-not-yet-valid-within-skew',
  'intermediate-expired-just',
  'intermediate-not-yet-valid-just',
  // Follow-up of the coverage audit (catalogue section 8.11): the signature on the intermediate CA certificate, and a
  // signing certificate that differs from the valid one in `cA` only.
  'intermediate-certificate-bitflip',
  'intermediate-lookalike-ca',
  'signer-ca-flag',
]);

/** The issuer another issuer's signing certificate names in the faults of SD-JWT VC section 2.5 (issue 10). */
export const OTHER_ISSUER_URI = 'https://other-issuer.rp-test';

export const isSignerFault = (fault: FaultId | undefined) => Boolean(fault && SIGNER_FAULTS.has(nameOf(fault)));

/**
 * The signing certificate of a signer fault: an SD-JWT VC signer, or an mdoc document signer in the profile of
 * ISO/IEC 18013-5 Annex B, that differs from the issuer's own in the one property the fault names.
 */
export async function faultySigner(fault: FaultId, issuer: TestEntity, format: CredentialFormat, pki: TestPki, now: Date, skewSeconds = 0): Promise<CertifiedKey> {
  const mdoc = format === 'mso_mdoc';
  // The faults at the boundary of the clock tolerance `T_skew`: just outside it (`T_skew` plus the boundary margin of
  // `boundaryMarginSeconds`), or inside it (half of `T_skew`), milliseconds.
  const justOutsideMs = (skewSeconds + boundaryMarginSeconds(skewSeconds)) * 1000;
  const withinSkewMs = Math.floor(skewSeconds / 2) * 1000;
  const id = issuer.spec.id;
  // The default validity starts before the `signed` time of the MSOs the harness issues (two days in the past, see
  // `mdocValidity`), so a faulted document signer is rejected for its own defect and not for the MSO signed date.
  // An SD-JWT VC signer names the issuer as the issuer's own certificate does (its host and its `iss` as subject
  // alternative names), so a Relying Party that requires the certificate to name `iss` (SD-JWT VC section 2.5, ICS
  // RP.P.13) finds no second defect in it.
  const names = { dnsNames: [issuer.spec.host], uris: [issuer.issuerUri] };
  const leafUnder = (
    ca: CertifiedKey,
    name: string,
    validity = { notBefore: new Date(now.getTime() - 10 * DAY_MS), notAfter: new Date(now.getTime() + YEAR_MS) },
    extensions?: X509Extension[],
    variation: CertificateVariation = {},
  ) =>
    mdoc
      ? // The CRL of a CA the fault creates is served like those of the test PKI, so a Relying Party that checks the CRLs
        // of the certificate path can fetch the one the document signer names, and refuses the mdoc for the defect of
        // the fault, not for a CRL it cannot reach.
        (pki.serveCrl?.(ca) ?? Promise.resolve()).then(() =>
          createDocumentSigner(ca, id, `${id} ${name} document signer`, validity, issuer.issuerUri, { extensions, ...variation }),
        )
      : createEndEntity(ca, id, `${id} ${name} signer`, { ...validity, ...names, extensions, ...variation });
  /** The issuer's own signing certificate of the format, with its chain. */
  const own = () => (mdoc ? issuer.signers.mdoc : issuer.signers.issuance);
  /** Validity of a CA certificate the faults create under an anchor or under another CA. */
  const caValidity = { notBefore: new Date(now.getTime() - 30 * DAY_MS), notAfter: new Date(now.getTime() + YEAR_MS) };
  /** `CA-PP-I-INT2` under the anchor of `PP-I`, which allows one CA below it, and `CA-PP-I-SUB` under it. */
  const twoIntermediates = async () => {
    intermediateOf();
    const upper = await createIntermediateCa(issuer.anchors.issuance, id, `CA-${id}-INT2`, caValidity, { pathLenConstraint: 1 });
    const lower = await createIntermediateCa(upper, id, `CA-${id}-SUB`, caValidity);
    return { upper, lower, signer: await leafUnder(lower, 'under two intermediate CAs') };
  };
  const intermediateOf = () => {
    if (!issuer.intermediate) throw new Error(`fault ${fault} needs an issuer with an intermediate CA (PP-I), not ${id}`);
    return issuer.intermediate;
  };
  switch (nameOf(fault)) {
    case 'embedded-root': {
      // A signing certificate for this issuer under the root of `CA-X`, which the chain carries: the subject, the
      // names and, for an mdoc, the document signer profile are those of the issuer's own certificate, so the root it
      // chains to is the only difference.
      const caX = pki.entities['CA-X'];
      const signer = await leafUnder(caX.anchors.issuance, 'under the root of CA-X');
      return { ...signer, chain: [signer.certificate, caX.anchors.issuance.certificate] };
    }
    case 'self-signed':
      // For an mdoc the certificate keeps the profile of a document signer, so that it has no issuer is the only defect.
      return mdoc
        ? createSelfSignedDocumentSigner(id, `${id} self-signed document signer`, now, issuer.issuerUri)
        : createSelfSignedSigner(id, `${id} self-signed signer`, now, names);
    case 'signer-certificate-bitflip': {
      // The issuer's own certificate and key: the credential is signed as the valid one is, and only the signature of
      // the anchor on the certificate does not verify.
      const signer = own();
      const broken = withBrokenSignature(signer.certificate);
      return { ...signer, certificate: broken, chain: [broken, ...signer.chain.slice(1)] };
    }
    case 'signer-lookalike-ca': {
      // A CA with the subject name of the anchor and another key signs the certificate, which names the anchor itself
      // as its issuer (issuer name and authority key identifier): the chain to the anchor builds, and only the
      // signature on the certificate tells that the anchor did not issue it.
      const anchor = issuer.anchors.issuance;
      const lookalike = await createSelfSignedCa(id, `CA-${id}`, caValidity, { uri: issuer.issuerUri });
      return leafUnder(anchor, 'under a look-alike CA', undefined, undefined, { signedBy: lookalike.key.privateKey });
    }
    case 'two-intermediates':
      return (await twoIntermediates()).signer;
    case 'chain-wrong-order': {
      const { upper, lower, signer } = await twoIntermediates();
      return { ...signer, chain: [signer.certificate, upper.certificate, lower.certificate] };
    }
    case 'path-length-exceeded': {
      // A CA certificate under `CA-PP-I-INT`, whose path length constraint is 0. The anchor allows two intermediate CA
      // certificates, so the constraint of `CA-PP-I-INT` is the only one the path exceeds.
      const below = await createIntermediateCa(intermediateOf(), id, `CA-${id}-INT below its path length`, caValidity);
      return leafUnder(below, 'beyond the path length');
    }
    case 'intermediate-no-key-cert-sign': {
      intermediateOf();
      const noCertSign = await createIntermediateCa(issuer.anchors.issuance, id, `CA-${id}-INT without keyCertSign`, caValidity, { keyUsage: ['crlSign'] });
      return leafUnder(noCertSign, 'under a CA without keyCertSign');
    }
    case 'intermediate-not-yet-valid': {
      intermediateOf();
      const future = await createIntermediateCa(issuer.anchors.issuance, id, `CA-${id}-INT future`, {
        notBefore: new Date(now.getTime() + DAY_MS),
        notAfter: new Date(now.getTime() + 2 * YEAR_MS),
      });
      return leafUnder(future, 'under a future intermediate');
    }
    case 'signer-is-ca':
      return leafUnder(issuer.anchors.issuance, 'CA', undefined, undefined, {
        basicConstraints: { cA: true, pathLenConstraint: 0 },
        keyUsage: ['digitalSignature', 'keyCertSign', 'crlSign'],
      });
    case 'signer-ca-flag':
      // `cA` true and nothing else: the key usage stays `digitalSignature` only, as in the valid signing certificate.
      return leafUnder(issuer.anchors.issuance, 'with cA', undefined, undefined, { basicConstraints: { cA: true } });
    case 'signer-no-digital-signature':
      return leafUnder(issuer.anchors.issuance, 'key agreement', undefined, undefined, { keyUsage: ['keyAgreement'] });
    case 'intermediate-certificate-bitflip': {
      // The issuer's own signing certificate and key, and the certificate of `CA-PP-I-INT` with a corrupted signature:
      // the signature of the intermediate CA on the signing certificate still verifies, that of the anchor on the
      // intermediate CA certificate does not.
      const signer = own();
      const broken = withBrokenSignature(intermediateOf().certificate);
      return { ...signer, chain: [signer.certificate, broken, ...signer.chain.slice(2)] };
    }
    case 'intermediate-lookalike-ca': {
      // An intermediate CA certificate that names the anchor as its issuer (name and authority key identifier) and is
      // signed by another CA with the subject name of the anchor; the signing certificate under it is valid.
      intermediateOf();
      const anchor = issuer.anchors.issuance;
      const lookalike = await createSelfSignedCa(id, `CA-${id}`, caValidity, { uri: issuer.issuerUri, pathLenConstraint: 2 });
      const forged = await createIntermediateCa(anchor, id, `CA-${id}-INT under a look-alike CA`, caValidity, { signedBy: lookalike.key.privateKey });
      return leafUnder(forged, 'under an intermediate CA of a look-alike CA');
    }
    case 'anchor-in-chain': {
      const signer = own();
      return { ...signer, chain: [...signer.chain, issuer.anchors.issuance.certificate] };
    }
    case 'signer-expired':
      return leafUnder(issuer.anchors.issuance, 'expired', { notBefore: new Date(now.getTime() - YEAR_MS), notAfter: new Date(now.getTime() - HOUR_MS) });
    case 'signer-not-yet-valid':
      return leafUnder(issuer.anchors.issuance, 'future', { notBefore: new Date(now.getTime() + DAY_MS), notAfter: new Date(now.getTime() + YEAR_MS) });
    // The validity period ends or starts just outside the clock tolerance, or inside it. A period that has ended
    // still holds the `signed` time of the MSOs the harness issues (two days ago, or one hour ago for the short-lived
    // PID). One that has not started cannot hold it, so `mdoc.signer-not-yet-valid-*` does not exist: such an MSO
    // would also be signed outside the validity period of its certificate, whatever tolerance the Relying Party applies.
    case 'signer-expired-just':
      return leafUnder(issuer.anchors.issuance, 'expired beyond the tolerance', { notBefore: new Date(now.getTime() - YEAR_MS), notAfter: new Date(now.getTime() - justOutsideMs) });
    case 'signer-expired-within-skew':
      return leafUnder(issuer.anchors.issuance, 'expired within the tolerance', { notBefore: new Date(now.getTime() - YEAR_MS), notAfter: new Date(now.getTime() - withinSkewMs) });
    case 'signer-not-yet-valid-just':
    case 'signer-not-yet-valid-within-skew': {
      if (mdoc) throw new Error(`fault ${fault} applies to SD-JWT VC: an MSO cannot be signed within a validity period that has not started`);
      const startsIn = nameOf(fault) === 'signer-not-yet-valid-just' ? justOutsideMs : withinSkewMs;
      return leafUnder(issuer.anchors.issuance, `valid ${nameOf(fault) === 'signer-not-yet-valid-just' ? 'beyond' : 'within'} the tolerance`, {
        notBefore: new Date(now.getTime() + startsIn),
        notAfter: new Date(now.getTime() + YEAR_MS),
      });
    }
    case 'intermediate-expired-just': {
      intermediateOf();
      const expired = await createIntermediateCa(issuer.anchors.issuance, id, `CA-${id}-INT expired beyond the tolerance`, {
        notBefore: new Date(now.getTime() - 2 * YEAR_MS),
        notAfter: new Date(now.getTime() - justOutsideMs),
      });
      // The signing certificate has the validity period of the valid one, which began while the CA certificate was valid.
      return leafUnder(expired, 'under an intermediate expired beyond the tolerance');
    }
    case 'intermediate-not-yet-valid-just': {
      intermediateOf();
      const future = await createIntermediateCa(issuer.anchors.issuance, id, `CA-${id}-INT valid beyond the tolerance`, {
        notBefore: new Date(now.getTime() + justOutsideMs),
        notAfter: new Date(now.getTime() + 2 * YEAR_MS),
      });
      return leafUnder(future, 'under an intermediate valid beyond the tolerance');
    }
    case 'intermediate-expired': {
      intermediateOf();
      const expired = await createIntermediateCa(issuer.anchors.issuance, id, `CA-${id}-INT expired`, {
        notBefore: new Date(now.getTime() - 2 * YEAR_MS),
        notAfter: new Date(now.getTime() - DAY_MS),
      });
      return leafUnder(expired, 'under an expired intermediate');
    }
    case 'intermediate-missing': {
      intermediateOf();
      const signer = mdoc ? issuer.signers.mdoc : issuer.signers.issuance;
      return { ...signer, chain: [signer.certificate] };
    }
    case 'issuer-not-ca': {
      intermediateOf();
      const notCa = await createIntermediateCa(
        issuer.anchors.issuance,
        id,
        `${id} certificate without cA`,
        { notBefore: new Date(now.getTime() - 30 * DAY_MS), notAfter: new Date(now.getTime() + YEAR_MS) },
        { cA: false },
      );
      return leafUnder(notCa, 'under a certificate without cA');
    }
    case 'signer-names-other-issuer':
    case 'signer-names-other-host':
    case 'signer-uri-beats-host': {
      // Another issuer's certificate under the same anchor (SD-JWT VC section 2.5: the issuer is the subject of the
      // end-entity certificate). It names another URI, only another host, or another URI and the host of `iss`.
      if (mdoc) throw new Error(`fault ${fault} applies to SD-JWT VC`);
      const otherHost = new URL(OTHER_ISSUER_URI).host;
      const names = {
        'signer-names-other-issuer': { uris: [OTHER_ISSUER_URI] },
        'signer-names-other-host': { dnsNames: [otherHost] },
        'signer-uri-beats-host': { uris: [OTHER_ISSUER_URI], dnsNames: [new URL(issuer.issuerUri).host] },
      }[nameOf(fault) as 'signer-names-other-issuer' | 'signer-names-other-host' | 'signer-uri-beats-host'];
      return createEndEntity(issuer.anchors.issuance, id, `${id} signer of another issuer`, {
        notBefore: new Date(now.getTime() - 10 * DAY_MS),
        notAfter: new Date(now.getTime() + YEAR_MS),
        ...names,
      });
    }
    case 'critical-extension':
      return leafUnder(issuer.anchors.issuance, 'critical extension', undefined, [PRIVATE_CRITICAL_EXTENSION]);
    case 'ds-no-eku':
      return createEndEntity(issuer.anchors.issuance, id, `${id} signer without document signer EKU`, documentSignerValidity(now));
    case 'signed-before-ds-validity':
      // The MSOs the harness issues were signed two days ago (`mdocValidity`). This document signer certificate became
      // valid one day ago: it is valid now, and so is the MSO (`signed` and `validFrom` two days ago, `validUntil` in
      // 28 days), but the MSO was signed a day before the validity period of the certificate began. The other
      // direction cannot be isolated: an MSO signed after `notAfter` either lies in the future or has a certificate
      // that has expired by now, and each is a reason of its own to reject it.
      return createDocumentSigner(
        issuer.anchors.issuance,
        id,
        `${id} recent document signer`,
        { notBefore: new Date(now.getTime() - DAY_MS), notAfter: new Date(now.getTime() + YEAR_MS) },
        issuer.issuerUri,
      );
    default:
      throw new Error(`fault ${fault} does not change the signer`);
  }
}

/** A key the test PKI does not generate with WebCrypto, with the certificate and the JOSE / COSE algorithm it signs with. */
export interface ForeignSigner {
  certificate: Certificate;
  privateKey: KeyObject;
  /** JOSE `alg` claimed in the header. */
  jwsAlg: string;
  /** COSE algorithm claimed in the protected header. */
  coseAlg: number;
  sign: (data: Uint8Array | string) => Uint8Array;
}

/**
 * The signer of a key fault, certified under the issuer's issuance anchor: secp256k1 with `ES256K`, P-192 with the
 * `ES256` of the valid credential (JOSE `ES256`, COSE -7), so the curve of the key is the only difference, or RSA with
 * 1024 bits and `PS256` (RSASSA-PSS with SHA-256, MGF1 with SHA-256 and a salt of 32 octets; COSE -37). An RSA key
 * cannot sign under an ECDSA algorithm, so that fault changes the algorithm with the key; RSASSA-PSS is the RSA
 * signature scheme among the agreed cryptographic mechanisms, so for a Relying Party that accepts it the size of the
 * modulus is the only defect.
 */
export async function foreignSigner(kind: 'secp256k1' | 'p192' | 'rsa1024', issuer: TestEntity, format: CredentialFormat, now: Date): Promise<ForeignSigner> {
  const { publicKey, privateKey } =
    kind === 'rsa1024'
      ? generateKeyPairSync('rsa', { modulusLength: 1024 })
      : generateKeyPairSync('ec', { namedCurve: kind === 'p192' ? 'prime192v1' : 'secp256k1' });
  const id = issuer.spec.id;
  const certificate = await createCertificateForKey(
    issuer.anchors.issuance,
    id,
    `${id} ${kind} signer`,
    new Uint8Array(publicKey.export({ type: 'spki', format: 'der' })),
    // Valid from before the `signed` time of the MSOs the harness issues (two days in the past).
    { notBefore: new Date(now.getTime() - 10 * DAY_MS), notAfter: new Date(now.getTime() + YEAR_MS) },
    // An SD-JWT VC signer names the issuer, as the issuer's own does, so the key is the only difference.
    format === 'mso_mdoc' ? { documentSigner: true } : { dnsNames: [issuer.spec.host], uris: [issuer.issuerUri] },
  );
  const rsa = kind === 'rsa1024';
  return {
    certificate,
    privateKey,
    jwsAlg: rsa ? 'PS256' : kind === 'secp256k1' ? 'ES256K' : 'ES256',
    coseAlg: rsa ? -37 : kind === 'secp256k1' ? -47 : -7,
    sign: (data) =>
      new Uint8Array(
        nodeSign(
          'sha256',
          typeof data === 'string' ? Buffer.from(data) : data,
          rsa ? { key: privateKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 } : { key: privateKey, dsaEncoding: 'ieee-p1363' },
        ),
      ),
  };
}
