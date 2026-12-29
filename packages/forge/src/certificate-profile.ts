// The fields the ETSI certificate profiles ask of the end-entity certificates of the test PKI, beside those of the
// signer itself (pki.ts, registrar.ts): ETSI TS 119 412-6 for the certificates that sign PIDs (clause 4), wallet and key
// attestations (clause 5), EAAs (clause 6), QEAAs (clause 7) and Pub-EAAs (clause 8), and ETSI EN 319 412-2 and -3,
// which it builds on.
import type { CertificateTemplate, NameAttributeInput, X509Extension } from '@owf/x509';
import type { CertifiedKey } from './pki';

/** DER of a length. */
const derLength = (length: number) =>
  length < 0x80 ? [length] : length < 0x100 ? [0x81, length] : [0x82, length >> 8, length & 0xff];
export const der = (tag: number, content: number[] | Uint8Array) => new Uint8Array([tag, ...derLength(content.length), ...content]);

/** DER of an object identifier in dotted form. */
export function derOid(oid: string): Uint8Array {
  const [first, second, ...rest] = oid.split('.').map(Number);
  const bytes = [40 * first + second];
  for (const arc of rest) {
    const groups = [arc & 0x7f];
    for (let value = arc >> 7; value > 0; value >>= 7) groups.unshift((value & 0x7f) | 0x80);
    bytes.push(...groups);
  }
  return der(0x06, bytes);
}

const sequence = (...parts: Uint8Array[]) => der(0x30, parts.flatMap((part) => [...part]));
const text = (tag: number, value: string) => der(tag, new TextEncoder().encode(value));

/** QcType values of ETSI TS 119 412-6 Annex A: the certificate of a PID Provider, and that of a Wallet Provider. */
export const QC_TYPE_PID = '0.4.0.194126.1.1';
export const QC_TYPE_WALLET = '0.4.0.194126.1.2';
/** `id-etsi-qcs-QcPSB` (ETSI TS 119 412-6 V1.2.1 Annex A). */
export const QCS_PSB = '0.4.0.194126.1.3';
/** Statements and the seal type of ETSI EN 319 412-5. */
const QCS_COMPLIANCE = '0.4.0.1862.1.1';
const QCS_SSCD = '0.4.0.1862.1.4';
const QCS_TYPE = '0.4.0.1862.1.6';
const QC_TYPE_ESEAL = '0.4.0.1862.1.6.2';

/** NCP+ (ETSI EN 319 411-1 clause 5.3) and QCP-l-qscd (ETSI EN 319 411-2 clause 5.3). */
const POLICY_NCP_PLUS = '0.4.0.2042.1.2';
const POLICY_QCP_L_QSCD = '0.4.0.194112.1.3';

const qcType = (oid: string) => sequence(derOid(QCS_TYPE), sequence(derOid(oid)));
/** A qualified certificate for electronic seals whose key is in a qualified seal creation device. */
const qualifiedSeal = () => [sequence(derOid(QCS_COMPLIANCE)), sequence(derOid(QCS_SSCD)), qcType(QC_TYPE_ESEAL)];

/** The QCStatements of the certificate an entity of the test PKI signs attestations with, by the prefix of its ID. */
function qcStatementsOf(entityId: string): Uint8Array[] {
  switch (entityId.slice(0, 3)) {
    case 'PP-': // PID-4.5-01
      return [qcType(QC_TYPE_PID)];
    case 'WP-': // WAL-5.2-01
      return [qcType(QC_TYPE_WALLET)];
    case 'QP-': // clause 7: a qualified certificate
      return qualifiedSeal();
    case 'PB-': // clause 8: a qualified certificate, with the law and the authentic source (PSB-8.3-01 to -05)
      return [
        ...qualifiedSeal(),
        sequence(derOid(QCS_PSB), sequence(text(0x13, 'DE'), text(0x0c, `${entityId} authentic source`), text(0x0c, 'Test law of the conformance suite'))),
      ];
    default: // clause 6: no statement of its own
      return [];
  }
}

/** What an end-entity certificate signs: attestations (credentials, WIAs, KAs), or anything else of the test PKI. */
export type SignerUse = 'attestation' | 'other';

/** Where a CA of the test PKI publishes its CRL and its certificate, or the addresses under `uri` that nobody serves. */
export const publicationOf = (ca: CertifiedKey, uri: string) => ({
  crlDistributionPoints: [ca.crlDistributionPoint ?? `${uri}/crl`],
  caIssuersUrls: [ca.caIssuersUrl ?? `${uri}/ca.cer`],
});

/** The certificate policy and, for a certificate that signs attestations, the QCStatements of its Provider's category. */
export function policyFieldsOf(entityId: string, use: SignerUse): { certificatePolicies: { oid: string }[]; extensions: X509Extension[] } {
  const statements = use === 'attestation' ? qcStatementsOf(entityId) : [];
  const qualified = use === 'attestation' && /^(QP|PB)-/.test(entityId);
  return {
    // EN 319 412-2 GEN-4.3.3-2.
    certificatePolicies: [{ oid: qualified ? POLICY_QCP_L_QSCD : POLICY_NCP_PLUS }],
    extensions: statements.length ? [{ oid: '1.3.6.1.5.5.7.1.3', critical: false, value: sequence(...statements) }] : [],
  };
}

/**
 * The fields every signing certificate below a CA of the test PKI has: a certificate policy (EN 319 412-2 GEN-4.3.3-2),
 * the CRL of its CA (GEN-4.4.1-8: no OCSP responder, not short-lived), the certificate of its CA in the authority
 * information access (GEN-4.4.1-2, TS 119 412-6 PID-4.4.3-01), and the QCStatements of `policyFieldsOf`.
 */
export const signerProfile = (ca: CertifiedKey, entityId: string, use: SignerUse, uri: string) =>
  ({ ...publicationOf(ca, uri), ...policyFieldsOf(entityId, use) }) satisfies Partial<CertificateTemplate>;

/** The subject of a signing certificate: a legal person with its identifier (EN 319 412-3 LEG-4.2.1-2). */
export const signerSubject = (organization: string, commonName: string, identifier = `NTRDE-${organization}`): NameAttributeInput[] => [
  ['countryName', 'DE'],
  ['organizationName', organization],
  ['organizationIdentifier', identifier],
  ['commonName', commonName],
];
