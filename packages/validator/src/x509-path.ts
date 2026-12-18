import { verifyEs256 } from '@eudi-pcaf/forge';
import { type Certificate, namesEqual, parseCertificate, verifyCertificateSignature } from '@owf/x509';

export type PathResult =
  | {
      ok: true;
      anchor: Certificate;
      leaf: Certificate;
      /**
       * The chain carried a copy of the trust anchor at its end, which the validation left out: set, so a caller can
       * report it or refuse it (HAIP section 6.1.1 forbids the trust anchor in the `x5c` of an SD-JWT VC).
       */
      anchorInChain?: true;
    }
  | { ok: false; reason: string };

const verifier = async ({ data, signatureP1363, publicKey }: { data: Uint8Array; signatureP1363: Uint8Array; publicKey: { jwk?: JsonWebKey } }) => {
  if (!publicKey.jwk || publicKey.jwk.kty !== 'EC' || publicKey.jwk.crv !== 'P-256') return false;
  return verifyEs256(publicKey.jwk, data, signatureP1363);
};

/**
 * The extensions the path validation processes (RFC 5280 section 4.2), and those of the ISO/IEC 18013-5 Annex B and ETSI
 * EN 319 412 profiles; a certificate with any other extension marked critical is rejected (RFC 5280 section 4.2).
 */
const KNOWN_EXTENSIONS = new Set([
  '2.5.29.14', // subjectKeyIdentifier
  '2.5.29.35', // authorityKeyIdentifier
  '2.5.29.15', // keyUsage
  '2.5.29.17', // subjectAltName
  '2.5.29.18', // issuerAltName
  '2.5.29.19', // basicConstraints
  '2.5.29.30', // nameConstraints
  '2.5.29.31', // cRLDistributionPoints
  '2.5.29.32', // certificatePolicies
  '2.5.29.36', // policyConstraints
  '2.5.29.37', // extKeyUsage
  '2.5.29.54', // inhibitAnyPolicy
  '1.3.6.1.5.5.7.1.1', // authorityInfoAccess
  '1.3.6.1.5.5.7.1.3', // qcStatements
]);

/** The most certificates a chain may carry: the test PKI's longest path has three (signer, intermediate CA, anchor). */
export const MAX_CHAIN_LENGTH = 10;

const sameCertificate = (a: Certificate, b: Certificate) => Buffer.from(a.der).equals(Buffer.from(b.der));

function withinValidity(certificate: Certificate, now: Date): string | undefined {
  if (now < certificate.notBefore) return `certificate ${certificate.subject.rfc4514} is not yet valid`;
  if (now > certificate.notAfter) return `certificate ${certificate.subject.rfc4514} has expired`;
  return undefined;
}

/**
 * RFC 5280 section 6.1.4 for a certificate that issued another one of the path, `below` CA certificates away from the
 * signing certificate: (n) a key usage extension, if present, asserts `keyCertSign`; (l), (m) a path length constraint
 * allows at least `below` intermediate CA certificates to follow.
 */
function issuingProblem(issuer: Certificate, below: number): string | undefined {
  if (issuer.keyUsage && !issuer.keyUsage.includes('keyCertSign')) return `${issuer.subject.rfc4514} does not allow keyCertSign`;
  const pathLen = issuer.basicConstraints?.pathLenConstraint;
  if (pathLen !== undefined && below > pathLen) {
    return `${issuer.subject.rfc4514} allows ${pathLen} intermediate CA certificate(s) below it (pathLenConstraint), and the path has ${below}`;
  }
  return undefined;
}

/**
 * Validates a certification path from the `x5c` chain (leaf first, base64 DER) to one of the given trust anchors
 * (RFC 5280 clause 6, reduced to what the test PKI uses): signatures, issuer names, validity of every certificate
 * including the anchor, `digitalSignature` for the leaf, and for every issuing certificate `cA`, `keyCertSign` when it
 * has a key usage (section 6.1.4 (k), (n)) and its path length constraint (section 6.1.4 (l), (m)). The anchor is
 * given as a certificate, and its key usage and path length constraint are applied like those of an intermediate CA
 * (section 6.2 allows it; the anchors of the test PKI follow the IACA root profile, path length 0, or allow one
 * intermediate). A copy of the anchor at the end of `x5c` is left out of the path and reported as `anchorInChain`.
 */
export async function validatePath(x5c: string[], anchors: Certificate[], now = new Date()): Promise<PathResult> {
  if (x5c.length === 0) return { ok: false, reason: 'x5c is empty' };
  // A bound on the chain a presentation may make the Relying Party process (RP_WS_SH_Encoding_006).
  if (x5c.length > MAX_CHAIN_LENGTH) return { ok: false, reason: `the chain carries ${x5c.length} certificates, more than ${MAX_CHAIN_LENGTH}` };
  let chain: Certificate[];
  try {
    chain = x5c.map((entry) => parseCertificate(entry));
  } catch (error) {
    return { ok: false, reason: `x5c cannot be parsed: ${(error as Error).message}` };
  }
  let anchorInChain = false;
  while (chain.length > 1 && anchors.some((anchor) => sameCertificate(anchor, chain[chain.length - 1]))) {
    chain = chain.slice(0, -1);
    anchorInChain = true;
  }
  const leaf = chain[0];
  if (leaf.basicConstraints?.cA) return { ok: false, reason: 'the signing certificate is a CA certificate' };
  if (leaf.keyUsage && !leaf.keyUsage.includes('digitalSignature')) {
    return { ok: false, reason: 'the signing certificate does not allow digitalSignature' };
  }
  for (const certificate of chain) {
    const problem = withinValidity(certificate, now);
    if (problem) return { ok: false, reason: problem };
    const unknown = certificate.extensions.find((extension) => extension.critical && !KNOWN_EXTENSIONS.has(extension.oid));
    if (unknown) return { ok: false, reason: `certificate ${certificate.subject.rfc4514} carries the unknown critical extension ${unknown.oid}` };
  }
  for (let i = 0; i < chain.length - 1; i++) {
    const issuer = chain[i + 1];
    if (!issuer.basicConstraints?.cA) return { ok: false, reason: `${issuer.subject.rfc4514} is not a CA certificate` };
    // `i` CA certificates lie between this issuer and the signing certificate.
    const problem = issuingProblem(issuer, i);
    if (problem) return { ok: false, reason: problem };
    if (!(await verifyCertificateSignature(chain[i], issuer.der, verifier))) {
      return { ok: false, reason: `signature of ${chain[i].subject.rfc4514} does not verify with ${issuer.subject.rfc4514}` };
    }
  }
  const top = chain[chain.length - 1];
  const candidates = anchors.filter((anchor) => namesEqual(anchor.subject, top.issuer));
  if (candidates.length === 0) return { ok: false, reason: `no trust anchor named ${top.issuer.rfc4514}` };
  for (const anchor of candidates) {
    if (!(await verifyCertificateSignature(top, anchor.der, verifier))) continue;
    const problem = withinValidity(anchor, now);
    if (problem) return { ok: false, reason: `trust anchor: ${problem}` };
    if (!anchor.basicConstraints?.cA) return { ok: false, reason: 'trust anchor is not a CA certificate' };
    const issuing = issuingProblem(anchor, chain.length - 1);
    if (issuing) return { ok: false, reason: `trust anchor: ${issuing}` };
    return { ok: true, anchor, leaf, ...(anchorInChain ? { anchorInChain: true as const } : {}) };
  }
  return { ok: false, reason: `no trust anchor named ${top.issuer.rfc4514} verifies the chain` };
}
