import { createAccessCertificate } from '@owf/eudi-access-certificate';
import { type Certificate, createCertificate, createCrl, type KeyUsageType,
  type NameAttributeInput, parseCertificate, type X509Extension } from '@owf/x509';
import { der, derOid, policyFieldsOf, publicationOf, signerProfile, signerSubject, type SignerUse } from './certificate-profile';
import { type EcKeyPair, generateEcKeyPair, randomSerial, sha256, signEs256 } from './crypto';

const DAY = 24 * 60 * 60 * 1000;
const YEAR = 365 * DAY;

/** A certificate with its key pair. */
export interface CertifiedKey {
  certificate: Certificate;
  key: EcKeyPair;
  /** Chain without the trust anchor, leaf first, as carried in `x5c`. */
  chain: Certificate[];
  /**
   * For a CA: the CRL distribution point that the certificates it issues name, where the harness serves its CRL
   * (`createTestPki` option `publishCa`). Without one they name `<issuer URI>/crl`, which nobody serves.
   */
  crlDistributionPoint?: string;
  /** For a CA: where the harness serves its certificate, the `caIssuers` address of the certificates it issues. */
  caIssuersUrl?: string;
  /** For a CA of a served test PKI: publishes the CA certificates issued under it, those of the faults included. */
  publishCa?: PublishCa;
}

/**
 * Publishes the CRL and the certificate of a CA and sets its `crlDistributionPoint` and `caIssuersUrl`; a CA that has
 * them keeps them.
 */
export type PublishCa = (ca: CertifiedKey) => Promise<void>;

/** The lists of `default_trust_configuration_rp` published as LoTE (`TL-QEAA` is a Trusted List, see `TrustedListId`). */
export type LoteListId = 'TL-PID' | 'TL-PUB' | 'TL-WP' | 'TL-AC' | 'TL-RC';

export interface EntitySpec {
  id: string;
  /** The list the entity is on, if any. */
  list?: LoteListId;
  /** `PP-A` has a revocation anchor separate from its issuance anchor. */
  separateRevocationAnchor?: boolean;
  /** `PP-E`: the anchor certificate has expired. */
  expiredAnchor?: boolean;
  /** `PP-F`: the anchor certificate is not yet valid (it becomes valid one day after the PKI is made). */
  notYetValidAnchor?: boolean;
  /**
   * `PP-W`: its PID/Issuance service is withdrawn. ETSI TS 119 602 Annex D gives PID Providers lists no service status,
   * so the list carries only its PID/Revocation service (TrustMechanisms_006).
   */
  issuanceWithdrawn?: boolean;
  /** A list that is not a LoTE: the QTSPs `QP-A`, `QP-N` and `QP-W` are on the Trusted List `TL-QEAA` (ETSI TS 119 612). */
  trustedList?: 'TL-QEAA';
  /**
   * The service for the issuance of attestations the entity has in `TL-QEAA`: a granted qualified service (`QP-A`), a
   * service that is not qualified (`QP-N`), or a qualified service that is withdrawn (`QP-W`).
   */
  qeaaService?: 'granted' | 'not-qualified' | 'withdrawn';
  /**
   * `PP-I`: its signers are issued by an intermediate CA `CA-PP-I-INT` under its anchor, which allows two intermediate
   * CA certificates below it (the certificate path test cases of IssuerIntegrity).
   */
  intermediate?: boolean;
  /** `EP-A`: on no list; the rulebook of the credential defines its anchor `CA-EP-A`. */
  rulebook?: 'default_credential_eaa';
  /**
   * A Wallet Provider of `TL-WP` (issuer catalogue section 3.2). `name` is the Wallet Solution's `wallet_name` and the
   * ServiceName of the WalletSolution/Issuance service whose anchor signs WIAs (TS3 section 3.2.1). With
   * `keyAttestationService`, a separate CA signs KAs, listed as a second WalletSolution/Issuance service of that
   * ServiceName (the WSCD type, TS3 section 3.2); without it, the issuance anchor signs both.
   */
  walletSolution?: { name: string; keyAttestationService?: string };
  /** Short host-like name used in subject alternative names and `iss`. */
  host: string;
}

/** The entities of `default_trust_configuration_rp` (FCAF defaults, "Relying Party testing"). */
export const ENTITIES: EntitySpec[] = [
  { id: 'PP-A', list: 'TL-PID', separateRevocationAnchor: true, host: 'pp-a.rp-test' },
  { id: 'PP-B', list: 'TL-PID', host: 'pp-b.rp-test' },
  { id: 'PP-C', host: 'pp-c.rp-test' },
  { id: 'PP-D', list: 'TL-PID', host: 'pp-d.rp-test' },
  { id: 'PP-E', list: 'TL-PID', expiredAnchor: true, host: 'pp-e.rp-test' },
  { id: 'PP-F', list: 'TL-PID', notYetValidAnchor: true, host: 'pp-f.rp-test' },
  { id: 'PP-W', list: 'TL-PID', issuanceWithdrawn: true, host: 'pp-w.rp-test' },
  { id: 'PP-I', list: 'TL-PID', intermediate: true, host: 'pp-i.rp-test' },
  { id: 'QP-A', trustedList: 'TL-QEAA', qeaaService: 'granted', host: 'qp-a.rp-test' },
  { id: 'QP-N', trustedList: 'TL-QEAA', qeaaService: 'not-qualified', host: 'qp-n.rp-test' },
  { id: 'QP-W', trustedList: 'TL-QEAA', qeaaService: 'withdrawn', host: 'qp-w.rp-test' },
  { id: 'PB-A', list: 'TL-PUB', host: 'pb-a.rp-test' },
  { id: 'EP-A', rulebook: 'default_credential_eaa', host: 'ep-a.rp-test' },
  { id: 'WP-A', list: 'TL-WP', separateRevocationAnchor: true, walletSolution: { name: 'WP-A Wallet', keyAttestationService: 'WP-A WSCD' }, host: 'wp-a.rp-test' },
  { id: 'WP-B', list: 'TL-WP', walletSolution: { name: 'WP-B Wallet' }, host: 'wp-b.rp-test' },
  { id: 'WP-W', list: 'TL-WP', issuanceWithdrawn: true, walletSolution: { name: 'WP-W Wallet' }, host: 'wp-w.rp-test' },
  // On `TL-WP` only from its second version (PP_Inf_003), which the Test Wallet Provider publishes.
  { id: 'WP-C', walletSolution: { name: 'WP-C Wallet' }, host: 'wp-c.rp-test' },
  // A Wallet Provider whose WIA and KA signers are issued by an intermediate CA (`CA-WP-I-INT`) under its anchor. On the
  // `TL-WP` of the issuer suite only, which the Test Wallet Provider publishes (issuer catalogue section 3.2).
  { id: 'WP-I', intermediate: true, walletSolution: { name: 'WP-I Wallet' }, host: 'wp-i.rp-test' },
  { id: 'AC-A', list: 'TL-AC', host: 'ac-a.rp-test' },
  { id: 'RC-A', list: 'TL-RC', host: 'rc-a.rp-test' },
  { id: 'CA-X', host: 'ca-x.rp-test' },
];

export interface TestEntity {
  spec: EntitySpec;
  /** `iss` of credentials and status lists the entity signs. */
  issuerUri: string;
  /** Self-signed anchors in the IACA root profile of ISO/IEC 18013-5 Annex B, which also serve SD-JWT VC. */
  anchors: { issuance: CertifiedKey; revocation: CertifiedKey };
  /**
   * End-entity signing certificates: `issuance` signs SD-JWT VCs, `mdoc` is the document signer (DS) of mdocs in the
   * profile of ISO/IEC 18013-5 Annex B, both under the issuance anchor; `revocation` signs status and identifier lists
   * under the revocation anchor.
   */
  signers: { issuance: CertifiedKey; mdoc: CertifiedKey; revocation: CertifiedKey };
  /** `PP-I`: the intermediate CA under the issuance anchor that issued its signers. */
  intermediate?: CertifiedKey;
  /** `WP-A`: the separate anchor for key attestations (`walletSolution.keyAttestationService`) and its KA signer. */
  keyAttestation?: { anchor: CertifiedKey; signer: CertifiedKey };
}

/** The lists in ETSI TS 119 612 format: the test list of trusted lists and the Trusted List it points to. */
export type TrustedListId = 'LOTL' | 'TL-QEAA';

export interface TestPki {
  createdAt: Date;
  entities: Record<string, TestEntity>;
  /** The scheme operator certificate of each list, which the Relying Party is configured with. */
  schemeOperators: Record<LoteListId, CertifiedKey>;
  /**
   * The certificates that sign the lists in ETSI TS 119 612 format: the LOTL's, which the Relying Party is configured
   * with, and that of `TL-QEAA`, which the LOTL publishes in its pointer.
   */
  trustedListOperators: Record<TrustedListId, CertifiedKey>;
  /** The Relying Party's access certificate, issued by `AC-A`. */
  relyingPartyAccess: CertifiedKey;
  /**
   * Publishes a self-signed CA made after the test PKI (`createIntermediateCa` publishes those below a CA of the test
   * PKI itself). Set where the harness serves the test PKI.
   */
  publishCa?: PublishCa;
}

const subjectFor = (organization: string, commonName: string): NameAttributeInput[] => [
  ['countryName', 'DE'],
  ['organizationName', organization],
  ['commonName', commonName],
];

/** The issuer URI of an entity by its ID (`https://pp-a.rp-test`). */
const entityUri = (organization: string) => `https://${organization.toLowerCase().replace(/[^a-z0-9]+/g, '-')}.rp-test`;

const keyIdHasher = (data: ArrayBuffer) => sha256(new Uint8Array(data));

/** `id-mdl-kp-mdlDS` (ISO/IEC 18013-5 Annex B, Table B.3): the extended key usage of an mdoc document signer. */
export const MDOC_DS_EXTENDED_KEY_USAGE = '1.0.18013.5.1.2';

/** The extensions of the ISO/IEC 18013-5 Annex B profiles that `@owf/x509` has no template field for. */
export const annexBExtensions = (uri: string, documentSigner: boolean): X509Extension[] => [
  // IssuerAltName (2.5.29.18): GeneralNames with one uniformResourceIdentifier [6].
  { oid: '2.5.29.18', critical: false, value: der(0x30, der(0x86, new TextEncoder().encode(uri))) },
  // ExtendedKeyUsage (2.5.29.37), critical for a document signer.
  ...(documentSigner ? [{ oid: '2.5.29.37', critical: true, value: der(0x30, derOid(MDOC_DS_EXTENDED_KEY_USAGE)) }] : []),
];

/**
 * A self-signed CA in the IACA root profile of ISO/IEC 18013-5 Annex B (Table B.1): `basicConstraints` CA with path
 * length 0 and `keyUsage` keyCertSign and cRLSign, both critical, a subject key identifier, an issuer alternative name
 * and a CRL distribution point. The same profile serves as the anchor of SD-JWT VC issuers.
 */
export async function createSelfSignedCa(
  organization: string,
  commonName: string,
  validity: { notBefore: Date; notAfter: Date },
  options: { uri?: string; pathLenConstraint?: number } = {},
): Promise<CertifiedKey> {
  const key = await generateEcKeyPair();
  const uri = options.uri ?? `https://${commonName.toLowerCase().replace(/[^a-z0-9]+/g, '-')}.rp-test`;
  const certificate = await createCertificate({
    subject: subjectFor(organization, commonName),
    subjectPublicKey: key.publicJwk,
    serialNumber: randomSerial(),
    notBefore: validity.notBefore,
    notAfter: validity.notAfter,
    signatureAlgorithm: 'ES256',
    basicConstraints: { cA: true, pathLenConstraint: options.pathLenConstraint ?? 0 },
    keyUsage: ['keyCertSign', 'crlSign'],
    crlDistributionPoints: [`${uri}/crl`],
    extensions: annexBExtensions(uri, false),
    hasher: keyIdHasher,
    signer: (tbs) => signEs256(key.privateKey, tbs),
  });
  return { certificate, key, chain: [] };
}

/**
 * A property in which the certificate of a certificate path fault differs from the profile (signers.ts): another key
 * usage, basic constraints of a CA, or a signature made with a key other than that of the certificate named as issuer.
 */
export interface CertificateVariation {
  keyUsage?: KeyUsageType[];
  basicConstraints?: { cA: boolean; pathLenConstraint?: number };
  /** Signs the certificate instead of the key of `issuer`, whose name and key identifier the certificate still carries. */
  signedBy?: CryptoKey;
}

/**
 * An mdoc document signer certificate in the profile of ISO/IEC 18013-5 Annex B (Table B.3): `keyUsage`
 * digitalSignature and the extended key usage `1.0.18013.5.1.2`, both critical, authority and subject key identifiers,
 * an issuer alternative name, a CRL distribution point, and the issuer's country in the subject; with the fields of the
 * ETSI TS 119 412-6 profile of the entity's category (`signerProfile`).
 */
export async function createDocumentSigner(
  issuer: CertifiedKey,
  organization: string,
  commonName: string,
  validity: { notBefore: Date; notAfter: Date },
  uri = entityUri(organization),
  options: { extensions?: X509Extension[]; extendedKeyUsage?: boolean } & CertificateVariation = {},
): Promise<CertifiedKey> {
  const key = await generateEcKeyPair();
  const profile = signerProfile(issuer, organization, 'attestation', uri);
  const certificate = await createCertificate({
    subject: signerSubject(organization, commonName),
    subjectPublicKey: key.publicJwk,
    issuerCertificate: issuer.certificate.der,
    serialNumber: randomSerial(),
    notBefore: validity.notBefore,
    notAfter: validity.notAfter,
    signatureAlgorithm: 'ES256',
    keyUsage: options.keyUsage ?? ['digitalSignature'],
    ...(options.basicConstraints ? { basicConstraints: options.basicConstraints } : {}),
    ...profile,
    extensions: [...annexBExtensions(uri, options.extendedKeyUsage ?? true), ...profile.extensions, ...(options.extensions ?? [])],
    hasher: keyIdHasher,
    signer: (tbs) => signEs256(options.signedBy ?? issuer.key.privateKey, tbs),
  });
  return { certificate, key, chain: [certificate, ...issuer.chain] };
}

/**
 * An end-entity certificate under a CA of the test PKI with the fields of `signerProfile`; `use` `attestation` for the
 * certificates that sign credentials, WIAs and KAs, `tls` for a server certificate, which has none of these fields.
 */
export async function createEndEntity(
  issuer: CertifiedKey,
  organization: string,
  commonName: string,
  options: {
    notBefore: Date;
    notAfter: Date;
    dnsNames?: string[];
    uris?: string[];
    use?: SignerUse | 'tls';
    keyUsage?: KeyUsageType[];
    extensions?: X509Extension[];
    basicConstraints?: CertificateVariation['basicConstraints'];
    signedBy?: CryptoKey;
  },
): Promise<CertifiedKey> {
  const key = await generateEcKeyPair();
  const { use = 'other' } = options;
  const profile = use === 'tls' ? undefined : signerProfile(issuer, organization, use, entityUri(organization));
  const certificate = await createCertificate({
    subject: profile ? signerSubject(organization, commonName) : subjectFor(organization, commonName),
    subjectPublicKey: key.publicJwk,
    issuerCertificate: issuer.certificate.der,
    serialNumber: randomSerial(),
    notBefore: options.notBefore,
    notAfter: options.notAfter,
    signatureAlgorithm: 'ES256',
    keyUsage: options.keyUsage ?? ['digitalSignature'],
    ...(options.basicConstraints ? { basicConstraints: options.basicConstraints } : {}),
    subjectAlternativeNames:
      options.dnsNames || options.uris ? { dnsNames: options.dnsNames, uris: options.uris } : undefined,
    ...profile,
    extensions: [...(profile?.extensions ?? []), ...(options.extensions ?? [])],
    hasher: keyIdHasher,
    signer: (tbs) => signEs256(options.signedBy ?? issuer.key.privateKey, tbs),
  });
  return { certificate, key, chain: [certificate, ...issuer.chain] };
}

/**
 * A CA certificate issued by `issuer`: an intermediate CA (`cA` true, path length 0, `keyUsage` keyCertSign and
 * cRLSign), or, with `cA` false, a certificate that only claims to issue certificates (IssuerIntegrity_034). The
 * certificate path faults give it another path length constraint (an intermediate CA above another one) or key usage.
 * Under a CA of a served test PKI its CRL and its certificate are served too (`publishCa`).
 */
export async function createIntermediateCa(
  issuer: CertifiedKey,
  organization: string,
  commonName: string,
  validity: { notBefore: Date; notAfter: Date },
  options: { cA?: boolean; pathLenConstraint?: number; keyUsage?: KeyUsageType[]; signedBy?: CryptoKey } = {},
): Promise<CertifiedKey> {
  const key = await generateEcKeyPair();
  const cA = options.cA ?? true;
  const certificate = await createCertificate({
    subject: subjectFor(organization, commonName),
    subjectPublicKey: key.publicJwk,
    issuerCertificate: issuer.certificate.der,
    serialNumber: randomSerial(),
    notBefore: validity.notBefore,
    notAfter: validity.notAfter,
    signatureAlgorithm: 'ES256',
    ...publicationOf(issuer, entityUri(organization)),
    basicConstraints: cA ? { cA: true, pathLenConstraint: options.pathLenConstraint ?? 0 } : { cA: false },
    keyUsage: options.keyUsage ?? ['keyCertSign', 'crlSign'],
    hasher: keyIdHasher,
    // `signedBy`: the certificate names `issuer` and carries the signature of another key (a look-alike of the issuer).
    signer: (tbs) => signEs256(options.signedBy ?? issuer.key.privateKey, tbs),
  });
  const ca: CertifiedKey = { certificate, key, chain: [certificate, ...issuer.chain], publishCa: issuer.publishCa };
  await ca.publishCa?.(ca);
  return ca;
}

/**
 * A certificate for a public key the test PKI does not generate itself (secp256k1, P-192, RSA), issued by `issuer` as an
 * end-entity signer, or as an mdoc document signer with the extended key usage of ISO/IEC 18013-5 Annex B.
 */
export async function createCertificateForKey(
  issuer: CertifiedKey,
  organization: string,
  commonName: string,
  subjectPublicKeyDer: Uint8Array,
  validity: { notBefore: Date; notAfter: Date },
  options: { use?: SignerUse; documentSigner?: boolean; dnsNames?: string[]; uris?: string[] } = {},
): Promise<Certificate> {
  const uri = entityUri(organization);
  const profile = signerProfile(issuer, organization, options.use ?? 'attestation', uri);
  return createCertificate({
    subject: signerSubject(organization, commonName),
    subjectPublicKey: subjectPublicKeyDer,
    issuerCertificate: issuer.certificate.der,
    serialNumber: randomSerial(),
    notBefore: validity.notBefore,
    notAfter: validity.notAfter,
    signatureAlgorithm: 'ES256',
    keyUsage: ['digitalSignature'],
    ...(options.dnsNames || options.uris ? { subjectAlternativeNames: { dnsNames: options.dnsNames, uris: options.uris } } : {}),
    ...profile,
    extensions: [...(options.documentSigner ? annexBExtensions(uri, true) : []), ...profile.extensions],
    hasher: keyIdHasher,
    signer: (tbs) => signEs256(issuer.key.privateKey, tbs),
  });
}

/**
 * A self-signed end-entity certificate, as used for the scheme operator certificates of the test lists; `names` gives
 * it subject alternative names (the self-signed signer of an SD-JWT VC names the issuer, as the issuer's own does), and
 * with `use` the fields of `signerProfile` that a certificate without an issuing CA can have.
 */
export async function createSelfSignedSigner(
  organization: string,
  commonName: string,
  now: Date,
  names: { dnsNames?: string[]; uris?: string[]; use?: SignerUse } = {},
): Promise<CertifiedKey> {
  const key = await generateEcKeyPair();
  const certificate = await createCertificate({
    subject: names.use ? signerSubject(organization, commonName) : subjectFor(organization, commonName),
    subjectPublicKey: key.publicJwk,
    serialNumber: randomSerial(),
    notBefore: new Date(now.getTime() - DAY),
    notAfter: new Date(now.getTime() + 5 * YEAR),
    signatureAlgorithm: 'ES256',
    keyUsage: ['digitalSignature'],
    ...(names.dnsNames || names.uris ? { subjectAlternativeNames: { dnsNames: names.dnsNames, uris: names.uris } } : {}),
    ...(names.use ? { crlDistributionPoints: [`${entityUri(organization)}/crl`], ...policyFieldsOf(organization, names.use) } : {}),
    hasher: keyIdHasher,
    signer: (tbs) => signEs256(key.privateKey, tbs),
  });
  return { certificate, key, chain: [certificate] };
}

/**
 * A self-signed certificate with the extensions of an mdoc document signer (ISO/IEC 18013-5 Annex B, Table B.3), so
 * that the missing issuer is its only difference from a document signer certificate (`mdoc.self-signed`).
 */
export async function createSelfSignedDocumentSigner(organization: string, commonName: string, now: Date, uri: string): Promise<CertifiedKey> {
  const key = await generateEcKeyPair();
  const { certificatePolicies, extensions } = policyFieldsOf(organization, 'attestation');
  const certificate = await createCertificate({
    subject: signerSubject(organization, commonName),
    subjectPublicKey: key.publicJwk,
    serialNumber: randomSerial(),
    ...documentSignerValidity(now),
    signatureAlgorithm: 'ES256',
    keyUsage: ['digitalSignature'],
    crlDistributionPoints: [`${uri}/crl`],
    certificatePolicies,
    extensions: [...annexBExtensions(uri, true), ...extensions],
    hasher: keyIdHasher,
    signer: (tbs) => signEs256(key.privateKey, tbs),
  });
  return { certificate, key, chain: [certificate] };
}

/**
 * The certificate with one bit of its signature value flipped (the last octet of the DER encoding, which is the end of
 * the ECDSA value `s`): the certificate still parses, names the same subject, issuer and key, and its signature does
 * not verify.
 */
export function withBrokenSignature(certificate: Certificate): Certificate {
  const der = new Uint8Array(certificate.der);
  der[der.length - 1] ^= 0x01;
  return parseCertificate(der);
}

/** `id-tsl-kp-tslSigning` (ETSI TS 119 612 clause 5.7.1): the extended key usage of a Trusted List signer. */
export const TSL_SIGNING_EXTENDED_KEY_USAGE = '0.4.0.2231.3.0';

/** The scheme territory and scheme operator name of the lists in ETSI TS 119 612 format. */
export const TRUSTED_LIST_OPERATORS: Record<TrustedListId, { territory: string; name: string }> = {
  LOTL: { territory: 'EU', name: 'RP conformance test LOTL scheme operator' },
  'TL-QEAA': { territory: 'DE', name: 'RP conformance test TL-QEAA scheme operator' },
};

/**
 * The signing certificate of a list in ETSI TS 119 612 format (clause 5.7.1): self-signed, country and organization
 * equal to the scheme territory and the scheme operator name, `keyUsage` digitalSignature only, the extended key usage
 * `id-tsl-kp-tslSigning`, a subject key identifier, and `cA` false.
 */
export async function createTrustedListSigner(list: TrustedListId, now: Date): Promise<CertifiedKey> {
  return createListSigner(TRUSTED_LIST_OPERATORS[list].territory, TRUSTED_LIST_OPERATORS[list].name, `${list} signer`, now);
}

/** The subject of the scheme operator certificate of a LoTE, which the Relying Party is configured with. */
export const LOTE_SCHEME_OPERATOR = { organization: 'RP conformance test scheme operator', commonName: (list: LoteListId) => `${list} scheme operator` };

/**
 * A certificate with the subject and the profile of the scheme operator certificate of `list` and a key of its own: it
 * is not the certificate the Relying Party is configured with (a LoTE, the LOTL) or the one the LOTL names in its
 * pointer (`TL-QEAA`). The look-alike signer faults of the trust lists sign a version with it, so the key is the only
 * property in which the signer differs from the scheme operator's.
 */
export function createSchemeOperatorLookalike(list: LoteListId | TrustedListId, now: Date): Promise<CertifiedKey> {
  if (list === 'LOTL' || list === 'TL-QEAA') return createTrustedListSigner(list, now);
  return createSelfSignedSigner(LOTE_SCHEME_OPERATOR.organization, LOTE_SCHEME_OPERATOR.commonName(list), now);
}

async function createListSigner(territory: string, name: string, commonName: string, now: Date): Promise<CertifiedKey> {
  const key = await generateEcKeyPair();
  const certificate = await createCertificate({
    subject: [
      ['countryName', territory],
      ['organizationName', name],
      ['commonName', commonName],
    ],
    subjectPublicKey: key.publicJwk,
    serialNumber: randomSerial(),
    notBefore: new Date(now.getTime() - DAY),
    notAfter: new Date(now.getTime() + 5 * YEAR),
    signatureAlgorithm: 'ES256',
    basicConstraints: { cA: false },
    keyUsage: ['digitalSignature'],
    extendedKeyUsage: [TSL_SIGNING_EXTENDED_KEY_USAGE],
    hasher: keyIdHasher,
    signer: (tbs) => signEs256(key.privateKey, tbs),
  });
  return { certificate, key, chain: [certificate] };
}

/** Validity of a document signer certificate: at most 457 days (ISO/IEC 18013-5 Annex B, Table B.3). */
export const documentSignerValidity = (now: Date, anchorNotAfter = new Date(now.getTime() + YEAR)) => ({
  // Starts before the `signed` time of the MSOs the harness issues (two days in the past).
  notBefore: new Date(Math.min(now.getTime() - 10 * DAY, anchorNotAfter.getTime() - YEAR)),
  notAfter: new Date(now.getTime() + YEAR),
});

/**
 * An empty CRL of a CA of the test PKI (RFC 5280 section 5): version 2, signed by the CA, with its authority key
 * identifier and a CRL number, valid from an hour before `now` for seven days.
 */
export async function createEmptyCrl(ca: CertifiedKey, now = new Date()): Promise<Uint8Array> {
  const crl = await createCrl({
    issuerCertificate: ca.certificate.der,
    thisUpdate: new Date(now.getTime() - 60 * 60 * 1000),
    nextUpdate: new Date(now.getTime() + 7 * DAY),
    crlNumber: 1,
    signatureAlgorithm: 'ES256',
    signer: (tbs) => signEs256(ca.key.privateKey, tbs),
  });
  return crl.der;
}

async function createEntity(spec: EntitySpec, now: Date, publishCa?: PublishCa): Promise<TestEntity> {
  // The CRL and the certificate of every CA are served, if the harness serves the test PKI; `createIntermediateCa`
  // publishes the CAs below these.
  const published = async (ca: CertifiedKey) => {
    ca.publishCa = publishCa;
    await publishCa?.(ca);
    return ca;
  };
  const anchorValidity = spec.expiredAnchor
    ? { notBefore: new Date(now.getTime() - 2 * YEAR), notAfter: new Date(now.getTime() - DAY) }
    : spec.notYetValidAnchor
      ? // The signing certificates below it are valid now, as those of every other entity: the anchor is the only difference.
        { notBefore: new Date(now.getTime() + DAY), notAfter: new Date(now.getTime() + 10 * YEAR) }
      : { notBefore: new Date(now.getTime() - 30 * DAY), notAfter: new Date(now.getTime() + 10 * YEAR) };
  const issuerUri = `https://${spec.host}`;
  const issuanceAnchor = await published(
    await createSelfSignedCa(spec.id, `CA-${spec.id}`, anchorValidity, {
      uri: issuerUri,
      // Two, so a path with a second intermediate CA exists (IssuerIntegrity_044, _048); `CA-PP-I-INT` itself allows none.
      ...(spec.intermediate ? { pathLenConstraint: 2 } : {}),
    }),
  );
  const revocationAnchor = spec.separateRevocationAnchor
    ? await published(await createSelfSignedCa(spec.id, `CA-${spec.id}-REV`, anchorValidity, { uri: issuerUri }))
    : issuanceAnchor;
  const intermediate = spec.intermediate
    ? await createIntermediateCa(issuanceAnchor, spec.id, `CA-${spec.id}-INT`, {
        notBefore: new Date(now.getTime() - 30 * DAY),
        notAfter: new Date(now.getTime() + 5 * YEAR),
      })
    : undefined;
  // The signers of PP-I are under its intermediate CA; those of every other entity directly under the anchors.
  const issuingCa = intermediate ?? issuanceAnchor;
  const revocationCa = intermediate ?? revocationAnchor;
  const leafValidity = {
    notBefore: new Date(Math.min(now.getTime() - DAY, anchorValidity.notAfter.getTime() - YEAR)),
    notAfter: new Date(now.getTime() + 2 * YEAR),
    dnsNames: [spec.host],
    uris: [issuerUri],
  };
  const issuanceSigner = await createEndEntity(issuingCa, spec.id, `${spec.id} issuance signer`, { ...leafValidity, use: 'attestation' });
  const documentSigner = await createDocumentSigner(
    issuingCa,
    spec.id,
    `${spec.id} document signer`,
    documentSignerValidity(now, anchorValidity.notAfter),
    issuerUri,
  );
  const revocationSigner = await createEndEntity(revocationCa, spec.id, `${spec.id} status list signer`, leafValidity);
  const keyAttestationAnchor = spec.walletSolution?.keyAttestationService
    ? await published(await createSelfSignedCa(spec.id, `CA-${spec.id}-KA`, anchorValidity, { uri: issuerUri }))
    : undefined;
  const keyAttestation = keyAttestationAnchor && {
    anchor: keyAttestationAnchor,
    signer: await createEndEntity(keyAttestationAnchor, spec.id, `${spec.id} key attestation signer`, { ...leafValidity, use: 'attestation' }),
  };
  return {
    spec,
    issuerUri,
    anchors: { issuance: issuanceAnchor, revocation: revocationAnchor },
    signers: { issuance: issuanceSigner, mdoc: documentSigner, revocation: revocationSigner },
    ...(intermediate ? { intermediate } : {}),
    ...(keyAttestation ? { keyAttestation } : {}),
  };
}

/**
 * The entities that stand for the Provider under test (issuer test catalogue section 3.2): `PP-T` on `TL-PID`, `QP-T`
 * on `TL-QEAA`, `PB-T` on `TL-PUB`, and `EP-T` on no list (its anchor is configured as a rulebook anchor, `TA-EAA`).
 * Their anchors are generated per run like those of every other entity; the leaf certificates the SUT signs with are
 * issued by the Test Registrar (`enrolSut`) for the SUT's own keys. The `signers` the PKI generates for them are the
 * harness's own and never the SUT's.
 */
export const SUT_ENTITIES: EntitySpec[] = [
  { id: 'PP-T', list: 'TL-PID', separateRevocationAnchor: true, host: 'pp-t.rp-test' },
  { id: 'QP-T', trustedList: 'TL-QEAA', qeaaService: 'granted', host: 'qp-t.rp-test' },
  { id: 'PB-T', list: 'TL-PUB', separateRevocationAnchor: true, host: 'pb-t.rp-test' },
  { id: 'EP-T', host: 'ep-t.rp-test' },
];

/**
 * Creates the test PKI of `default_trust_configuration_rp`: per entity its anchors and signing certificates,
 * the scheme operator certificates of the lists, and the Relying Party's access certificate under `AC-A`.
 * Material is generated per run. With `publishCa`, the signing certificates of every entity name a CRL (`createEmptyCrl`)
 * and a CA certificate that the harness serves; without it, addresses that nobody serves.
 */
export async function createTestPki(
  options: { now?: Date; relyingPartyHost?: string; publishCa?: PublishCa } = {},
): Promise<TestPki> {
  const now = options.now ?? new Date();
  const entities: Record<string, TestEntity> = {};
  for (const spec of ENTITIES) {
    entities[spec.id] = await createEntity(spec, now, options.publishCa);
  }
  for (const spec of SUT_ENTITIES) {
    entities[spec.id] = await createEntity(spec, now, options.publishCa);
  }
  const schemeOperators = {} as Record<LoteListId, CertifiedKey>;
  for (const list of ['TL-PID', 'TL-PUB', 'TL-WP', 'TL-AC', 'TL-RC'] as LoteListId[]) {
    schemeOperators[list] = await createSelfSignedSigner(LOTE_SCHEME_OPERATOR.organization, LOTE_SCHEME_OPERATOR.commonName(list), now);
  }
  const trustedListOperators = {
    LOTL: await createTrustedListSigner('LOTL', now),
    'TL-QEAA': await createTrustedListSigner('TL-QEAA', now),
  };
  const relyingPartyAccess = await createRelyingPartyAccessCertificate(entities['AC-A'], now, options.relyingPartyHost ?? 'rp.rp-test');
  return { createdAt: now, entities, schemeOperators, trustedListOperators, relyingPartyAccess, ...(options.publishCa ? { publishCa: options.publishCa } : {}) };
}

/** The Relying Party's access certificate per ETSI TS 119 411-8, issued under the anchor of `AC-A`. */
export async function createRelyingPartyAccessCertificate(
  acA: TestEntity,
  now: Date,
  host: string,
  /** Default: valid from one day ago for one year. The request faults issue one outside its validity period. */
  validity: { notBefore: Date; notAfter: Date } = { notBefore: new Date(now.getTime() - DAY), notAfter: new Date(now.getTime() + YEAR) },
): Promise<CertifiedKey> {
  const key = await generateEcKeyPair();
  const accessCertificate = await createAccessCertificate({
    policy: 'NCP-l-eudiwrp',
    cpsUri: `https://${acA.spec.host}/cps`,
    subject: {
      commonName: 'RP conformance test Relying Party',
      organizationName: 'RP conformance test Relying Party',
      organizationIdentifier: 'VATDE-123456789',
      countryName: 'DE',
    },
    contact: { uris: [`https://${host}`], emails: [`support@${host}`] },
    dnsNames: [host],
    subjectPublicKey: key.publicJwk,
    issuerCertificate: acA.anchors.issuance.certificate.der,
    serialNumber: randomSerial(),
    notBefore: validity.notBefore,
    notAfter: validity.notAfter,
    signatureAlgorithm: 'ES256',
    ...publicationOf(acA.anchors.issuance, acA.issuerUri),
    hasher: keyIdHasher,
    signer: (tbs: Uint8Array) => signEs256(acA.anchors.issuance.key.privateKey, tbs),
  });
  const certificate = accessCertificate.certificate;
  return { certificate, key, chain: [certificate] };
}

/** TLS material for the harness services: a harness CA and a server certificate for the given host names. */
export async function createTlsMaterial(hosts: string[], now = new Date()) {
  const ca = await createSelfSignedCa('RP conformance harness', 'RP conformance harness TLS CA', {
    notBefore: new Date(now.getTime() - DAY),
    notAfter: new Date(now.getTime() + 5 * YEAR),
  });
  const server = await createEndEntity(ca, 'RP conformance harness', hosts[0], {
    notBefore: new Date(now.getTime() - DAY),
    notAfter: new Date(now.getTime() + 2 * YEAR),
    dnsNames: hosts,
    use: 'tls',
  });
  return { ca, server };
}

export { parseCertificate };
