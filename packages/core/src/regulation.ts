// How the test cases cite the Implementing Regulations: the article of the main part that states the Wallet function a
// test case exercises, and the point of the annex (or the clause of the ETSI profile the annex applies unchanged) that
// states the technical requirement. Read from the consolidated versions of 2026-08-11 (CELEX 02024R2982-20260811 and
// 02024R2979-20260811, as amended by Implementing Regulation (EU) 2026/1731), ETSI TS 119 472-1 V1.2.1, 119 472-2
// V1.2.1 and 119 472-3 V1.1.1. The catalogues have the table with the reason for each mapping (rp-test-catalogue.md
// section 0, issuer-test-catalogue.md section 0).
//
// Form of an item, which the FCAF lint checks (FC108: the article; FC105 to FC107: the requirement identifier of an
// ETSI TS 119 472 item on a line of the regulation whose annex applies it):
//
//   [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-05
//
// "point (n)" is the numbered point of the annex that restates or changes the requirement; "clause x.y" is a clause of
// the ETSI profile that the introductory sentence of the annex applies and no point changes.

/** Credential format of a citation: SD-JWT VC or mdoc. */
export type CitedFormat = 'dc+sd-jwt' | 'mso_mdoc';
/** Presentation flow of a citation: redirects or the W3C Digital Credentials API. */
export type CitedFlow = 'redirect' | 'dc-api';

const PROTOCOLS = '[CIR 2024/2982 amended]';
const FUNCTIONS = '[CIR 2024/2979 amended]';

/** Annex II to 2024/2982, point (14) (clause 6.3.1): HAIP sections 5, 5.3, 7 and 8, and the format profile of HAIP section 6. */
const general = (format?: CitedFormat) =>
  `point (14) OIDFVP-HAIP-GEN-01${format === 'dc+sd-jwt' ? ', OIDFVP-HAIP-GEN-05' : format === 'mso_mdoc' ? ', OIDFVP-HAIP-GEN-04' : ''}`;

/** The clause on a transmission mechanism: HAIP section 5.1 (redirects) or 5.2 (Digital Credentials API). */
const mechanism = (flow?: CitedFlow) =>
  flow === 'redirect' ? ', clause 6.4.1 OIDFVP-HAIP-REDIRECTS-01' : flow === 'dc-api' ? ', clause 6.5.1 OIDFVP-HAIP-API-01' : '';

/** What obliges a Relying Party to follow the clauses of a mechanism: clause 6.2 unchanged, or as point (13) changes it. */
const support = (flow?: CitedFlow) =>
  flow === 'redirect' ? ', clause 6.2 OIDFVP-HAIP-SUPPORT-04' : flow === 'dc-api' ? ', point (13) OIDFVP-HAIP-SUPPORT-05' : '';

/** Implementing Regulation (EU) 2024/2982 (protocols and interfaces), as amended. */
export const protocols = {
  /** The request a Relying Party sends: Article 5(1), the protocol a wallet solution supports. */
  request: (flow?: CitedFlow) => `${PROTOCOLS} Article 5(1), Annex II ${general()}${support(flow)}${mechanism(flow)}`,
  /** A request signed with the access certificate: Article 3(1) and 3(3), what a wallet unit authenticates. */
  requestAuthentication: (flow?: CitedFlow) =>
    `${PROTOCOLS} Article 3(1), 3(3), Annex II ${general()}, point (16) OIDFVP-HAIP-COMMON-REQ-RO-23${
      flow === 'dc-api' ? '' : ', clause 6.4.2 OIDFVP-HAIP-REDIRECTS_RO-01, OIDFVP-HAIP-REDIRECTS_RO-02'
    }`,
  /** The registration certificate in `verifier_info`: Article 3(4), which applies from 11 August 2028 (Article 8). */
  registrationCertificate: `${PROTOCOLS} Article 3(4), Annex II point (16) OIDFVP-HAIP-COMMON-REQ-RO-13, clause 6.3.2.2 OIDFVP-HAIP-COMMON-REQ-RO-01, OIDFVP-HAIP-COMMON-REQ-RO-14, OIDFVP-HAIP-COMMON-REQ-RO-15, OIDFVP-HAIP-COMMON-REQ-RO-16`,
  /**
   * The `verifier_info` parameter itself, for a test case on its syntax. Without OIDFVP-HAIP-COMMON-REQ-RO-14 to -16,
   * which are on the entry with the registration certificate: `RP_WS_SM_RpIntegrity_012` accepts `credential_ids` on
   * every entry, which RO-14 forbids for that one.
   */
  verifierInfo: `${PROTOCOLS} Article 3(4), Annex II point (16) OIDFVP-HAIP-COMMON-REQ-RO-13, clause 6.3.2.2 OIDFVP-HAIP-COMMON-REQ-RO-01`,
  /** The encryption key in `client_metadata`. */
  clientMetadata: `${PROTOCOLS} Article 5(1), Annex II ${general()}, clause 6.3.2.2 OIDFVP-HAIP-COMMON-REQ-RO-18, OIDFVP-HAIP-COMMON-REQ-RO-19, OIDFVP-HAIP-COMMON-REQ-RO-20, OIDFVP-HAIP-COMMON-REQ-RO-21`,
  /** The invocation scheme `eu-eaap://`. */
  invocation: `${PROTOCOLS} Article 5(1), Annex II clause 6.4.1 OIDFVP-HAIP-REDIRECTS-01, OIDFVP-HAIP-REDIRECTS-03`,
  /** The response a wallet unit gives and the Relying Party verifies: Article 5(2). */
  response: (format?: CitedFormat) => `${PROTOCOLS} Article 5(2), Annex II ${general(format)}`,
  /** The steps of a flow around the response (request retrieval, `redirect_uri`, error responses). */
  flow: (flow?: CitedFlow, format?: CitedFormat) => `${PROTOCOLS} Article 5(1), 5(2), Annex II ${general(format)}${mechanism(flow)}`,
  /** The encrypted response: HAIP section 5, with the response mode of the mechanism. */
  encryption: (flow?: CitedFlow) => `${PROTOCOLS} Article 5(2), Annex II ${general()}${mechanism(flow)}`,
  /** The proof of possession of the key a credential is bound to: Article 5(3). */
  deviceBinding: (format?: CitedFormat) => `${PROTOCOLS} Article 5(3), Annex II ${general(format)}`,
  /** The attributes a response discloses: Article 5(4), selective disclosure. */
  attributes: (format?: CitedFormat) => `${PROTOCOLS} Article 5(2), 5(4), Annex II ${general(format)}`,
} as const;

/**
 * Implementing Regulation (EU) 2024/2982, issuance: Article 4 with Annex I, which applies ETSI TS 119 472-3 V1.1.1. Its
 * points 1 to 4 change clause 4.1 (GEN-REQ-4.1-05 void), clause 4.2.3 and clause 4.2.4.2 and exclude Annex A; every
 * other clause applies as ETSI states it.
 */
export const issuanceProtocol = {
  /** The issuance protocol of a Provider: OpenID4VCI as HAIP section 4 profiles it for the Issuer, in one of the two flows. */
  protocol: `${PROTOCOLS} Article 4(1), Annex I clause 4.1 GEN-REQ-4.1-02, GEN-REQ-4.1-04`,
  /** The Credential Issuer metadata, signed with the access certificate. */
  metadata: `${PROTOCOLS} Article 4(1), Annex I clause 4.1 GEN-REQ-4.1-02, clause 4.2.1 ISS-MDATA-4.2.1-01, ISS-MDATA-4.2.1-02, ISS-MDATA-4.2.1-03, clause 4.2.2 ISS-MDATA-ACC_CERT-4.2.2-01, ISS-MDATA-ACC_CERT-4.2.2-02`,
  /** The registration certificate in `issuer_info`. */
  registrationCertificate: `${PROTOCOLS} Article 4(1), Annex I point 2 ISS-MDATA-REG_CERT-4.2.3-04, clause 4.2.3 ISS-MDATA-REG_CERT-4.2.3-01, ISS-MDATA-REG_CERT-4.2.3-05, ISS-MDATA-REG_CERT-4.2.3-06`,
  /** The reuse policy of a credential configuration. */
  reusePolicy: `${PROTOCOLS} Article 4(1), Annex I point 3 ISS-MDATA-EAA-REUSE-POL-4.2.4.2-09, clause 4.2.4.1 ISS-MDATA-EAA-REUSE-POL-4.2.4.1-01, clause 4.2.4.2 ISS-MDATA-EAA-REUSE-POL-4.2.4.2-03, ISS-MDATA-EAA-REUSE-POL-4.2.4.2-07, ISS-MDATA-EAA-REUSE-POL-4.2.4.2-11`,
  /** The embedded disclosure policy of a credential configuration. */
  disclosurePolicy: `${PROTOCOLS} Article 4(1), Annex I clause 4.2.5.2 ISS-MDATA-EBD-4.2.5.2-03`,
  /** The credential offer and the scheme that invokes the wallet. */
  offer: `${PROTOCOLS} Article 4(1), Annex I clause 4.1 GEN-REQ-4.1-02, GEN-REQ-4.1-06, clause 4.3 ISS-CRED-OFFER-4.3-01`,
  /** The Wallet Instance Attestation a Provider receives at the pushed authorization request and at the token request. */
  walletAttestation: `${PROTOCOLS} Article 4(3)(b), Annex I clause 4.4.3 AUTH-REQ-PROC-4.4.3-01, AUTH-REQ-PROC-4.4.3-02, AUTH-REQ-PROC-4.4.3-03, clause 4.5.2 TOKEN-REQ-PROC-4.5.2-01, TOKEN-REQ-PROC-4.5.2-02, TOKEN-REQ-PROC-4.5.2-03`,
  /** The key attestation a Provider receives in the credential request. */
  keyAttestation: `${PROTOCOLS} Article 4(3)(b), Annex I clause 4.6.2.1 CRED-REQ-PROC-4.6.2.1-01, CRED-REQ-PROC-4.6.2.1-02, CRED-REQ-PROC-4.6.2.1-03, clause 4.6.2.2 CRED-REQ-PROC-4.6.2.2-01`,
  /** The proof of possession in the credential request, and the key the credential is bound to. */
  proof: `${PROTOCOLS} Article 4(1), Annex I clause 4.6.2.1 CRED-REQ-PROC-4.6.2.1-02, CRED-REQ-PROC-4.6.2.1-03, CRED-REQ-PROC-4.6.2.1-05`,
  /** One credential per attested key, no two bound to the same key. */
  batch: `${PROTOCOLS} Article 4(1), Annex I clause 4.6.2.1 CRED-REQ-PROC-4.6.2.1-04, CRED-REQ-PROC-4.6.2.1-05, CRED-REQ-PROC-4.6.2.1-06, clause 4.6.2.2 CRED-REQ-PROC-4.6.2.2-02, CRED-REQ-PROC-4.6.2.2-03, CRED-REQ-PROC-4.6.2.2-04`,
  /** No server retrieval: Annex II, point (8), names the Providers. */
  noServerRetrieval: `${PROTOCOLS} Article 5(1), Annex II point (8) ISO/IEC 18013-SUPPORT-01`,
  /** Encrypted credential requests and responses: the content encryption algorithms of clause 5. */
  encryption: `${PROTOCOLS} Article 4(1), Annex I clause 4.1 GEN-REQ-4.1-02, clause 5 CRYPTO-5-01`,
} as const;

/** Implementing Regulation (EU) 2024/2979 (integrity and core functionalities), as amended: Article 8 with Annex II. */
export const coreFunctions = {
  /** The status reference a credential carries. */
  status: (format: CitedFormat) =>
    format === 'dc+sd-jwt'
      ? `${FUNCTIONS} Article 8, Annex II point (2) EAA-4.2.11.1-06, point (5) EAA-5.2.10.1-06`
      : `${FUNCTIONS} Article 8, Annex II point (6) EAA-6.2.10.1-01.2, EAA-6.2.10.1-05, EAA-6.2.10.1-13.1`,
  /** The Status List Token a credential names: in JWT format for an SD-JWT VC, the MSO revocation list in CWT format for an mdoc. */
  statusListToken: (format: CitedFormat) =>
    format === 'dc+sd-jwt'
      ? `${FUNCTIONS} Article 8, Annex II point (1) (Token Status List draft-20), point (5) EAA-5.2.10.1-06`
      : `${FUNCTIONS} Article 8, Annex II point (6) EAA-6.2.10.1-05, EAA-6.2.10.1-06.2.1, EAA-6.2.10.1-07, EAA-6.2.10.1-08`,
  /** The certificate an MSO names as the trust anchor of its revocation list. */
  statusListCertificate: `${FUNCTIONS} Article 8, Annex II point (6) EAA-6.2.10.1-06, EAA-6.2.10.1-06.1, EAA-6.2.10.1-06.1.1`,
  /** The identifier list of an mdoc. */
  identifierList: `${FUNCTIONS} Article 8, Annex II point (6) EAA-6.2.10.1-01.1, EAA-6.2.10.1-05, EAA-6.2.10.1-06.2.1, EAA-6.2.10.1-08, EAA-6.2.10.1-09, EAA-6.2.10.1-10.1`,
  /** A Relying Party that checks the status of an mdoc supports both mechanisms. */
  bothMechanisms: `${FUNCTIONS} Article 8, Annex II point (6) EAA-6.2.10.1-02, EAA-6.2.10.1-05.1`,
  /** A credential without a status reference: revocation is not required for a validity period of 24 hours or less. */
  shortLived: (format: CitedFormat) =>
    format === 'dc+sd-jwt' ? `${FUNCTIONS} Article 8, Annex II point (3) EAA-4.2.13-03` : `${FUNCTIONS} Article 8, Annex II point (3) EAA-4.2.13-03, point (6) EAA-6.2.10.1-02.1`,
  /** The technical validity period of a credential. */
  validity: (format: CitedFormat) =>
    format === 'dc+sd-jwt'
      ? `${FUNCTIONS} Article 8, Annex II clause 5.2.7.1 EAA-5.2.7.1-01, EAA-5.2.7.1-03`
      : `${FUNCTIONS} Article 8, Annex II clause 6.2.7.1 EAA-6.2.7.1-01, EAA-6.2.7.1-02`,
  /** The key a credential is bound to. */
  keyBinding: (format: CitedFormat) =>
    format === 'dc+sd-jwt' ? `${FUNCTIONS} Article 8, Annex II clause 5.5 EAA-5.5-01, EAA-5.5-02` : `${FUNCTIONS} Article 8, Annex II clause 6.5 EAA-6.5-01, EAA-6.5-02`,
  /** What a Provider that issues a credential in both formats states about its status: the reference, the values and the list. */
  revocation: `${FUNCTIONS} Article 8, Annex II point (2) EAA-4.2.11.1-06, EAA-4.2.11.1-06.1, point (5) EAA-5.2.10.1-06, point (6) EAA-6.2.10.1-02, EAA-6.2.10.1-03, EAA-6.2.10.1-04, EAA-6.2.10.1-07, EAA-6.2.10.1-08`,
  /** The mechanism a published status list follows. */
  statusListMechanism: `${FUNCTIONS} Article 8, Annex II point (1) (Token Status List draft-20), point (6) EAA-6.2.10.1-02.2.2`,
  /** The validity period of an issued credential in both formats, and when it needs no status reference. */
  issuedValidity: `${FUNCTIONS} Article 8, Annex II point (3) EAA-4.2.13-03, point (6) EAA-6.2.10.1-02.1, clause 5.2.7.1 EAA-5.2.7.1-01, EAA-5.2.7.1-03, clause 6.2.7.1 EAA-6.2.7.1-01, EAA-6.2.7.1-02`,
  /** An issued credential in both formats: what it is, its selective disclosure and the key it is bound to. */
  issuedCredential: `${FUNCTIONS} Article 8, Annex II clause 5.1 EAA-5.1-01, clause 5.4.1.1 EAA-5.4.1.1-01, clause 5.5 EAA-5.5-01, clause 6.1 EAA-6.1-01, EAA-6.1-07, clause 6.5 EAA-6.5-01`,
  /** Article 6(2) with Annex Ib, point 2(b): what an authorisation server verifies of a wallet instance attestation. */
  walletInstanceAttestation: `${FUNCTIONS} Article 6(2), Annex Ib point 2(b) TR-WIA-4, TR-WIA-4.1, TR-WIA-4.2, TR-WIA-4.3`,
  /** Article 6(2) with Annex Ib, point 2(b): what the metadata of a credential issuer says about key attestations. */
  keyAttestationMetadata: `${FUNCTIONS} Article 6(2), Annex Ib point 2(b) TR_KA-4, TR_KA-4.1`,
  /** Article 6(2) with Annex Ib, point 2(b): what a credential issuer verifies of a key attestation. */
  keyAttestation: `${FUNCTIONS} Article 6(2), Annex Ib point 2(b) TR_KA-5, TR_KA-6, TR_KA-6.1, TR_KA-7`,
  /** The same for a PID Provider, with TR_KA-8, which names "a provider of person identification data" only: a PID is bound to a key of a key attestation that mentions a WSCD. */
  pidKeyAttestation: `${FUNCTIONS} Article 6(2), Annex Ib point 2(b) TR_KA-5, TR_KA-6, TR_KA-6.1, TR_KA-7, TR_KA-8`,
} as const;
