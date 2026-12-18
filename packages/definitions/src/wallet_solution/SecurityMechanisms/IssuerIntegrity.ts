// RP_WS_SM_IssuerIntegrity: the authenticity of the presented credential. The Relying Party verifies the issuer's
// signature with an agreed algorithm and key, the type of the credential, its disclosures (SD-JWT VC) or value digests
// (mdoc), and the certificate path of the signer. `RP_WS_SM_IssuerIntegrity_035_UF` (signing certificate revoked by a
// CRL) is not written: the check is optional (catalogue ICS-16), and the CRLs the harness serves list no certificate.
// `_016_UF` to `_018_UF`, `_029_UF` and `_038_UF` to `_042_UF` come from the negative vectors of issue 10.
import {
  acc,
  all,
  comments,
  defineTestCase,
  type FaultId,
  type FormatWording,
  faultInfo,
  formats,
  type IcsCondition,
  ics,
  keyFetchRecorded,
  protocols,
  recorded,
  PID,
  pid,
  policyCheck,
  positiveControlOf,
  preconditions,
  presentation,
  presentationStep,
  type Relevancy,
  rej,
  relevancy,
  scenario,
  type StepDefinition,
  step,
  testCaseId,
} from '@eudi-pcaf/core';
import { oidf } from './binding';

const sdJwtVc = formats.sdJwtVc;
const mdoc = formats.mdoc;

const SD_JWT = ['[RFC9901] section 7.1', '[SD-JWT VC draft-28] section 2.5'];
const MSO = ['[ISO/IEC 18013-5] section 9.1.2, 9.3.1'];

interface IssuerIntegrityCase {
  number: number;
  variant?: 'a' | 'b';
  format: FormatWording;
  unhappyFlow?: boolean;
  objective: string;
  references: string[];
  relevancy?: Relevancy;
  steps: StepDefinition[];
  preconditions?: string[];
  comments?: string[];
  /** ICS items the test case depends on besides the credential format. */
  profile?: IcsCondition[];
}

const issuerIntegrity = (testCase: IssuerIntegrityCase) =>
  defineTestCase({
    id: testCaseId('WS', 'SM', 'IssuerIntegrity', testCase.number, testCase.variant ?? '', testCase.unhappyFlow ?? true),
    objective: testCase.objective,
    references: [...testCase.references, protocols.response(testCase.format.credentialFormat)],
    profile: [testCase.format.profile, ...(testCase.profile ?? [])],
    relevancy: testCase.relevancy ?? relevancy.genericRequired,
    technology: [testCase.format.technology],
    preconditions: [...preconditions.base, preconditions.control(positiveControlOf(testCase.format)), ...(testCase.preconditions ?? [])],
    control: positiveControlOf(testCase.format),
    steps: testCase.steps,
    comments: [...(testCase.comments ?? []), comments.flow],
  });

/** A presentation of `default_credential_pid` with a credential fault, rejected. */
const rejected = (fault: FaultId): StepDefinition => step({ ...presentationStep.credentialFault(fault), expect: rej() });

/** A presentation of `default_credential_pid` with a credential fault whose outcome is recorded (`INFO`). */
const record = (fault: FaultId): StepDefinition => step({ ...presentationStep.credentialFault(fault), expect: recorded() });

/** A presentation of a variant of `default_credential_pid` that every Relying Party, or one that declares it, accepts. */
const accepted = (fault: FaultId): StepDefinition =>
  step({
    ...presentationStep.credentialFault(fault),
    expect: acc({ credential: faultInfo(fault).issuer ? `${PID} issued by \`${faultInfo(fault).issuer}\`` : PID }),
  });

/** A credential fault that offers a remote key reference: rejected, and whether the reference was followed is recorded. */
const rejectedWithKeyReference = (fault: FaultId): StepDefinition =>
  step({ ...presentationStep.credentialFault(fault), expect: all(rej(), keyFetchRecorded()) });

const KEY_REFERENCE_COMMENT =
  'The URL of the key reference is one of the Test Status Provider, which serves nothing there and logs every request. Whether the Relying Party requested it is recorded without a verdict: [SD-JWT VC draft-28] section 8.3 advises Verifiers not to follow remote references to key material in `cnf`, [RFC8725] section 3.10 warns that blindly following `jku` or `x5u` can lead to server-side request forgery, and no specification forbids the request.';

/** The fault of a path objective in the format of the test case: `credential.<name>` or `mdoc.<name>`. */
const faultOf = (format: FormatWording, name: string) => `${format === sdJwtVc ? 'credential' : 'mdoc'}.${name}` as FaultId;

/** A valid PID of `PP-I`, whose signing certificate is issued by its intermediate CA. */
const validOfPpI = (format: FormatWording) =>
  step({
    ...presentationStep.credentialVariant('it is issued by `PP-I`, whose signing certificate is issued by its intermediate CA `CA-PP-I-INT`', {
      credential: pid.of(format.credentialFormat, { issuer: 'PP-I' }),
    }),
    expect: acc({ credential: `${PID} issued by \`PP-I\`` }),
  });

const pathReferences = (format: FormatWording) => [
  '[RFC5280] section 6.1',
  // RFC 7515 section 4.1.6: "The recipient MUST validate the certificate chain according to RFC 5280" binds the `x5c`
  // of the SD-JWT VC to RFC 5280. The ISO/IEC 18013-5 clause was not available to the spec review of 2026-11-20.
  ...(format === sdJwtVc ? ['[RFC7515] section 4.1.6', '[SD-JWT VC draft-28] section 2.5', '[HAIP] section 6.1.1'] : ['[ISO/IEC 18013-5] section 9.3.1 (not verified)']),
];

/** The objectives of the certificate path, for both formats (IssuerIntegrity_030 to _037). */
const pathCases = (format: FormatWording) => {
  const name = format.name;
  const of = (number: number, objective: string, steps: StepDefinition[], extra: Partial<IssuerIntegrityCase> = {}) =>
    issuerIntegrity({ number, variant: format.letter, format, objective, references: pathReferences(format), steps, ...extra });
  const intermediateComment =
    'Step 1 shows that the Relying Party accepts a PID whose signing certificate is issued by an intermediate CA under a listed anchor, so the defect of the intermediate CA is the only difference in step 2.';
  return [
    of(30, `Verify that the Relying Party rejects a credential in ${name} format whose signing certificate has expired.`, [rejected(faultOf(format, 'signer-expired'))], {
      references: [...pathReferences(format), '[RFC5280] section 6.1.3'],
    }),
    of(31, `Verify that the Relying Party rejects a credential in ${name} format whose signing certificate is not yet valid.`, [
      rejected(faultOf(format, 'signer-not-yet-valid')),
    ]),
    of(32, `Verify that the Relying Party rejects a credential in ${name} format whose signing certificate is issued by an expired intermediate CA.`, [
      validOfPpI(format),
      rejected(faultOf(format, 'intermediate-expired')),
    ], { comments: [intermediateComment] }),
    of(33, `Verify that the Relying Party rejects a credential in ${name} format whose certificate chain lacks the intermediate CA between the signing certificate and the anchor.`, [
      validOfPpI(format),
      rejected(faultOf(format, 'intermediate-missing')),
    ], { comments: [intermediateComment] }),
    of(34, `Verify that the Relying Party rejects a credential in ${name} format whose signing certificate is issued by a certificate that is not a CA certificate.`, [
      validOfPpI(format),
      rejected(faultOf(format, 'issuer-not-ca')),
    ], { references: [...pathReferences(format), '[RFC5280] section 4.2.1.9'], comments: [intermediateComment] }),
    of(36, `Verify that the Relying Party rejects a credential in ${name} format signed with a key of a type or size outside the agreed cryptographic mechanisms.`, [
      rejected(faultOf(format, 'key-p192')),
      rejected(faultOf(format, 'key-rsa1024')),
    ], {
      relevancy: relevancy.specificRequired,
      references: [...pathReferences(format), '[ECCG ACM]', '[ARF] Annex 2, OIA_03'],
      comments: [
        `Step 1 changes only the key: the certificate holds a key on P-192 and the credential declares the algorithm of the valid credential (${format === sdJwtVc ? '`ES256`' : 'COSE -7, `ES256`'}), so a Relying Party that accepts it by its algorithm alone, without looking at the curve of the key, does not pass.${format === sdJwtVc ? ' In JOSE `ES256` means ECDSA on P-256 ([RFC7518] section 3.4), so the curve of the key and the meaning of the algorithm cannot be told apart further.' : ''}`,
        'Step 2 changes the key type and the algorithm together, because an RSA key cannot sign under an ECDSA algorithm: the credential declares RSASSA-PSS with SHA-256, the RSA signature scheme of [ECCG ACM]. For a Relying Party that accepts RSASSA-PSS the size of the modulus (1024 bits) is the only defect. A Relying Party that accepts no RSA algorithm rejects step 2 by its algorithm allow-list; that rejection is correct, and it does not show a check of the key size.',
      ],
    }),
    of(37, `Verify that the Relying Party rejects a credential in ${name} format whose signing certificate carries an unknown extension marked critical.`, [
      rejected(faultOf(format, 'critical-extension')),
    ], { references: [...pathReferences(format), '[RFC5280] section 4.2'] }),
    // Coverage audit of 2026-12-17 (catalogue section 8.6).
    of(43, `Verify that the Relying Party rejects a credential in ${name} format whose signing certificate carries a signature that the key of the trust anchor does not verify.`, [
      rejected(faultOf(format, 'signer-certificate-bitflip')),
      rejected(faultOf(format, 'signer-lookalike-ca')),
    ], {
      references: [...pathReferences(format), '[RFC5280] section 6.1.3'],
      comments: [
        'In both steps the certificate names the anchor `CA-PP-A` as its issuer, and the credential is validly signed with the key of the certificate. In step 1 the certificate is the valid one with a corrupted signature; in step 2 another CA with the subject name of the anchor signed it, so the issuer name and the authority key identifier match the anchor and only the signature on the certificate shows that the anchor did not issue it ([RFC5280] section 6.1.3 (a)(1)).',
      ],
    }),
    of(44, `Verify that the Relying Party rejects a credential in ${name} format whose certificate path is longer than the path length constraint of an intermediate CA allows.`, [
      accepted(faultOf(format, 'two-intermediates')),
      rejected(faultOf(format, 'path-length-exceeded')),
    ], {
      references: [...pathReferences(format), '[RFC5280] section 4.2.1.9, 6.1.4'],
      comments: [
        'Step 1 shows that the Relying Party accepts a path with two intermediate CA certificates under the anchor `CA-PP-I`, which allows two. In step 2 the second CA certificate is issued by `CA-PP-I-INT`, whose `pathLenConstraint` is 0, so that constraint is the only one the path exceeds ([RFC5280] section 6.1.4 (l) and (m)). The constraint of the anchor is not the subject: [RFC5280] section 6.2 leaves an implementation free to process or ignore the extensions of a self-signed trust anchor certificate.',
      ],
    }),
    of(45, `Verify that the Relying Party rejects a credential in ${name} format whose signing certificate is issued by a CA certificate whose key usage does not assert \`keyCertSign\`.`, [
      validOfPpI(format),
      rejected(faultOf(format, 'intermediate-no-key-cert-sign')),
    ], { references: [...pathReferences(format), '[RFC5280] section 4.2.1.3, 6.1.4'], comments: [intermediateComment, 'The intermediate CA certificate has `cA` true; [RFC5280] section 6.1.4 (n): "If a key usage extension is present, verify that the keyCertSign bit is set."'] }),
    of(46, `Verify that the Relying Party rejects a credential in ${name} format whose signing certificate is issued by an intermediate CA whose certificate is not yet valid.`, [
      validOfPpI(format),
      rejected(faultOf(format, 'intermediate-not-yet-valid')),
    ], { references: [...pathReferences(format), '[RFC5280] section 6.1.3'], comments: [intermediateComment] }),
    of(47, `Record whether the Relying Party accepts a credential in ${name} format whose signing certificate, under the right anchor, is a CA certificate, or has a key usage that does not assert \`digitalSignature\`.`, [
      record(faultOf(format, 'signer-is-ca')),
      record(faultOf(format, 'signer-no-digital-signature')),
      record(faultOf(format, 'signer-ca-flag')),
    ], {
      relevancy: relevancy.genericOptional,
      references: ['[RFC5280] section 4.2.1.3, 4.2.1.9', ...(format === sdJwtVc ? ['[RFC7515] section 4.1.6'] : ['[ISO/IEC 18013-5] Annex B (not verified)'])],
      comments: [
        'Informational (catalogue section 8.6): [RFC5280] section 4.2.1.3 says what the key usage bits mean and binds a relying party only for certificate and CRL signatures ("the subject public key MUST NOT be used to verify signatures on certificates or CRLs" without the bit), and section 4.2.1.9 only restricts the use of a key that is not a CA key. No sentence of [RFC5280] found requires a relying party to refuse a signature on other data made with a CA key, or with a key whose usage lacks `digitalSignature`. The certificate profiles (ISO/IEC 18013-5 Annex B, ETSI TS 119 412-6) bind the issuer.',
        'The certificate of step 1 differs from the valid signing certificate in two extensions (`cA` true, and a key usage with `keyCertSign` and `cRLSign`), as a CA certificate does. That of step 3 differs in `cA` alone, so a Relying Party that refuses step 1 and accepts step 3 looks at the key usage and not at `basicConstraints`.',
      ],
    }),
    of(48, `Record whether the Relying Party accepts a credential in ${name} format whose certificate chain carries its CA certificates in the wrong order.`, [
      accepted(faultOf(format, 'two-intermediates')),
      record(faultOf(format, 'chain-wrong-order')),
    ], {
      relevancy: relevancy.genericOptional,
      references: [...(format === sdJwtVc ? ['[RFC7515] section 4.1.6'] : ['[RFC9360] section 2', '[ISO/IEC 18013-5] section 9.1.2.4 (not verified)']), '[RFC5280] section 6.1'],
      comments: [
        `Step 1 presents the same path in the right order. Informational (catalogue section 8.6): ${format === sdJwtVc ? '[RFC7515] section 4.1.6 requires of the sender that each certificate certifies the one before it' : '[RFC9360] section 2 describes `x5chain` as ordered from the end-entity certificate to the certificate that signed it'}, and [RFC5280] section 6.1 validates a path that is given in order. No sentence found forbids a Relying Party to sort the certificates it received into a path before it validates it; the signing certificate stays the first one.`,
      ],
    }),
    of(49, `Record whether the Relying Party accepts a credential in ${name} format whose certificate chain also carries the certificate of the trust anchor.`, [
      record(faultOf(format, 'anchor-in-chain')),
    ], {
      relevancy: relevancy.genericOptional,
      references: format === sdJwtVc ? ['[HAIP] section 6.1.1', '[RFC7515] section 4.1.6'] : ['[ISO/IEC 18013-5] section 9.1.2.4 (not verified)', '[RFC9360] section 2'],
      comments: [
        format === sdJwtVc
          ? 'Informational (catalogue section 8.6): [HAIP] section 6.1.1 says "The X.509 certificate of the trust anchor MUST NOT be included in the `x5c` JOSE header of the SD-JWT VC", which binds the party that builds the SD-JWT VC. No sentence of [HAIP], [SD-JWT VC draft-28] or [RFC7515] requires the Relying Party to refuse such a credential; the path still ends in the anchor the Relying Party trusts. `IssuerIntegrity_005_UF` covers a chain that ends in a root the Relying Party does not trust.'
          : 'Informational (catalogue section 8.6): [HAIP] has no rule for the `x5chain` of an mdoc, and [ISO/IEC 18013-5] was not available to verify whether it forbids the IACA certificate in `x5chain` or requires the reader to refuse it; the path still ends in the anchor the Relying Party trusts. `IssuerIntegrity_026_UF` covers a chain that ends in a root the Relying Party does not trust.',
      ],
    }),
    // Follow-up of the coverage audit (catalogue section 8.11): `_043_UF` for the certificate of the intermediate CA.
    of(74, `Verify that the Relying Party rejects a credential in ${name} format whose signing certificate is issued by an intermediate CA whose certificate carries a signature that the key of the trust anchor does not verify.`, [
      validOfPpI(format),
      rejected(faultOf(format, 'intermediate-certificate-bitflip')),
      rejected(faultOf(format, 'intermediate-lookalike-ca')),
    ], {
      references: [...pathReferences(format), '[RFC5280] section 6.1.3'],
      comments: [
        intermediateComment.replace('step 2', 'steps 2 and 3'),
        '[RFC5280] section 6.1.3 (a)(1) requires of every certificate of the path, not only of the signing certificate: "The signature on the certificate can be verified using `working_public_key_algorithm`, the `working_public_key`, and the `working_public_key_parameters`." In both steps the signing certificate is validly signed by the intermediate CA and the credential by the signing certificate. In step 2 the certificate of `CA-PP-I-INT` is the valid one with a corrupted signature; in step 3 the intermediate CA certificate names the anchor `CA-PP-I` as its issuer, by issuer name and authority key identifier, and another CA with the subject name of the anchor signed it. `RP_WS_SM_IssuerIntegrity_043' + format.letter + '_UF` presents the same two defects in the signing certificate; a Relying Party that verifies only the signature on the first certificate of the chain passes that test case and fails this one.',
      ],
    }),
  ];
};

/**
 * `RP_WS_SM_IssuerIntegrity_065_UF` to `_068_UF`: the validity period of the signing certificate and of an
 * intermediate CA certificate at the boundary of the clock tolerance (coverage audit of 2026-12-17, catalogue section
 * 8.7). `_030_UF` to `_032_UF` and `_046_UF` present certificates an hour or a day outside their period.
 */
const validityBoundaryCases = (format: FormatWording) => {
  const name = format.name;
  const references = [...pathReferences(format), '[RFC5280] section 6.1.3'];
  const of = (number: number, objective: string, steps: StepDefinition[], extra: Partial<IssuerIntegrityCase> = {}) =>
    issuerIntegrity({ number, variant: format.letter, format, objective, references, steps, ...extra });
  const PERIOD = '[RFC5280] section 6.1.3 (a)(2) requires of every certificate of the path: "The certificate validity period includes the current time." It names no tolerance.';
  return [
    of(65, `Verify that the Relying Party rejects a credential in ${name} format whose signing certificate has expired by just more than the declared clock tolerance.`, [
      rejected(faultOf(format, 'signer-expired-just')),
    ], {
      comments: [
        `${PERIOD} A Relying Party that applies its clock tolerance to certificates as well still finds the certificate expired.${format === mdoc ? ' The MSO was signed two days ago, within the validity period of the certificate.' : ''}`,
        comments.boundaryMargin,
      ],
    }),
    ...(format === sdJwtVc
      ? [
          issuerIntegrity({
            number: 66,
            format,
            objective: `Verify that the Relying Party rejects a credential in ${name} format whose signing certificate becomes valid only after the current time plus just more than the declared clock tolerance.`,
            references,
            steps: [rejected('credential.signer-not-yet-valid-just')],
            comments: [
              `${PERIOD} The objective has no counterpart for an mdoc: an MSO cannot be signed within a validity period that has not started, so such a credential is refused for its \`signed\` time ([ISO/IEC 18013-5] section 9.3.1, \`RP_WS_SM_IssuerIntegrity_028_UF\`) whatever tolerance the Relying Party applies to the certificate.`,
              comments.boundaryMargin,
            ],
          }),
        ]
      : []),
    of(67, `Verify that the Relying Party rejects a credential in ${name} format whose signing certificate is issued by an intermediate CA whose certificate is outside its validity period by just more than the declared clock tolerance.`, [
      validOfPpI(format),
      rejected(faultOf(format, 'intermediate-expired-just')),
      rejected(faultOf(format, 'intermediate-not-yet-valid-just')),
    ], {
      comments: [
        'Step 1 shows that the Relying Party accepts a PID whose signing certificate is issued by an intermediate CA under a listed anchor. In steps 2 and 3 the signing certificate is valid, and the certificate of the intermediate CA has expired, or is not yet valid.',
        PERIOD,
        comments.boundaryMargin,
      ],
    }),
    of(68, `Record whether the Relying Party accepts a credential in ${name} format whose signing certificate is outside its validity period by less than the declared clock tolerance.`, [
      record(faultOf(format, 'signer-expired-within-skew')),
      ...(format === sdJwtVc ? [record('credential.signer-not-yet-valid-within-skew')] : []),
    ], {
      relevancy: relevancy.genericOptional,
      profile: [ics.appliesClockTolerance],
      comments: [
        `Informational (catalogue section 8.7): ${PERIOD} The clock tolerance the Relying Party declares (ICS RP.P.4) is the leeway [RFC7519] permits for the time claims of a JWT; whether it also applies it to the validity period of a certificate is not declared, and both behaviours are defensible: the certificate is outside its period by half of \`T_skew\`, which the difference of two clocks can account for. The reference Relying Party applies no tolerance to certificates and rejects.`,
      ],
    }),
  ];
};

const JWS = ['[RFC7515] section 2, 4.1.1, 5.2, 7.1', '[RFC9901] section 7.1'];

/** The test cases of the coverage audit of 2026-12-17 on signatures and algorithms (catalogue section 8.6). */
function signatureCases() {
  return [
    issuerIntegrity({
      number: 50,
      format: sdJwtVc,
      objective:
        'Verify that the Relying Party rejects a credential in SD-JWT VC format whose Issuer-signed JWT is signed with a key other than the one its certificate chain certifies, whatever key or key reference its header offers besides `x5c`.',
      references: [...SD_JWT, '[HAIP] section 6.1.1', '[RFC7515] section 4.1.2, 4.1.3, 4.1.4, 4.1.5, 6', '[RFC8725] section 3.10'],
      steps: [
        rejected('credential.other-key'),
        rejected('credential.other-key-jwk'),
        rejectedWithKeyReference('credential.other-key-kid'),
        rejectedWithKeyReference('credential.other-key-jku'),
        rejectedWithKeyReference('credential.other-key-x5u'),
      ],
      comments: [
        'The signature is a valid `ES256` signature and the certificate chain is the valid one of `PP-A`: only the key differs. [HAIP] section 6.1.1 resolves the key of the Issuer from `x5c`, and [SD-JWT VC draft-28] section 2.5 requires the SD-JWT VC to be rejected when the key cannot be validated as that of the Issuer by a permitted mechanism. A Relying Party that takes the key from `jwk`, or retrieves it from `kid`, `jku` or `x5u`, accepts a credential anyone can sign.',
        KEY_REFERENCE_COMMENT,
      ],
    }),
    issuerIntegrity({
      number: 51,
      format: sdJwtVc,
      objective: 'Verify that the Relying Party rejects a credential in SD-JWT VC format whose Issuer-signed JWT has an empty signature while its header keeps the signature algorithm.',
      references: [...JWS, '[SD-JWT VC draft-28] section 2.5'],
      steps: [rejected('credential.signature-empty')],
      comments: ['`IssuerIntegrity_002_UF` covers the empty signature of an unsecured JWT (`alg` `none`); here the header is that of the valid credential.'],
    }),
    issuerIntegrity({
      number: 52,
      format: sdJwtVc,
      objective:
        'Verify that the Relying Party rejects a credential in SD-JWT VC format whose Issuer-signed JWT is not a well-formed JWS in compact serialization: a padded signature segment, two or four segments, or a header without `alg`.',
      references: JWS,
      steps: [rejected('credential.signature-padded'), rejected('credential.jws-two-segments'), rejected('credential.jws-four-segments'), rejected('credential.alg-missing')],
      comments: [
        '[RFC7515] section 2 defines base64url "with all trailing \'=\' characters omitted", and section 5.2 decodes each segment "following the restriction that no line breaks, whitespace, or other additional characters have been used"; section 7.1 defines the compact serialization as three segments, and section 4.1.1 requires the `alg` header parameter. In steps 1 and 4 the signature itself is valid, so a Relying Party that decodes leniently, or assumes `ES256`, accepts.',
      ],
    }),
    issuerIntegrity({
      number: 53,
      format: sdJwtVc,
      objective: 'Verify that the Relying Party rejects a credential in SD-JWT VC format whose Issuer-signed JWT declares an algorithm that does not fit the key of its signing certificate.',
      references: [...SD_JWT, '[RFC7518] section 3.4', '[RFC7515] section 5.2'],
      steps: [rejected('credential.alg-es384-p256')],
      comments: [
        '[RFC7518] section 3.4 defines `ES384` as ECDSA using P-384 and SHA-384, so the P-256 key of the signing certificate cannot make an `ES384` signature. Unlike the COSE algorithm -35 of `IssuerIntegrity_041_UF`, the JOSE algorithm names its curve, so this is a rejection and not a declared policy.',
      ],
    }),
    issuerIntegrity({
      number: 54,
      format: sdJwtVc,
      unhappyFlow: false,
      relevancy: relevancy.genericOptional,
      profile: [ics.acceptsSha384And512],
      objective: 'Verify that the Relying Party accepts a credential in SD-JWT VC format whose digests, and the `sd_hash` of its KB-JWT, are computed with SHA-384 or SHA-512.',
      references: ['[RFC9901] section 4.1.1, 4.3.1, 7.1', '[HAIP] section 8'],
      steps: [accepted('credential.sd-alg-sha384'), accepted('credential.sd-alg-sha512')],
      comments: [
        '[HAIP] section 8 requires SHA-256 of every entity and lets an ecosystem mandate further hash algorithms, so the test case applies to a Relying Party that declares SHA-384 and SHA-512 (ICS RP.P.15). The `sd_hash` uses the algorithm of `_sd_alg` ([RFC9901] section 4.3.1), so a Relying Party that verifies the disclosures with it and computes `sd_hash` with SHA-256 rejects.',
      ],
    }),
    issuerIntegrity({
      number: 55,
      format: sdJwtVc,
      objective: 'Verify that the Relying Party rejects a credential in SD-JWT VC format whose `_sd_alg` names no hash algorithm it knows.',
      references: ['[RFC9901] section 4.1.1, 7.1'],
      steps: [rejected('credential.sd-alg-unknown')],
      comments: [
        '[RFC9901] section 7.1 step 2d: "Check that the `_sd_alg` claim value is understood and the hash algorithm is deemed secure". The digests are those of the valid credential (SHA-256), so a Relying Party that ignores `_sd_alg` and assumes SHA-256 accepts. `IssuerIntegrity_012_UF` covers the insecure algorithms.',
      ],
    }),
    issuerIntegrity({
      number: 56,
      format: mdoc,
      objective: 'Verify that the Relying Party rejects a credential in mdoc format whose IssuerAuth is signed with a key other than the one its document signer certificate certifies.',
      references: MSO,
      steps: [rejected('mdoc.other-key')],
      comments: ['The signature is a valid `ES256` signature and `x5chain` carries the valid document signer certificate of `PP-A`: only the key differs.'],
    }),
    issuerIntegrity({
      number: 57,
      format: mdoc,
      objective: 'Verify that the Relying Party rejects a credential in mdoc format whose IssuerAuth carries an empty signature or `nil` in place of the signature, while its protected header keeps the signature algorithm.',
      references: [...MSO, '[RFC9052] section 4.2, 4.4'],
      steps: [rejected('mdoc.signature-empty'), rejected('mdoc.signature-nil')],
    }),
    issuerIntegrity({
      number: 58,
      format: mdoc,
      objective:
        'Verify that the Relying Party rejects a credential in mdoc format whose IssuerAuth is a MAC keyed with the public key of the document signer instead of a signature, and record whether it accepts an IssuerAuth whose protected header carries no `alg`: no `alg` at all, or `alg` in the unprotected header only.',
      references: [...MSO, '[RFC9052] section 3.1, 4.4, 6.3', '[RFC8725] section 3.1, 3.2'],
      steps: [rejected('mdoc.issuer-auth-mac0-public-key'), record('mdoc.issuer-auth-no-alg'), record('mdoc.issuer-auth-alg-unprotected')],
      comments: [
        'Step 1 is the counterpart of `HS256` keyed with the public key (`IssuerIntegrity_002_UF`): IssuerAuth is an untagged array, so a `COSE_Mac0` differs from the `COSE_Sign1` only in `alg`, and a Relying Party that selects the verification by `alg` and keys it with the certificate accepts a credential anyone can make. The issuer signature of an mdoc is to be verified with the key of the document signer certificate ([ISO/IEC 18013-5] section 9.3.1), and an HMAC is no signature of that key.',
        'Steps 2 and 3 are informational (catalogue section 8.6). The signature is a valid `ES256` signature of the document signer over an empty protected header, so a Relying Party that assumes `ES256`, or reads `alg` from the unprotected header, accepts. [RFC9052] section 3.1 says of `alg` that it "MUST be authenticated where the ability to do so exists", by the protected header or externally supplied data, and [ISO/IEC 18013-5] section 9.1.2.4 (not verified) puts it in the protected header; both describe the message, and no sentence of [RFC9052] says what a recipient does with a `COSE_Sign1` that lacks it there. Unlike a JWS, whose `alg` "MUST be present" and processed ([RFC7515] section 4.1.1), the outcome is therefore recorded; refusing both is the hardened behaviour.',
      ],
    }),
    issuerIntegrity({
      number: 59,
      format: mdoc,
      relevancy: relevancy.specificRequired,
      objective: 'Verify that the Relying Party rejects a credential in mdoc format whose issuer signature uses an algorithm outside the agreed cryptographic mechanisms.',
      references: [...MSO, '[ECCG ACM]', '[HAIP] section 7', '[ARF] Annex 2, OIA_03'],
      steps: [rejected('mdoc.es256k')],
      comments: ['The counterpart of `IssuerIntegrity_003_UF` for an mdoc: the document signer certificate is issued under the anchor of `PP-A` for a key on secp256k1.'],
    }),
    issuerIntegrity({
      number: 60,
      format: mdoc,
      objective: 'Verify that the Relying Party rejects a credential in mdoc format without the certificate chain of its document signer.',
      references: MSO,
      steps: [rejected('mdoc.no-x5chain')],
      comments: ['The counterpart of `IssuerIntegrity_004_UF` for an mdoc. `x5chain` is in the unprotected header, so the signature of the IssuerAuth stays valid.'],
    }),
    issuerIntegrity({
      number: 61,
      format: mdoc,
      objective: 'Verify that the Relying Party rejects a credential in mdoc format signed with a self-signed document signer certificate.',
      references: [...MSO, '[ARF] Annex 2, OIA_12'],
      steps: [rejected('mdoc.self-signed')],
      comments: ['The counterpart of `IssuerIntegrity_006_UF` for an mdoc. The certificate has the extensions of a document signer certificate, so the missing issuer is its only defect.'],
    }),
    issuerIntegrity({
      number: 62,
      format: mdoc,
      unhappyFlow: false,
      relevancy: relevancy.genericOptional,
      profile: [ics.acceptsSha384And512],
      objective: 'Verify that the Relying Party accepts a credential in mdoc format whose value digests are computed with SHA-384 or SHA-512.',
      references: ['[ISO/IEC 18013-5] section 9.1.2.5 (not verified)', '[HAIP] section 8'],
      steps: [accepted('mdoc.digest-sha384'), accepted('mdoc.digest-sha512')],
      comments: [
        '[HAIP] section 8 requires SHA-256 of every entity and lets an ecosystem mandate further hash algorithms, so the test case applies to a Relying Party that declares SHA-384 and SHA-512 (ICS RP.P.15).',
      ],
    }),
    issuerIntegrity({
      number: 63,
      format: mdoc,
      objective: 'Verify that the Relying Party rejects a credential in mdoc format whose MSO names a `digestAlgorithm` it does not know.',
      references: [...MSO, '[HAIP] section 8'],
      steps: [rejected('mdoc.digest-algorithm-unknown')],
      comments: [
        'The value digests are those of the valid credential (SHA-256), so a Relying Party that ignores `digestAlgorithm` and assumes SHA-256 accepts; the digests are to be computed with the algorithm the MSO names ([ISO/IEC 18013-5] section 9.3.1). `IssuerIntegrity_024_UF` covers the insecure SHA-1.',
      ],
    }),
    issuerIntegrity({
      number: 64,
      format: mdoc,
      unhappyFlow: false,
      relevancy: relevancy.genericOptional,
      profile: [ics.acceptsEsp256],
      objective: 'Verify that the Relying Party accepts a credential in mdoc format whose IssuerAuth declares the COSE algorithm -9 (`ESP256`).',
      references: ['[HAIP] section 7', '[RFC9864] section 2.1', '[ISO/IEC 18013-5] section 9.1.2 (not verified)'],
      steps: [accepted('mdoc.issuer-auth-esp256')],
      comments: [
        '[HAIP] section 7 requires ECDSA with P-256 and SHA-256 as "COSE algorithm identifier -7 or -9, as applicable"; [RFC9864] section 2.1 defines -9 (`ESP256`) as ECDSA using the P-256 curve and SHA-256. Which of the two identifiers applies to an mdoc is not stated, so the test case applies to a Relying Party that declares -9 (ICS RP.P.16). `DeviceBinding_025` presents a device signature under -9.',
      ],
    }),
  ];
}

/** ICS RP.P.13: the Relying Party rejects a signing certificate that does not name `iss`. */
const namesIssuer = (fault: FaultId): StepDefinition =>
  step({
    ...presentationStep.credentialFault(fault),
    expect: policyCheck(
      'RP.P.13',
      'rejects a credential in SD-JWT VC format whose signing certificate does not name its `iss` by a `uniformResourceIdentifier` SAN equal to `iss` or, when the certificate has no URI SAN, by a `dNSName` SAN equal to the host of `iss`, in ASCII and lower case and with the port only when it is not the default port of the scheme, as a URL parser gives it',
    ),
  });

/** The test cases of the negative vectors of issue 10 that had no row. */
function issue10Cases() {
  const namesIssuerReferences = ['[SD-JWT VC draft-28] section 2.5, 7.3', '[RFC5280] section 4.2.1.6'];
  const namesIssuerComment =
    "[SD-JWT VC draft-28] section 2.5 makes the Issuer the subject of the end-entity certificate and requires the SD-JWT VC to be rejected when the key cannot be validated as the Issuer's. Of `iss` it says that the claim \"is not authenticated by this mechanism\" and that \"a recipient MAY reject an SD-JWT VC whose iss value is not bound to the end-entity certificate according to its policy\"; as a binding it names \"a Subject Alternative Name (Section 4.2.1.6 of [RFC5280]) or a configured mapping\", without saying how the two are compared. So the check is a policy of the Relying Party, declared in ICS RP.P.13, and the comparison is the one of this test suite. A certificate names `iss` by a URI subject alternative name equal to it, or, when it names no URI, by a DNS name equal to the host of `iss`, in ASCII and lower case and with the port only when it is not the default port of the scheme, as a URL parser gives it.";
  return [
    issuerIntegrity({
      number: 16,
      format: sdJwtVc,
      objective: 'Verify that the Relying Party rejects a credential in SD-JWT VC format whose Issuer-signed JWT marks as critical a header parameter that the Relying Party does not understand.',
      references: ['[RFC7515] section 4.1.11', ...SD_JWT],
      steps: [rejected('credential.crit-unknown')],
      comments: ['`IssuerIntegrity_037_UF` covers an unknown critical extension of the signing certificate; this test case covers the `crit` header parameter of the JWS.'],
    }),
    issuerIntegrity({
      number: 17,
      format: sdJwtVc,
      objective:
        'Record whether the Relying Party accepts a credential in SD-JWT VC format whose `exp` claim is in a disclosure instead of the Issuer-signed JWT.',
      references: ['[SD-JWT VC draft-28] section 2.2.2.3', '[RFC9901] section 9.7'],
      relevancy: relevancy.genericOptional,
      steps: [
        step({
          ...presentationStep.credentialFault('credential.exp-disclosed'),
          expect: { codes: ['INFO'], text: 'Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.' },
        }),
      ],
      comments: [
        'Informational (catalogue section 8.4): [SD-JWT VC draft-28] section 2.2.2.3 forbids the Issuer to put `exp` in a disclosure, and no sentence of [SD-JWT VC draft-28] or [RFC9901] requires the Relying Party to refuse the credential. [RFC9901] section 9.7 requires that Verifiers "ensure that all claims they deem necessary for checking the validity of an SD-JWT in the given context are present (or disclosed, respectively)".',
      ],
    }),
    issuerIntegrity({
      number: 18,
      format: sdJwtVc,
      objective:
        'Record whether the Relying Party accepts a credential in SD-JWT VC format whose `iss` claim is in a disclosure instead of the Issuer-signed JWT.',
      references: ['[SD-JWT VC draft-28] section 2.2.2.3', '[RFC9901] section 9.7'],
      relevancy: relevancy.genericOptional,
      steps: [
        step({
          ...presentationStep.credentialFault('credential.iss-disclosed'),
          expect: { codes: ['INFO'], text: 'Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.' },
        }),
      ],
      comments: [
        'Informational (catalogue section 8.4): [SD-JWT VC draft-28] section 2.2.2.3 forbids the Issuer to put `iss` in a disclosure, and no sentence of [SD-JWT VC draft-28] or [RFC9901] requires the Relying Party to refuse the credential. [RFC9901] section 9.7 requires that Verifiers "ensure that all claims they deem necessary for checking the validity of an SD-JWT in the given context are present (or disclosed, respectively)".',
      ],
    }),
    issuerIntegrity({
      number: 29,
      format: mdoc,
      objective: 'Record whether the Relying Party accepts a credential in mdoc format whose IssuerAuth lists in `crit` a header parameter that the Relying Party does not understand.',
      references: ['[RFC9052] section 3.1', '[ISO/IEC 18013-5] section 9.1.2 (not verified)'],
      relevancy: relevancy.genericOptional,
      steps: [
        step({
          ...presentationStep.credentialFault('mdoc.issuer-auth-crit-unknown'),
          expect: { codes: ['INFO'], text: 'Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.' },
        }),
      ],
      comments: [
        'Informational (catalogue section 8.4): [RFC9052] section 3.1 says that `crit` lists the header parameters an application processing the message "is required to understand", but no sentence of [RFC9052] says what a recipient does with a listed parameter it does not understand; the one fatal error it names, a listed label whose header parameter is not in the protected bucket, does not arise here. [ISO/IEC 18013-5] was not verified.',
      ],
    }),
    issuerIntegrity({
      number: 38,
      format: sdJwtVc,
      relevancy: relevancy.genericOptional,
      objective:
        "Verify that the Relying Party handles a credential in SD-JWT VC format whose signing certificate, issued under the right anchor, names another issuer's URI instead of the credential's `iss`, as it declares.",
      references: namesIssuerReferences,
      steps: [namesIssuer('credential.signer-names-other-issuer')],
      comments: [namesIssuerComment],
    }),
    issuerIntegrity({
      number: 39,
      format: sdJwtVc,
      relevancy: relevancy.genericOptional,
      objective:
        "Verify that the Relying Party handles a credential in SD-JWT VC format whose signing certificate, issued under the right anchor, names only the DNS name of another host instead of the credential's `iss` or its host, as it declares.",
      references: namesIssuerReferences,
      steps: [namesIssuer('credential.signer-names-other-host')],
      comments: [namesIssuerComment],
    }),
    issuerIntegrity({
      number: 40,
      format: sdJwtVc,
      relevancy: relevancy.genericOptional,
      objective:
        "Verify that the Relying Party handles a credential in SD-JWT VC format whose signing certificate, issued under the right anchor, names another issuer's URI and the host of the credential's `iss`, as it declares: the URI decides, not the host.",
      references: namesIssuerReferences,
      steps: [namesIssuer('credential.signer-uri-beats-host')],
      comments: [namesIssuerComment],
    }),
    issuerIntegrity({
      number: 41,
      format: mdoc,
      relevancy: relevancy.genericOptional,
      objective:
        "Verify that the Relying Party handles a credential in mdoc format whose IssuerAuth declares `ES384` (-35) and is signed with SHA-384 by the document signer's P-256 key, as it declares.",
      references: ['[RFC9053] section 2.1', '[RFC9864] section 2.1, 4.2.2, 4.4, 7', '[ISO/IEC 18013-5] section 9.1.2 (not verified)'],
      steps: [
        step({
          ...presentationStep.credentialFault('mdoc.issuer-auth-es384-p256'),
          expect: policyCheck('RP.P.14', 'rejects a credential in mdoc format whose IssuerAuth declares `ES384` (-35) over a P-256 document signer key'),
        }),
      ],
      comments: [
        '[RFC9053] section 2.1 only suggests that SHA-384 be used with P-384, and [RFC9864] section 2.1 calls `ES384` polymorphic, since it does not name a curve; section 4.2.2 deprecates it, which section 4.4 defines as a SHOULD for new deployments. [RFC9864] section 7 says "A cryptographic key MUST be used with only a single algorithm unless the use of the same key with different algorithms is proven secure.", and the document signer key also signs `ES256` in `RP_WS_IA_MainInteraction_001b`. To hold a key to one algorithm, section 7 recommends the algorithm parameter of a JSON Web Key or a COSE Key "unless there exists some other mechanism for ensuring that the key is used as intended", and names no other mechanism for a signing key; this key comes in an X.509 certificate in `x5chain`, which is neither, so section 7 does not tell the Relying Party which one algorithm the key has. This test case reads the MUST as one the Relying Party can apply only through such a mechanism. [ISO/IEC 18013-5] was not verified, so ICS RP.P.14 declares whether the Relying Party refuses `ES384` over a P-256 key. `IssuerIntegrity_042_UF` presents a signature made the same way under the fully specified `ESP384`.',
      ],
    }),
    issuerIntegrity({
      number: 42,
      format: mdoc,
      objective:
        "Verify that the Relying Party rejects a credential in mdoc format whose IssuerAuth declares `ESP384` (-51), which is ECDSA on P-384 with SHA-384, and is signed by the document signer's P-256 key.",
      references: ['[RFC9864] section 2.1', '[RFC9360] section 5', '[ISO/IEC 18013-5] section 9.1.2 (not verified)'],
      steps: [rejected('mdoc.issuer-auth-esp384-p256')],
      comments: [
        '[RFC9864] section 2.1 defines `ESP384` as ECDSA using the P-384 curve and SHA-384, and [RFC9360] section 5 requires the key in a certificate to be checked against the algorithm to be used, so the P-256 key of the document signer does not fit it.',
      ],
    }),
  ];
}

/** A presentation in the format the credential query does not ask for (`vp-token.other-format-…`), rejected. */
const otherFormat = (format: FormatWording, fault: FaultId): StepDefinition => {
  const presented = format === sdJwtVc ? mdoc : sdJwtVc;
  return step({
    text: scenario.presentation(faultInfo(fault).text),
    run: presentation({
      query: faultInfo(fault).query ?? 'default_query_pid',
      credential: pid.of(presented.credentialFormat),
      response: { faults: [fault] },
    }),
    expect: rej(),
  });
};

/**
 * The type and the issuer claim of an SD-JWT VC, and the format of the presentation against that of its credential
 * query (coverage audit of 2026-12-18, catalogue section 8.9).
 */
const receivedCases = () => [
  ...([sdJwtVc, mdoc] as const).map((format) =>
    issuerIntegrity({
      number: 69,
      variant: format.letter,
      format,
      objective: `Verify that the Relying Party rejects a presentation of a credential in ${format === sdJwtVc ? 'mdoc' : 'SD-JWT VC'} format that is returned for a credential query asking for ${format.name} format.`,
      references: ['[OpenID4VP] section 6.1, 8.1, 8.6'],
      steps: [otherFormat(format, format === sdJwtVc ? 'vp-token.other-format-mdoc' : 'vp-token.other-format-sd-jwt')],
      comments: [
        'The presentation is valid in its own format and bound to the request: a Relying Party that requested that format would accept it. Its format is the only thing that does not match the credential query ([OpenID4VP] section 8.6: the Verifier checks each Presentation "according to the specific Credential Format requested").',
        `The Relying Party need not request credentials in ${format === sdJwtVc ? 'mdoc' : 'SD-JWT VC'} format for this test case: the Conformance Wallet returns one unasked.`,
      ],
    }),
  ),
  issuerIntegrity({
    number: 70,
    format: sdJwtVc,
    objective: 'Verify that the Relying Party rejects a credential in SD-JWT VC format whose `vct` claim is missing or is not a string.',
    references: ['[SD-JWT VC draft-28] section 2.2.2.1, 2.2.2.3', '[OpenID4VP] section 8.6, B.3'],
    steps: [rejected('credential.vct-missing'), rejected('credential.vct-number'), rejected('credential.vct-array')],
    comments: [
      'In the third step the array holds the requested type: a Relying Party that converts the claim to a string before comparing it with `vct_values`, or that tests membership loosely, accepts it.',
    ],
  }),
  issuerIntegrity({
    number: 71,
    format: sdJwtVc,
    unhappyFlow: false,
    relevancy: relevancy.genericUndefined,
    objective: 'Record how the Relying Party handles a credential in SD-JWT VC format that carries no `iss` claim.',
    references: ['[SD-JWT VC draft-28] section 2.2.2.3, 2.5', '[HAIP] section 6.1.1', '[RFC9901] section 7.1, 9.7'],
    steps: [record('credential.iss-missing')],
    comments: [
      'Informational (catalogue section 8.12). The `iss` claim is optional ([SD-JWT VC draft-28] section 2.2.2.3), and the key that verifies the Issuer-signed JWT is that of the certificate in `x5c` ([HAIP] section 6.1.1), whose subject is then the issuer of the credential ([SD-JWT VC draft-28] section 2.5). A Relying Party that compares `iss` with the signing certificate (ICS RP.P.13) has nothing to compare here, and one that takes the issuer from the certificate accepts the credential.',
      'These clauses bind the issuer and say where the key comes from; none requires a Verifier to accept a credential without `iss`. [RFC9901] section 9.7 leaves to the Verifier which claims it deems "necessary for checking the validity of an SD-JWT in the given context", as for a credential without `exp` or `iat` (`RP_WS_SM_Validity_025`), so a Relying Party that requires `iss` and rejects conforms as well. The outcome is recorded.',
    ],
  }),
  issuerIntegrity({
    number: 72,
    format: sdJwtVc,
    relevancy: relevancy.genericOptional,
    objective: 'Record whether the Relying Party accepts a credential in SD-JWT VC format whose `iss` claim is not a string.',
    references: ['[RFC7519] section 4.1.1', '[SD-JWT VC draft-28] section 2.2.2.3'],
    steps: [record('credential.iss-number')],
    comments: [
      '[RFC7519] section 4.1.1 defines the value of `iss` as a string and leaves the processing of the claim to the application; no clause was found that requires a Relying Party to refuse a credential for it (catalogue section 8.9). A Relying Party that compares `iss` with the signing certificate (ICS RP.P.13) refuses it because the certificate names another value.',
    ],
  }),
  // Coverage audit of 2026-12-18 (catalogue section 8.10).
  issuerIntegrity({
    number: 73,
    format: sdJwtVc,
    relevancy: relevancy.genericUndefined,
    objective: 'Record whether the Relying Party accepts a credential in SD-JWT VC format whose `typ` header is the media type with its `application/` prefix.',
    references: ['[SD-JWT VC draft-28] section 2.2.1', '[RFC7515] section 4.1.9'],
    steps: [record('credential.typ-application-prefix')],
    comments: [
      'Informational (catalogue section 8.10): [SD-JWT VC draft-28] section 2.2.1 says of the `typ` header parameter that its "value MUST use `dc+sd-jwt`", which binds the issuer. [RFC7515] section 4.1.9 recommends that producers omit the `application/` prefix and has a recipient that uses the media type "treat it as if "application/" were prepended to any "typ" value not containing a \'/\'", so both values name the media type `application/dc+sd-jwt`. Neither text says whether a Verifier that compares the value refuses the long form; `RP_WS_SM_IssuerIntegrity_007_UF` presents values that name another type.',
    ],
  }),
];

export const definitions = [
  issuerIntegrity({
    number: 1,
    format: sdJwtVc,
    objective: 'Verify that the Relying Party rejects a credential in SD-JWT VC format whose issuer signature is invalid.',
    references: SD_JWT,
    steps: [rejected('credential.signature-bitflip'), rejected('credential.signature-der')],
    comments: [oidf('invalid-credential-signature')],
  }),
  issuerIntegrity({
    number: 2,
    format: sdJwtVc,
    objective: 'Verify that the Relying Party rejects a credential in SD-JWT VC format whose Issuer-signed JWT is unsecured or protected with a symmetric algorithm.',
    references: [...SD_JWT, '[RFC8725] section 3.1, 3.2'],
    steps: [rejected('credential.alg-none'), rejected('credential.alg-hs256')],
  }),
  issuerIntegrity({
    number: 3,
    format: sdJwtVc,
    relevancy: relevancy.specificRequired,
    objective: 'Verify that the Relying Party rejects a credential in SD-JWT VC format whose issuer signature uses an algorithm outside the agreed cryptographic mechanisms.',
    references: [...SD_JWT, '[ECCG ACM]', '[HAIP] section 7', '[ARF] Annex 2, OIA_03'],
    steps: [rejected('credential.es256k')],
  }),
  issuerIntegrity({
    number: 4,
    format: sdJwtVc,
    objective: 'Verify that the Relying Party rejects a credential in SD-JWT VC format without the certificate chain of its signer.',
    references: [...SD_JWT, '[HAIP] section 6.1.1'],
    steps: [rejected('credential.no-x5c')],
  }),
  issuerIntegrity({
    number: 5,
    format: sdJwtVc,
    objective: 'Verify that the Relying Party rejects a credential in SD-JWT VC format whose certificate chain only validates to a root it carries itself.',
    references: [...SD_JWT, '[HAIP] section 6.1.1', '[ARF] Annex 2, OIA_12'],
    steps: [rejected('credential.embedded-root')],
  }),
  issuerIntegrity({
    number: 6,
    format: sdJwtVc,
    objective: 'Verify that the Relying Party rejects a credential in SD-JWT VC format signed with a self-signed certificate.',
    references: [...SD_JWT, '[HAIP] section 6.1.1'],
    steps: [rejected('credential.self-signed')],
  }),
  issuerIntegrity({
    number: 7,
    format: sdJwtVc,
    relevancy: relevancy.specificRequired,
    objective: 'Verify that the Relying Party rejects a credential in SD-JWT VC format whose type header is not `dc+sd-jwt`.',
    references: ['[SD-JWT VC draft-28] section 2.2.1', '[HAIP] section 5.3.2'],
    steps: [rejected('credential.typ-missing'), rejected('credential.typ-jwt'), rejected('credential.typ-vc-sd-jwt')],
    comments: [
      '[SD-JWT VC draft-28] section 2.2.1: "The typ value MUST use dc+sd-jwt." Drafts up to 18 asked that both `vc+sd-jwt` and `dc+sd-jwt` be accepted for a transitional period (draft 13, section 3.2.1: "it is RECOMMENDED that Verifiers and Holders accept both"). Draft 19 removed that note, and draft 28, which this test suite follows, does not have it, so step 3 expects a rejection as steps 1 and 2 do.',
    ],
  }),
  issuerIntegrity({
    number: 8,
    format: sdJwtVc,
    objective: 'Verify that the Relying Party rejects a credential in SD-JWT VC format with a disclosure whose digest the Issuer-signed JWT does not contain.',
    references: ['[RFC9901] section 7.1'],
    steps: [rejected('credential.disclosure-foreign'), rejected('credential.disclosure-modified')],
  }),
  issuerIntegrity({
    number: 9,
    format: sdJwtVc,
    objective: 'Verify that the Relying Party rejects a credential in SD-JWT VC format in which a digest occurs more than once.',
    references: ['[RFC9901] section 7.1'],
    steps: [rejected('credential.disclosure-duplicate'), rejected('credential.digest-duplicate')],
  }),
  issuerIntegrity({
    number: 10,
    format: sdJwtVc,
    objective:
      'Verify that the Relying Party rejects a credential in SD-JWT VC format with a disclosure whose claim name is reserved or already present at its level.',
    references: ['[RFC9901] section 4.2.1, 7.1'],
    steps: [rejected('credential.disclosure-name-sd'), rejected('credential.disclosure-name-ellipsis'), rejected('credential.disclosure-name-present')],
  }),
  issuerIntegrity({
    number: 11,
    format: sdJwtVc,
    objective: 'Verify that the Relying Party rejects a credential in SD-JWT VC format with a disclosure that has the wrong number of elements for where it is referenced.',
    references: ['[RFC9901] section 4.2.1, 4.2.2, 7.1'],
    steps: [rejected('credential.disclosure-two-elements'), rejected('credential.disclosure-array-three-elements'), rejected('credential.disclosure-four-elements')],
  }),
  issuerIntegrity({
    number: 12,
    format: sdJwtVc,
    objective: 'Verify that the Relying Party rejects a credential in SD-JWT VC format whose digests use an insecure hash algorithm.',
    references: ['[RFC9901] section 4.1.1, 7.1', '[HAIP] section 8'],
    steps: [rejected('credential.sd-alg-md5'), rejected('credential.sd-alg-sha1')],
  }),
  issuerIntegrity({
    number: 13,
    format: sdJwtVc,
    objective: 'Verify that the Relying Party rejects a credential in SD-JWT VC format whose type was not requested.',
    references: ['[OpenID4VP] section 8.6, 14.9, B.3.5'],
    steps: [rejected('credential.vct-other')],
    comments: [oidf('wrong-vct')],
  }),
  issuerIntegrity({
    number: 14,
    format: sdJwtVc,
    unhappyFlow: false,
    objective: 'Verify that the Relying Party accepts a credential in SD-JWT VC format that contains decoy digests.',
    references: ['[RFC9901] section 4.2.5, 7.1'],
    steps: [step({ ...presentationStep.credentialFault('credential.decoys'), expect: acc({ credential: PID }) })],
  }),
  issuerIntegrity({
    number: 15,
    format: sdJwtVc,
    unhappyFlow: false,
    objective: 'Verify that the Relying Party resolves the recursive disclosures of a structured claim of a credential in SD-JWT VC format.',
    references: ['[RFC9901] section 4.2.6, 7.1', '[PID rulebook]'],
    preconditions: [preconditions.placeOfBirth],
    steps: [
      step({
        text: scenario.credentialVariant(faultInfo('credential.recursive-disclosures').text),
        run: presentation({ query: 'default_query_pid_place_of_birth', credential: pid.sdJwtVc({ faults: ['credential.recursive-disclosures'] }) }),
        expect: acc({ credential: PID }),
      }),
    ],
  }),
  issuerIntegrity({
    number: 20,
    format: mdoc,
    objective: 'Verify that the Relying Party rejects a credential in mdoc format whose issuer signature is invalid.',
    references: MSO,
    steps: [rejected('mdoc.signature-bitflip'), rejected('mdoc.signature-der')],
  }),
  issuerIntegrity({
    number: 21,
    format: mdoc,
    objective: 'Verify that the Relying Party rejects a credential in mdoc format with a data element whose digest does not match the MSO.',
    references: MSO,
    steps: [rejected('mdoc.element-value-changed'), rejected('mdoc.digest-reencoded-item'), rejected('mdoc.digest-truncated')],
  }),
  issuerIntegrity({
    number: 22,
    format: mdoc,
    objective: 'Verify that the Relying Party rejects a credential in mdoc format with a data element whose digest identifier the MSO does not contain.',
    references: MSO,
    steps: [rejected('mdoc.digest-id-unknown')],
  }),
  issuerIntegrity({
    number: 23,
    format: mdoc,
    objective: 'Verify that the Relying Party rejects a credential in mdoc format whose MSO is for a document type other than that of the document.',
    references: MSO,
    steps: [rejected('mdoc.mso-doctype-other')],
  }),
  issuerIntegrity({
    number: 24,
    format: mdoc,
    objective: 'Verify that the Relying Party rejects a credential in mdoc format whose value digests use an insecure hash algorithm.',
    references: [...MSO, '[HAIP] section 8'],
    steps: [rejected('mdoc.digest-sha1')],
  }),
  issuerIntegrity({
    number: 25,
    format: mdoc,
    objective: 'Verify that the Relying Party rejects a credential in mdoc format of a document type that was not requested.',
    references: ['[OpenID4VP] section 8.6, 14.9, B.2.3'],
    steps: [rejected('mdoc.doctype-other')],
  }),
  issuerIntegrity({
    number: 26,
    format: mdoc,
    objective: 'Verify that the Relying Party rejects a credential in mdoc format whose certificate chain only validates to a root it carries itself.',
    references: [...MSO, '[ARF] Annex 2, OIA_12'],
    steps: [rejected('mdoc.embedded-root')],
  }),
  issuerIntegrity({
    number: 27,
    format: mdoc,
    objective: 'Record whether the Relying Party accepts a credential in mdoc format whose signing certificate, under the right anchor, is not an ISO/IEC 18013-5 document signer certificate (no extended key usage `1.0.18013.5.1.2`).',
    references: ['[ISO/IEC 18013-5] Annex B (not verified)', '[ETSI TS 119 412-6] clause 4'],
    relevancy: relevancy.genericOptional,
    steps: [
      step({
        ...presentationStep.credentialFault('mdoc.ds-no-eku'),
        expect: { codes: ['INFO'], text: 'Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.' },
      }),
    ],
    comments: [
      'Informational since the spec review of 2026-11-20 (catalogue section 8.3): ETSI TS 119 412-6 clause 4, the certificate profile of PID Providers, requires no extended key usage (it allows key usage type C "Due to the requirements of ISO/IEC 18013-5"), and the ISO/IEC 18013-5 Annex B profile of the document signer was not available to the review. The test certificate is a plain end-entity certificate, so it differs from a document signer in more than the extended key usage.',
    ],
  }),
  issuerIntegrity({
    number: 28,
    format: mdoc,
    objective: 'Verify that the Relying Party rejects a credential in mdoc format whose MSO was signed outside the validity period of its document signer certificate.',
    references: MSO,
    steps: [rejected('mdoc.signed-before-ds-validity')],
    comments: [
      'The MSO is that of the valid credential, and the document signer certificate is valid at the time of the presentation: the `signed` time one day before the `notBefore` of the certificate is the only defect ([ISO/IEC 18013-5] section 9.3.1: the `signed` date is within the validity period of the certificate in the MSO header). The other direction is not tested: an MSO signed after the `notAfter` of its certificate either carries a `signed` time in the future or a certificate that has expired by now, and a Relying Party may reject it for either reason without comparing `signed` with the certificate.',
    ],
  }),
  ...pathCases(sdJwtVc),
  ...pathCases(mdoc),
  ...issue10Cases(),
  ...signatureCases(),
  ...validityBoundaryCases(sdJwtVc),
  ...validityBoundaryCases(mdoc),
  ...receivedCases(),
];
