// RP_PP_SM_Revocation_050 to _056 (follow-up of the coverage audit, catalogue section 8.11).
//
// `_050` to `_052_UF`: the certificate path of a Status List Token whose signer is under an intermediate CA. The
// tokens of `PP-A` are signed directly under its revocation anchor, so `_013_UF`, `_020_UF` and `_039_UF` vary the
// signer certificate only. `PP-I` signs its status lists with a certificate that its intermediate CA `CA-PP-I-INT`
// issues; these test cases apply to the token the path variations that `RP_WS_SM_IssuerIntegrity_032_UF` to `_034_UF`,
// `_044_UF` to `_046_UF`, `_067_UF` and `_074_UF` apply to the credential. They have no `RP_AP` variant: no entity of
// the attestation categories has an intermediate CA.
//
// `_053_UF` and `_054_UF`: a status that is neither VALID nor INVALID. They repeat the stimuli of
// `RP_WS_SM_Revocation_003_UF` and `_004_UF` in class `RP_PP`, because the `RP_AP` test cases are derived from `RP_PP`
// (as `_032` repeats `RP_WS_SM_Revocation_010`): through them a QEAA, a PuB-EAA and a non-qualified EAA are presented
// with a suspended and with an application-specific status.
//
// `_055` and `_056_UF`: the path variations of `_051_UF` and `_052_UF` for the identifier list of an mdoc of `PP-I`.
import {
  acc,
  all,
  comments,
  coreFunctions,
  defineTestCase,
  type FaultId,
  type FormatWording,
  fetched,
  fetchedIdentifierList,
  formats,
  ics,
  identifierListToken,
  nostat,
  PID,
  pid,
  policyApplicationSpecificStatus,
  positiveControlOf,
  preconditions,
  presentation,
  presentationStep,
  rej,
  relevancy,
  type StepDefinition,
  step,
  technology,
  testCaseId,
} from '@eudi-pcaf/core';
import { IDENTIFIER_LIST_CONTROL, IDENTIFIER_LIST_REFERENCES } from './Revocation';

const sdJwtVc = formats.sdJwtVc;
const mdoc = formats.mdoc;

const COMMON_REFERENCES = ['[ARF] Annex 2, PPNot_05, VCR_13, VCR_14', '[ETSI TS 119 602]'];
const tokenFormat = (format: FormatWording) => (format === sdJwtVc ? 'JWT' : 'CWT');
const x5 = (format: FormatWording) => (format === sdJwtVc ? '`x5c`' : '`x5chain`');
const NOSTAT_COMMENTS = [comments.nostat, comments.flow];

/** `RP_PP_SM_Revocation_050`: the positive test case of a Status List Token whose signer is under an intermediate CA. */
export const INTERMEDIATE_CONTROL = (format: FormatWording) => testCaseId('PP', 'SM', 'Revocation', 50, format.letter);
/** `RP_PP_SM_Revocation_001`: the positive test case of the Status List Token in the format. */
const tokenControl = (format: FormatWording) => testCaseId('PP', 'SM', 'Revocation', 1, format.letter);

const PP_I = `a variant of ${PID} issued by \`PP-I\``;

const intermediatePath = (format: FormatWording) => {
  const name = tokenFormat(format);
  const prefix = format === sdJwtVc ? 'status-list' : 'status-list-cwt';
  const unusable = (fault: string): StepDefinition => step({ ...presentationStep.statusListFault(`${prefix}.${fault}` as FaultId), expect: nostat() });
  const references = (...sections: string[]) => [
    format === sdJwtVc ? '[Token Status List] section 5.1, 8.3' : '[Token Status List] section 5.2, 8.3',
    '[HAIP] section 6.1',
    ...sections,
    ...COMMON_REFERENCES,
    coreFunctions.statusListToken(format.credentialFormat),
  ];
  const negative = {
    profile: [format.profile, ics.checksPidRevocation],
    technology: [format.technology, format.statusListTechnology],
    preconditions: [...preconditions.base, preconditions.control(INTERMEDIATE_CONTROL(format)), preconditions.freshStatusList],
    control: INTERMEDIATE_CONTROL(format),
  };
  const GATE = `\`${INTERMEDIATE_CONTROL(format)}\` presents the same credential with the valid Status List Token of \`PP-I\` and gates this test case, so a Relying Party that can use no token whose signer is under an intermediate CA does not pass it for that reason. In every step the token is validly signed with the key of its signer certificate; the certificate above it is the only difference.`;
  return [
    defineTestCase({
      id: INTERMEDIATE_CONTROL(format),
      profile: [format.profile, ics.checksPidRevocation],
      technology: [format.technology, format.statusListTechnology],
      preconditions: [...preconditions.base, preconditions.control(positiveControlOf(format)), preconditions.freshStatusList, preconditions.statusValid],
      control: positiveControlOf(format),
      relevancy: relevancy.genericRequired,
      objective: `Verify that the Relying Party uses a Status List Token in ${name} format whose signer certificate is issued by an intermediate CA under the revocation anchor of the entity that issued the credential.`,
      references: references('[RFC5280] section 6.1', '[Token Status List] section 11.3'),
      steps: [
        step({
          text: `Perform a presentation for \`default_query_pid\` in which the Conformance Wallet presents ${PP_I} in a valid Authorization Response, while the Test Status Provider serves a valid Status List Token for it that holds the value 0x00 at the credential's index, is signed by the status list signer of \`PP-I\`, and carries in its ${x5(format)} header that signer certificate and the certificate of the intermediate CA \`CA-PP-I-INT\` that issued it.`,
          run: presentationStep.valid({ credential: pid.of(format.credentialFormat, { issuer: 'PP-I' }) }).run,
          expect: all(acc({ credential: `${PID} issued by \`PP-I\`` }), fetched()),
        }),
      ],
      comments: [
        '`PP-I` lists one anchor, `CA-PP-I`, under its PID/Issuance and its PID/Revocation service in `TL-PID`; the intermediate CA `CA-PP-I-INT` under it issues the signing certificates of its credentials and of its status lists.',
        'This test case is the positive control for the unhappy-flow test cases that present a Status List Token whose signer is under an intermediate CA. When it fails, those test cases cannot produce a meaningful verdict in the same environment.',
        comments.flow,
      ],
    }),
    defineTestCase({
      id: testCaseId('PP', 'SM', 'Revocation', 51, format.letter, true),
      ...negative,
      relevancy: relevancy.genericRequired,
      objective: `Verify that the Relying Party does not use a Status List Token in ${name} format whose certificate path to the revocation anchor is incomplete or broken at the intermediate CA: the intermediate CA certificate is missing, carries a signature the anchor did not make, exceeds a path length constraint, or is not entitled to issue certificates.`,
      references: references('[RFC5280] section 4.2.1.3, 4.2.1.9, 6.1.3, 6.1.4'),
      steps: [
        unusable('intermediate-missing'),
        unusable('intermediate-certificate-bitflip'),
        unusable('intermediate-lookalike-ca'),
        unusable('path-length-exceeded'),
        unusable('intermediate-no-key-cert-sign'),
        unusable('issuer-not-ca'),
      ],
      comments: [
        GATE,
        '[RFC5280] section 6.1.3 (a)(1) requires of every certificate of the path: "The signature on the certificate can be verified using `working_public_key_algorithm`, the `working_public_key`, and the `working_public_key_parameters`." Section 6.1.4 (k): "If certificate i is a version 3 certificate, verify that the basicConstraints extension is present and that cA is set to TRUE"; (l): "verify that `max_path_length` is greater than zero and decrement `max_path_length` by 1"; (n): "If a key usage extension is present, verify that the keyCertSign bit is set." [HAIP] section 6.1 puts the key of a Status List Token in the certificate chain of its `x5c` header; for the token in CWT format the suite applies the same rule to `x5chain`.',
        'In step 3 the intermediate CA certificate names the anchor `CA-PP-I` as its issuer and is signed by another CA with that subject name, so only the signature on it shows that the anchor did not issue it. In step 4 the anchor allows two intermediate CA certificates and `CA-PP-I-INT` allows none below it, so the constraint of `CA-PP-I-INT` is the only one the path exceeds.',
        ...NOSTAT_COMMENTS,
      ],
    }),
    defineTestCase({
      id: testCaseId('PP', 'SM', 'Revocation', 52, format.letter, true),
      ...negative,
      relevancy: relevancy.genericRequired,
      objective: `Verify that the Relying Party does not use a Status List Token in ${name} format whose signer certificate is issued by an intermediate CA whose certificate is outside its validity period, by a day or by just more than the declared clock tolerance.`,
      references: references('[RFC5280] section 6.1.3'),
      steps: [unusable('intermediate-expired'), unusable('intermediate-not-yet-valid'), unusable('intermediate-expired-just'), unusable('intermediate-not-yet-valid-just')],
      comments: [
        GATE,
        '[RFC5280] section 6.1.3 (a)(2) requires of every certificate of the path: "The certificate validity period includes the current time." It names no tolerance, so a Relying Party that applies its clock tolerance to certificates and one that applies none both refuse the certificates of steps 3 and 4. The signer certificate itself is valid in every step.',
        comments.boundaryMargin,
        ...NOSTAT_COMMENTS,
      ],
    }),
  ];
};

const statusValues = (format: FormatWording) => {
  const name = tokenFormat(format);
  const base = {
    profile: [format.profile, ics.checksPidRevocation],
    technology: [format.technology, format.statusListTechnology],
    preconditions: [...preconditions.base, preconditions.control(tokenControl(format)), preconditions.freshStatusList],
    control: tokenControl(format),
    references: [
      format === sdJwtVc ? '[Token Status List] section 5.1, 7.1, 8.3' : '[Token Status List] section 5.2, 7.1, 8.3',
      '[ARF] Annex 2, PPNot_05, VCR_13',
      coreFunctions.statusListToken(format.credentialFormat),
    ],
  };
  const value = (text: string, status: number) => presentationStep.statusValue(text, status, format.credentialFormat);
  return [
    defineTestCase({
      id: testCaseId('PP', 'SM', 'Revocation', 53, format.letter, true),
      ...base,
      relevancy: relevancy.specificRequired,
      objective: `Verify that the Relying Party rejects a PID whose status in a valid Status List Token in ${name} format is SUSPENDED.`,
      steps: [step({ ...value('0x02 (SUSPENDED)', 2), expect: rej() })],
      comments: [
        `The Status List Token is valid and signed by the trusted signer, so the Relying Party has a reliable status and the outcome does not depend on a policy for a status that cannot be obtained. [Token Status List] section 7.1 defines the value: "The status of the Referenced Token is temporarily invalid, hanging, debarred from privilege." This is the stimulus of \`RP_WS_SM_Revocation_003${format.letter}_UF\`; it is repeated in this class so that the test case exists for every attestation category.`,
        comments.flow,
      ],
    }),
    defineTestCase({
      id: testCaseId('PP', 'SM', 'Revocation', 54, format.letter, true),
      ...base,
      relevancy: relevancy.genericUndefined,
      objective: `Verify that the Relying Party does not treat a PID whose status in a valid Status List Token in ${name} format is an application-specific value as VALID, unless it declared a meaning for that value.`,
      steps: [step({ ...value('0x03 (application-specific)', 3), expect: policyApplicationSpecificStatus('0x03') })],
      comments: [
        `[Token Status List] section 7.1 reserves the value 0x03 as application specific: "The processing of Status Types using these values is application specific." Only the value 0x00 says that the credential is valid, so a Relying Party that has declared no meaning for 0x03 (ICS RP.R.3) has no ground to accept. This is the stimulus of \`RP_WS_SM_Revocation_004${format.letter}_UF\`; it is repeated in this class so that the test case exists for every attestation category.`,
        comments.flow,
      ],
    }),
  ];
};

/**
 * `RP_PP_SM_Revocation_057_UF`: a Status List Token signed with a key outside the agreed cryptographic mechanisms, as
 * `RP_WS_SM_IssuerIntegrity_036_UF` step 1 for the credential (review of 2026-12-18, catalogue section 8.12).
 */
const weakKey = (format: FormatWording) =>
  defineTestCase({
    id: testCaseId('PP', 'SM', 'Revocation', 57, format.letter, true),
    profile: [format.profile, ics.checksPidRevocation],
    technology: [format.technology, format.statusListTechnology],
    preconditions: [...preconditions.base, preconditions.control(tokenControl(format)), preconditions.freshStatusList],
    control: tokenControl(format),
    relevancy: relevancy.specificRequired,
    objective: `Verify that the Relying Party does not use a Status List Token in ${tokenFormat(format)} format signed with a key of a size outside the agreed cryptographic mechanisms.`,
    references: [
      format === sdJwtVc ? '[Token Status List] section 5.1, 8.3' : '[Token Status List] section 5.2, 8.3',
      '[ECCG ACM]',
      '[HAIP] section 6.1, 7',
      '[ARF] Annex 2, OIA_03, PPNot_05, VCR_13',
      coreFunctions.statusListToken(format.credentialFormat),
    ],
    steps: [step({ ...presentationStep.statusListFault(format === sdJwtVc ? 'status-list.key-p192' : 'status-list-cwt.key-p192'), expect: nostat() })],
    comments: [
      `The token declares the algorithm of the valid token (${format === sdJwtVc ? '`ES256`' : 'COSE -7, `ES256`'}) and its signer certificate, issued under the revocation anchor, holds a key on P-192: the key is the only difference, and a Relying Party that accepts the token by its algorithm alone, without looking at the curve of the key, uses it. \`RP_PP_SM_Revocation_019${format.letter}_UF\` presents an algorithm outside the agreed cryptographic mechanisms (\`ES256K\`); here the algorithm is an agreed one and the key is not. [HAIP] section 7 names ECDSA with P-256 and SHA-256, and a key of 192 bits is below the key sizes of [ECCG ACM].`,
      'An RSA key of 1024 bits is not presented for a Status List Token: an RSA key cannot sign under an ECDSA algorithm, so the key type and the algorithm cannot be separated, and a Relying Party that accepts only ECDSA algorithms for a Status List Token refuses such a token by its algorithm, which shows no check of the key size.',
      ...NOSTAT_COMMENTS,
    ],
  });

/** `RP_PP_SM_Revocation_055`: the positive test case of an identifier list whose signer is under an intermediate CA. */
const IDENTIFIER_LIST_INTERMEDIATE_CONTROL = testCaseId('PP', 'SM', 'Revocation', 55);

const identifierListBase = {
  profile: [mdoc.profile, ics.checksPidRevocation],
  technology: [mdoc.technology, technology.identifierListCwt],
  references: [...IDENTIFIER_LIST_REFERENCES.slice(0, 2), '[RFC5280] section 4.2.1.3, 4.2.1.9, 6.1.3, 6.1.4', ...IDENTIFIER_LIST_REFERENCES.slice(2)],
};
const unusableIdentifierList = (fault: string): StepDefinition =>
  step({ ...presentationStep.identifierListFault(`identifier-list.${fault}` as FaultId), expect: nostat() });

/** `_055` and `_056_UF`: the certificate path of an identifier list whose signer is under an intermediate CA, as `_050` to `_052_UF` for the Status List Token. */
const identifierListPath = [
  defineTestCase({
    id: IDENTIFIER_LIST_INTERMEDIATE_CONTROL,
    ...identifierListBase,
    relevancy: relevancy.specificRequired,
    preconditions: [...preconditions.base, preconditions.control(IDENTIFIER_LIST_CONTROL), preconditions.freshStatusList, preconditions.identifierList, preconditions.identifierListOmits],
    control: IDENTIFIER_LIST_CONTROL,
    objective:
      'Verify that the Relying Party uses an identifier list in CWT format whose signer certificate is issued by an intermediate CA under the revocation anchor of the entity that issued the credential.',
    steps: [
      step({
        text: `Perform a presentation for \`default_query_pid\` in which the Conformance Wallet presents ${PP_I} in a valid Authorization Response, while the referenced identifier list does not contain the credential's identifier, is signed by the status list signer of \`PP-I\`, and carries in its \`x5chain\` header that signer certificate and the certificate of the intermediate CA \`CA-PP-I-INT\` that issued it.`,
        run: presentation({ query: 'default_query_pid_mdoc', credential: pid.mdoc({ issuer: 'PP-I' }), identifierList: identifierListToken.cwt({ contains: false }) }),
        expect: all(acc({ credential: `${PID} issued by \`PP-I\`` }), fetchedIdentifierList()),
      }),
    ],
    comments: [
      'This test case is the positive control for `RP_PP_SM_Revocation_056_UF`. When it fails, that test case cannot produce a meaningful verdict in the same environment.',
      comments.flow,
    ],
  }),
  defineTestCase({
    id: testCaseId('PP', 'SM', 'Revocation', 56, '', true),
    ...identifierListBase,
    relevancy: relevancy.specificRequired,
    preconditions: [
      ...preconditions.base,
      preconditions.control(IDENTIFIER_LIST_INTERMEDIATE_CONTROL),
      preconditions.freshStatusList,
      preconditions.identifierList,
      preconditions.identifierListOmits,
    ],
    control: IDENTIFIER_LIST_INTERMEDIATE_CONTROL,
    objective:
      'Verify that the Relying Party does not use an identifier list in CWT format whose certificate path to the revocation anchor is incomplete or broken at the intermediate CA: the intermediate CA certificate is missing, carries a signature the anchor did not make, exceeds a path length constraint, is not entitled to issue certificates, or is outside its validity period, by a day or by just more than the declared clock tolerance.',
    steps: [
      unusableIdentifierList('intermediate-missing'),
      unusableIdentifierList('intermediate-certificate-bitflip'),
      unusableIdentifierList('intermediate-lookalike-ca'),
      unusableIdentifierList('path-length-exceeded'),
      unusableIdentifierList('intermediate-no-key-cert-sign'),
      unusableIdentifierList('issuer-not-ca'),
      unusableIdentifierList('intermediate-expired'),
      unusableIdentifierList('intermediate-not-yet-valid'),
      unusableIdentifierList('intermediate-expired-just'),
      unusableIdentifierList('intermediate-not-yet-valid-just'),
    ],
    comments: [
      `\`${IDENTIFIER_LIST_INTERMEDIATE_CONTROL}\` presents the same credential with the valid identifier list of \`PP-I\` and gates this test case. In every step the list is the valid one, validly signed with the key of its signer certificate, and that certificate is valid; the certificate above it is the only difference.`,
      'The identifier list is a CWT whose signer is validated like that of a Status List Token (`RP_PP_SM_Revocation_043_UF` to `_046_UF`): [RFC8392] section 7.2 validates the COSE signature, and the path from the signer certificate to the revocation anchor is validated per [RFC5280] section 6.1, whose rules for the certificates above the signer are section 6.1.3 (a)(1) and (a)(2) (signature, validity period) and section 6.1.4 (k), (l) and (n) (`cA`, path length, `keyCertSign`).',
      'In steps 9 and 10 the certificate of the intermediate CA is outside its validity period by just more than the clock tolerance, as in steps 3 and 4 of `RP_PP_SM_Revocation_052b_UF` for the Status List Token.',
      comments.boundaryMargin,
      comments.nostat,
      comments.flow,
    ],
  }),
];

export const definitions = [...intermediatePath(sdJwtVc), ...intermediatePath(mdoc), ...statusValues(sdJwtVc), ...statusValues(mdoc), ...identifierListPath, weakKey(sdJwtVc), weakKey(mdoc)];
