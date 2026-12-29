// RP_PP_SM_Revocation_014 and _031: optional checks of a Status List Token. `_014` presents a token issued in the
// future or 30 days ago, whose handling the freshness policy the Relying Party declares decides (ICS RP.R.7, RP.R.8);
// `_031` an mdoc whose MSO status element names the CA of the signer of its Status List Token.
// `_032` is the positive test case of the identifier list in this class, and so the positive control of `_030_UF`. Its
// stimulus is that of `RP_WS_SM_Revocation_010`; it is defined here as well because the `RP_AP` test cases are derived
// from the `RP_PP` ones, so each attestation category gets the positive control of its identifier list
// (`RP_AP_SM_Revocation_032Q`, `PB`, `E`). `_020_UF` to `_024_UF` are defined in Revocation.ts next to the other Status
// List Token test cases and listed here, beyond the baseline.
import {
  acc,
  all,
  comments,
  coreFunctions,
  defineTestCase,
  type Expectation,
  fetched,
  fetchedIdentifierList,
  type FormatWording,
  formats,
  ics,
  PID,
  positiveControlOf,
  preconditions,
  presentationStep,
  relevancy,
  step,
  technology,
  testCaseId,
} from '@eudi-pcaf/core';
import { auditStatusListToken, IDENTIFIER_LIST_CONTROL, IDENTIFIER_LIST_REFERENCES } from './Revocation';

const sdJwtVc = formats.sdJwtVc;
const mdoc = formats.mdoc;
const REJECTS =
  'it makes no positive status statement: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx';

/** The age of the old Status List Token, seconds (packages/forge/src/policy-faults.ts). */
const OLD_TOKEN_AGE = 30 * 24 * 3600;

export const futureIat = (): Expectation => ({
  codes: ['POLICY'],
  policy: { item: 'RP.R.8' },
  text: `If the Relying Party declares in its ICS that it refuses a Status List Token whose \`iat\` lies in the future (RP.R.8 Yes), ${REJECTS}. Otherwise it accepts the presentation and releases exactly the attributes requested in \`default_query_pid\`, with the values of ${PID}.`,
});

const oldIat = (): Expectation => ({
  codes: ['POLICY'],
  policy: { item: 'RP.R.7', ageSeconds: OLD_TOKEN_AGE },
  text: `If the maximum age of a Status List Token the Relying Party declares in its ICS (RP.R.7) is 30 days or less, ${REJECTS}. If it declares no maximum age, or a longer one, it accepts the presentation and releases exactly the attributes requested in \`default_query_pid\`, with the values of ${PID}.`,
});

const freshness = (format: FormatWording) =>
  defineTestCase({
    id: testCaseId('PP', 'SM', 'Revocation', 14, format.letter, true),
    objective: `Verify that the Relying Party handles a Status List Token in ${format === sdJwtVc ? 'JWT' : 'CWT'} format that was issued in the future, or longer ago than the maximum age it declares, as its declared freshness policy says.`,
    references: [
      format === sdJwtVc ? '[Token Status List] section 5.1, 8.3' : '[Token Status List] section 5.2, 8.3',
      '[ARF] Annex 2, VCR_14',
      coreFunctions.statusListToken(format.credentialFormat),
    ],
    profile: [format.profile, ics.checksPidRevocation],
    relevancy: relevancy.genericOptional,
    technology: [format.technology, format.statusListTechnology],
    preconditions: [...preconditions.base, preconditions.control(positiveControlOf(format)), preconditions.freshStatusList],
    control: positiveControlOf(format),
    steps: [
      step({ ...presentationStep.statusListFault(format === sdJwtVc ? 'status-list.iat-future' : 'status-list-cwt.iat-future'), expect: futureIat() }),
      step({ ...presentationStep.statusListFault(format === sdJwtVc ? 'status-list.iat-old' : 'status-list-cwt.iat-old'), expect: oldIat() }),
    ],
    comments: [
      '[Token Status List] section 8.3 leaves the freshness of a Status List Token to the policy of the Relying Party; the ICS items RP.R.7 and RP.R.8 declare it. A refused token leaves no reliable revocation status.',
      comments.nostat,
      comments.flow,
    ],
  });

export const definitions = [
  freshness(sdJwtVc),
  freshness(mdoc),
  defineTestCase({
    id: testCaseId('PP', 'SM', 'Revocation', 31),
    objective:
      'Verify that the Relying Party accepts a credential in mdoc format whose MSO status element names the certificate of the CA that issued the signer certificate of the referenced Status List Token.',
    references: ['[ISO/IEC 18013-5 ed2]', '[Token Status List] section 5.2, 8.3', '[RFC8392] section 7.2', coreFunctions.statusListCertificate],
    profile: [mdoc.profile, ics.checksPidRevocation],
    relevancy: relevancy.genericOptional,
    technology: [mdoc.technology, mdoc.statusListTechnology],
    preconditions: [...preconditions.base, preconditions.control(positiveControlOf(mdoc)), preconditions.freshStatusList, preconditions.statusValid],
    control: positiveControlOf(mdoc),
    steps: [step({ ...presentationStep.credentialFault('mdoc.status-certificate'), expect: all(acc({ credential: PID }), fetched()) })],
    comments: [
      '[CIR 2024/2979 amended] Annex II point (6): the `certificate` element contains the certificate whose key signed the top-level certificate in the `x5chain` of the list (EAA-6.2.10.1-06.1), and the Relying Party uses it as the trust anchor of that `x5chain` (EAA-6.2.10.1-06.1.1). A Relying Party that ignores the element accepts the presentation too, so the test case shows that it accepts a valid credential that carries the element, not that it uses it.',
      '`PP-B` issues its document signer and its status list signer under one CA, so its credentials may leave the element out (EAA-6.2.10.1-06.2); this one carries it. The credentials of `PP-A`, whose status lists have a CA of their own, always carry it.',
      comments.flow,
    ],
  }),
  defineTestCase({
    id: IDENTIFIER_LIST_CONTROL,
    relevancy: relevancy.specificRequired,
    objective:
      'Verify that the Relying Party uses a valid identifier list in CWT format signed under the revocation anchor of the issuing entity: it retrieves the list and accepts a credential in mdoc format whose identifier the list does not contain.',
    references: IDENTIFIER_LIST_REFERENCES,
    profile: [mdoc.profile, ics.checksPidRevocation],
    technology: [mdoc.technology, technology.identifierListCwt],
    preconditions: [...preconditions.base, preconditions.control(positiveControlOf(mdoc)), preconditions.freshStatusList, preconditions.identifierList],
    control: positiveControlOf(mdoc),
    steps: [step({ ...presentationStep.identifierList(false), expect: all(acc({ credential: PID }), fetchedIdentifierList()) })],
    comments: [
      'This test case is the positive control of `RP_PP_SM_Revocation_030_UF`: a Relying Party that cannot process an identifier list makes no positive status statement for any of them, and would pass that test case without validating the list.',
      comments.flow,
    ],
  }),
  // `_020_UF` to `_024_UF`: the certificate and signature variations of the Status List Token (coverage audit of 2026-12-17).
  ...auditStatusListToken(sdJwtVc),
  ...auditStatusListToken(mdoc),
];
