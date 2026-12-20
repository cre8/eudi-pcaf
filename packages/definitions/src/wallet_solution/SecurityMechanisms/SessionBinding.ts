// RP_WS_SM_SessionBinding: a presentation is bound to the request it answers, through the `nonce` and `aud` of the
// KB-JWT (SD-JWT VC) or the SessionTranscript of the device signature (mdoc), so a presentation made for another Relying
// Party, another transaction or another time is rejected. `RP_WS_SM_SessionBinding_010_UF` (proximity) is not written:
// the harness has no ISO/IEC 18013-5 proximity flow.
import {
  acc,
  comments,
  type FaultId,
  type FormatWording,
  faultInfo,
  formats,
  ics,
  PID,
  pid,
  pidQueryOf,
  presentation,
  presentationStep,
  QUERY_PID,
  recorded,
  rej,
  relevancy,
  step,
  testCaseId,
} from '@eudi-pcaf/core';
import { TRANSACTION_DATA_CONFIGURED } from '../MessageStructure/ProtocolMessages';
import { bindingTestCase, oidf, rejected } from './binding';

const sdJwtVc = formats.sdJwtVc;
const mdoc = formats.mdoc;
const sessionBinding = (testCase: Parameters<typeof bindingTestCase>[1]) => bindingTestCase('SessionBinding', testCase);

const KB_JWT = ['[RFC9901] section 7.3'];
const DEVICE_AUTH = ['[OpenID4VP] section B.2.6', '[ISO/IEC 18013-5] section 9.1.3'];

/** SessionBinding_005: the presentation the Relying Party accepted in T1, sent again in T2. */
const replay = (format: FormatWording) =>
  sessionBinding({
    number: 5,
    variant: format.letter,
    format,
    objective: `Verify that the Relying Party rejects a valid presentation in ${format.name} format that was made for an earlier transaction and is sent again in a later one.`,
    references: ['[OpenID4VP] section 14.1, 14.1.2', ...(format === sdJwtVc ? KB_JWT : DEVICE_AUTH)],
    steps: [
      step({
        text: `Perform a presentation for ${QUERY_PID} (transaction T1) in which the Conformance Wallet presents ${PID} in a valid Authorization Response.`,
        run: presentation({ query: pidQueryOf(format.credentialFormat), credential: pid.of(format.credentialFormat) }),
        expect: acc({ credential: PID }),
      }),
      step({
        text: `Perform a presentation for ${QUERY_PID} (transaction T2) in which the Conformance Wallet sends an Authorization Response that is valid except that ${faultInfo('presentation.replay').text}.`,
        run: presentation({
          query: pidQueryOf(format.credentialFormat),
          credential: pid.of(format.credentialFormat),
          response: { faults: ['presentation.replay'], presentationOfStep: 1 },
        }),
        expect: rej(),
      }),
    ],
    comments: [
      `The presentation sent in T2 is the one the Relying Party accepted in T1, so ${format === sdJwtVc ? 'the `nonce` of its KB-JWT is that of the request of T1' : 'its device signature covers the SessionTranscript of T1'}. Only the transaction differs.`,
    ],
  });

/** A step presenting `default_credential_pid` with a KB-JWT variant that every Relying Party, or one that declares it, accepts. */
const accepted = (fault: FaultId) => step({ ...presentationStep.presentationFault(fault), expect: acc({ credential: PID }) });

const KB_VALID_JWT =
  '[RFC9901] section 7.3 step 5h: "Check that the Key Binding JWT is a valid JWT in all other respects, per [RFC7519] and [RFC8725]", and "If any step fails, the presentation is not valid and processing MUST be aborted."';

/**
 * `RP_WS_SM_SessionBinding_014` to `_019_UF`: the time values of the KB-JWT inside and just outside the windows the
 * Relying Party declares, of another type, and the `exp` and `nbf` a KB-JWT may carry (coverage audit of 2026-12-17,
 * catalogue section 8.7). A device signature of an mdoc carries no time.
 */
const timeCases = [
  sessionBinding({
    number: 14,
    format: sdJwtVc,
    unhappyFlow: false,
    relevancy: relevancy.genericUndefined,
    objective: 'Record how the Relying Party handles a presentation in SD-JWT VC format whose KB-JWT was issued within the freshness window `T_kb`, half of `T_kb` before the presentation.',
    references: [...KB_JWT, '[OpenID4VP] section 14.1.2'],
    steps: [step({ ...presentationStep.presentationFault('presentation.kb-iat-within-kb'), expect: recorded() })],
    comments: [
      'Informational (catalogue section 8.7): [RFC9901] section 7.3 step 5e has the Verifier check that the creation time of the KB-JWT "is within an acceptable window" and leaves the window to it; the Relying Party declares its width (`T_kb`, ICS RP.P.6). A KB-JWT half as old as `T_kb` lies inside that width. It is, however, older than the request whose nonce it carries, and for a transaction lifetime shorter than half of `T_kb` older than the transaction itself. A Relying Party that also requires the KB-JWT to be issued after its request refuses it, and no specification forbids that, so the outcome is recorded: an acceptance shows that the window reaches back at least half of `T_kb`. The valid presentations of the other test cases carry a KB-JWT issued at the moment of the presentation, and `RP_WS_SM_SessionBinding_016_UF` presents one beyond the window.',
    ],
  }),
  sessionBinding({
    number: 15,
    format: sdJwtVc,
    unhappyFlow: false,
    objective: 'Verify that the Relying Party accepts a presentation in SD-JWT VC format whose KB-JWT issuance time lies in the future by less than the declared clock tolerance.',
    references: [...KB_JWT, '[OpenID4VP] section 14.1.2'],
    profile: [ics.appliesClockTolerance],
    steps: [accepted('presentation.kb-iat-within-skew')],
    comments: [comments.withinTolerance],
  }),
  sessionBinding({
    number: 16,
    format: sdJwtVc,
    objective: 'Verify that the Relying Party rejects a presentation in SD-JWT VC format whose KB-JWT is older than the freshness window `T_kb` by just more than the declared clock tolerance.',
    references: [...KB_JWT, '[OpenID4VP] section 14.1.2'],
    steps: [rejected('presentation.kb-iat-just-past')],
    comments: [
      '`RP_WS_SM_SessionBinding_003_UF` presents a KB-JWT one hour older than `T_kb`. Here its age is `T_kb` plus `T_skew` plus the boundary margin, so a Relying Party that adds its clock tolerance to the window still finds it too old, and one whose window is wider than it declares (ICS RP.P.6) accepts and fails.',
      comments.boundaryMargin,
    ],
  }),
  sessionBinding({
    number: 17,
    format: sdJwtVc,
    objective: 'Verify that the Relying Party rejects a presentation in SD-JWT VC format whose KB-JWT issuance time lies in the future by just more than the declared clock tolerance.',
    references: [...KB_JWT, '[OpenID4VP] section 14.1.2'],
    steps: [rejected('presentation.kb-iat-just-future')],
    comments: ['`RP_WS_SM_SessionBinding_004_UF` presents an `iat` one hour beyond the tolerance.', comments.boundaryMargin],
  }),
  sessionBinding({
    number: 18,
    format: sdJwtVc,
    objective: 'Verify that the Relying Party rejects a presentation in SD-JWT VC format whose KB-JWT carries an `iat` or an `nbf` claim that is a string instead of a NumericDate.',
    references: ['[RFC7519] section 2, 4.1.5, 4.1.6', ...KB_JWT],
    steps: [rejected('presentation.kb-iat-string'), rejected('presentation.kb-nbf-string')],
    comments: [
      '[RFC9901] section 4.3 requires `iat` in the KB-JWT, with a value "using the syntax defined in [RFC7519]", and section 7.3 step 5e checks the creation time "as determined by the iat claim"; [RFC7519] section 4.1.5 and 4.1.6 say of `nbf` and `iat`: "Its value MUST be a number containing a NumericDate value." `RP_WS_SM_SessionBinding_013_UF` presents the same defect in `exp`, and `RP_WS_SM_DeviceBinding_023_UF` a KB-JWT without `iat`.',
      KB_VALID_JWT,
    ],
  }),
  sessionBinding({
    number: 19,
    format: sdJwtVc,
    objective: 'Verify that the Relying Party rejects a presentation in SD-JWT VC format whose KB-JWT carries an `exp` claim that has passed, or an `nbf` claim that has not come, by just more than the declared clock tolerance.',
    references: ['[RFC7519] section 4.1.4, 4.1.5', ...KB_JWT],
    steps: [rejected('presentation.kb-exp-past'), rejected('presentation.kb-nbf-future')],
    comments: [
      `${KB_VALID_JWT} [RFC7519] section 4.1.4: the \`exp\` claim "identifies the expiration time on or after which the JWT MUST NOT be accepted for processing"; section 4.1.5: the \`nbf\` claim "identifies the time before which the JWT MUST NOT be accepted for processing". [RFC9901] section 4.3 requires neither claim in a KB-JWT and forbids neither.`,
      'In both steps the `iat` of the KB-JWT is the time of the presentation, as in a valid one, so the KB-JWT is inside the freshness window whatever `T_kb` the Relying Party declares and the added claim is the only reason to refuse it. In step 1 the `exp` therefore lies before the `iat`: a KB-JWT whose `iat` lay before that `exp` would be `T_skew` plus the boundary margin old, which a Relying Party with a short `T_kb` refuses for its age without reading `exp`.',
      comments.boundaryMargin,
    ],
  }),
];

/**
 * `RP_WS_SM_SessionBinding_020` to `_022_UF`: the transaction data of the request, bound into the KB-JWT (catalogue
 * section 8.10; OpenID4VP 1.0 section 8.4 and Appendix B.3.3.1). SD-JWT VC only: for an mdoc OpenID4VP 1.0 Appendix B.2.1
 * leaves the data element that returns transaction data to each transaction data type, and defines none.
 */
const TRANSACTION_QUERY = 'default_query_pid_transaction_data';
const TRANSACTION_QUERY_TEXT = 'the variant of `default_query_pid` named in the preconditions';
const TRANSACTION_REFERENCES = ['[OpenID4VP] section 5.1, 8.4, 8.6, B.3.3, B.3.3.1', ...KB_JWT];
const TRANSACTION_POSITIVE = testCaseId('WS', 'SM', 'SessionBinding', 20);
const transactionFault = (fault: FaultId) =>
  step({
    text: `Perform a presentation for ${TRANSACTION_QUERY_TEXT} in which the Conformance Wallet presents ${PID} in an Authorization Response that is valid except that ${faultInfo(fault).text}.`,
    run: presentation({ query: TRANSACTION_QUERY, credential: pid.sdJwtVc(), response: { faults: [fault] } }),
    expect: recorded(),
  });
const TRANSACTION_REQUIREMENT =
  'Informational (catalogue section 8.10): [OpenID4VP] section 8.4: "The Wallet that received the `transaction_data` parameter in the request MUST include a representation or reference to the data in the respective Credential presentation." Appendix B.3.3.1, the profile the Relying Party declares for its transaction data type (ICS RP.P.19): `transaction_data_hashes` is "A non-empty array of strings where each element is a base64url-encoded hash. Each of these hashes is calculated using a hash function over the string received in the `transaction_data` request parameter (base64url decoding is not performed before hashing)", and "If `transaction_data_hashes_alg` was specified in the request, the hash function MUST be one of its values. If `transaction_data_hashes_alg` was not specified in the request, the hash function MUST be sha-256." These sentences bind the Wallet. Section 8.6, which lists what the Verifier MUST validate, does not name the transaction data, and no other sentence of [OpenID4VP] says what a Verifier does with a KB-JWT whose hashes are missing or wrong, so the outcome of each step is recorded and not judged.';
const transactionCases = [
  sessionBinding({
    number: 20,
    format: sdJwtVc,
    unhappyFlow: false,
    relevancy: relevancy.genericOptional,
    profile: [ics.usesTransactionData],
    preconditions: [TRANSACTION_DATA_CONFIGURED],
    objective: 'Verify that the Relying Party accepts a presentation in SD-JWT VC format whose KB-JWT carries the hashes of the transaction data of its request.',
    references: TRANSACTION_REFERENCES,
    steps: [
      step({
        text: `Perform a presentation for ${TRANSACTION_QUERY_TEXT} in which the Conformance Wallet presents ${PID} in a valid Authorization Response: its KB-JWT carries, in \`transaction_data_hashes\`, the hash of each string of the \`transaction_data\` of the request that names the credential query, and, when the request names \`transaction_data_hashes_alg\`, the algorithm used in \`transaction_data_hashes_alg\`.`,
        run: presentation({ query: TRANSACTION_QUERY, credential: pid.sdJwtVc() }),
        expect: acc({ credential: PID, query: TRANSACTION_QUERY_TEXT }),
      }),
    ],
    comments: [
      'The Conformance Wallet hashes with the first of SHA-256, SHA-384 and SHA-512 that the `transaction_data_hashes_alg` of the request lists, and with SHA-256 when the request names none. A request without `transaction_data` for the credential query makes the step inconclusive: `RP_WS_MS_ProtocolMessages_008` checks the request.',
      'This test case is the positive control of `RP_WS_SM_SessionBinding_021_UF` and `_022_UF`.',
    ],
  }),
  sessionBinding({
    number: 21,
    format: sdJwtVc,
    relevancy: relevancy.genericUndefined,
    profile: [ics.usesTransactionData],
    control: TRANSACTION_POSITIVE,
    preconditions: [TRANSACTION_DATA_CONFIGURED],
    objective: 'Record how the Relying Party handles a presentation in SD-JWT VC format whose KB-JWT does not carry the hashes of the transaction data of its request.',
    references: TRANSACTION_REFERENCES,
    steps: [
      transactionFault('presentation.kb-transaction-data-hashes-missing'),
      transactionFault('presentation.kb-transaction-data-hashes-empty'),
      transactionFault('presentation.kb-transaction-data-hash-other'),
      transactionFault('presentation.kb-transaction-data-hash-decoded'),
      transactionFault('presentation.kb-transaction-data-hash-alg-other'),
    ],
    comments: [
      TRANSACTION_REQUIREMENT,
      'In every step the presentation is valid in every other respect: the KB-JWT is signed by the key of the credential and carries the `nonce`, `aud` and `sd_hash` of a valid presentation. A Relying Party that accepts one of them takes a holder binding proof for a transaction the holder did not authorise with it: the hashes are the only part of the KB-JWT that ties the signature of the holder to the transaction data of the request. An acceptance is therefore a finding for the Relying Party to assess, although no clause makes it a failure of this test case.',
    ],
  }),
  sessionBinding({
    number: 22,
    format: sdJwtVc,
    relevancy: relevancy.genericUndefined,
    profile: [ics.usesTransactionData],
    control: TRANSACTION_POSITIVE,
    preconditions: [TRANSACTION_DATA_CONFIGURED, 'The transaction data object of the request names `transaction_data_hashes_alg`.'],
    objective: 'Record how the Relying Party handles a presentation in SD-JWT VC format whose KB-JWT carries the SHA-256 hashes of the transaction data without naming the hash algorithm, although the request names it.',
    references: TRANSACTION_REFERENCES,
    steps: [transactionFault('presentation.kb-transaction-data-hashes-alg-missing')],
    comments: [
      'Informational (catalogue section 8.10): [OpenID4VP] Appendix B.3.3.1 makes `transaction_data_hashes_alg` in the KB-JWT "REQUIRED when this parameter was present in the `transaction_data` request parameter". The hashes of this step are those of the transaction data of the request, computed with SHA-256, which the request lists, so the binding can still be verified by a Relying Party that tries the default algorithm; no clause says what a Verifier does with a KB-JWT that lacks the name. A request whose transaction data names no `transaction_data_hashes_alg` makes the step inconclusive.',
    ],
  }),
];

export const definitions = [
  sessionBinding({
    number: 1,
    format: sdJwtVc,
    objective: 'Verify that the Relying Party rejects a presentation in SD-JWT VC format whose KB-JWT carries a `nonce` other than that of its request.',
    references: ['[OpenID4VP] section 14.1.2, B.3.6', ...KB_JWT],
    steps: [rejected('presentation.kb-nonce-other'), rejected('presentation.kb-nonce-missing')],
    comments: [oidf('invalid-kb-jwt-nonce')],
  }),
  sessionBinding({
    number: 2,
    format: sdJwtVc,
    flow: 'redirect',
    objective:
      'Verify that the Relying Party rejects a presentation in SD-JWT VC format via redirects whose KB-JWT is not addressed to its full Client Identifier.',
    references: ['[OpenID4VP] section 5.9.3, 14.1.2, 14.8, B.3.6', ...KB_JWT],
    steps: [
      rejected('presentation.kb-aud-other-client', 'redirect'),
      rejected('presentation.kb-aud-no-prefix', 'redirect'),
      rejected('presentation.kb-aud-missing', 'redirect'),
      rejected('presentation.kb-aud-array', 'redirect'),
    ],
    comments: ['The OIDF verifier test module `oid4vp-1final-verifier-invalid-kb-jwt-aud` covers the first step.'],
  }),
  sessionBinding({
    number: 3,
    format: sdJwtVc,
    objective: 'Verify that the Relying Party rejects a presentation in SD-JWT VC format whose KB-JWT was issued longer ago than the freshness window `T_kb`.',
    references: [...KB_JWT, '[OpenID4VP] section 14.1.2'],
    steps: [rejected('presentation.kb-iat-past')],
    comments: [oidf('kb-jwt-iat-in-past')],
  }),
  sessionBinding({
    number: 4,
    format: sdJwtVc,
    objective:
      'Verify that the Relying Party rejects a presentation in SD-JWT VC format whose KB-JWT issuance time lies further in the future than the clock tolerance `T_skew`.',
    references: [...KB_JWT, '[OpenID4VP] section 14.1.2'],
    steps: [rejected('presentation.kb-iat-future')],
    comments: [oidf('kb-jwt-iat-in-future')],
  }),
  replay(sdJwtVc),
  replay(mdoc),
  sessionBinding({
    number: 6,
    format: sdJwtVc,
    flow: 'dc-api',
    objective:
      'Verify that the Relying Party rejects a presentation in SD-JWT VC format via the W3C Digital Credentials API whose KB-JWT is addressed to its Client Identifier instead of the Origin of its page.',
    references: ['[OpenID4VP] section 5.9.3, A.4, B.3.6', ...KB_JWT],
    steps: [rejected('presentation.kb-aud-client-id', 'dc-api')],
  }),
  sessionBinding({
    number: 7,
    format: sdJwtVc,
    flow: 'dc-api',
    objective:
      'Verify that the Relying Party rejects a presentation in SD-JWT VC format via the W3C Digital Credentials API whose KB-JWT is addressed to the Origin of another page.',
    references: ['[OpenID4VP] section 5.9.3, A.4, B.3.6', ...KB_JWT],
    steps: [rejected('presentation.kb-aud-other-origin', 'dc-api')],
  }),
  sessionBinding({
    number: 8,
    format: mdoc,
    flow: 'redirect',
    objective:
      'Verify that the Relying Party rejects a presentation in mdoc format via redirects whose device signature covers a SessionTranscript that does not match its request.',
    references: DEVICE_AUTH,
    steps: [
      rejected('presentation.transcript-nonce', 'redirect'),
      rejected('presentation.transcript-client-id', 'redirect'),
      rejected('presentation.transcript-response-uri', 'redirect'),
      rejected('presentation.transcript-jwk-thumbprint', 'redirect'),
      rejected('presentation.transcript-client-id-no-prefix', 'redirect'),
      rejected('presentation.transcript-jwk-thumbprint-null', 'redirect'),
    ],
    comments: ['The OIDF verifier test module `oid4vp-1final-verifier-invalid-session-transcript` covers one of these steps.'],
  }),
  sessionBinding({
    number: 9,
    format: mdoc,
    flow: 'dc-api',
    objective:
      'Verify that the Relying Party rejects a presentation in mdoc format via the W3C Digital Credentials API whose device signature covers a SessionTranscript that does not match its request.',
    references: ['[OpenID4VP] section A.4', ...DEVICE_AUTH],
    steps: [
      rejected('presentation.transcript-origin', 'dc-api'),
      rejected('presentation.transcript-nonce', 'dc-api'),
      rejected('presentation.transcript-jwk-thumbprint', 'dc-api'),
      rejected('presentation.transcript-origin-prefixed', 'dc-api'),
    ],
  }),
  // Issue 10: the handover of the other flow, and an `exp` of the KB-JWT that is not a NumericDate.
  sessionBinding({
    number: 11,
    format: mdoc,
    flow: 'redirect',
    objective:
      'Verify that the Relying Party rejects a presentation in mdoc format via redirects whose device signature covers a SessionTranscript with the handover of the W3C Digital Credentials API (`OpenID4VPDCAPIHandover`) instead of `OpenID4VPHandover`.',
    references: ['[OpenID4VP] section B.2.6.1', ...DEVICE_AUTH],
    steps: [rejected('presentation.transcript-dcapi-handover', 'redirect')],
  }),
  sessionBinding({
    number: 12,
    format: mdoc,
    flow: 'dc-api',
    objective:
      'Verify that the Relying Party rejects a presentation in mdoc format via the W3C Digital Credentials API whose device signature covers a SessionTranscript with the handover of redirects (`OpenID4VPHandover`) instead of `OpenID4VPDCAPIHandover`.',
    references: ['[OpenID4VP] section B.2.6.2', ...DEVICE_AUTH],
    steps: [rejected('presentation.transcript-redirect-handover', 'dc-api')],
  }),
  sessionBinding({
    number: 13,
    format: sdJwtVc,
    objective: 'Verify that the Relying Party rejects a presentation in SD-JWT VC format whose KB-JWT carries an `exp` claim that is a string instead of a NumericDate.',
    references: ['[RFC7519] section 2, 4.1.4', ...KB_JWT],
    steps: [rejected('presentation.kb-exp-string')],
  }),
  ...timeCases,
  ...transactionCases,
];
