// RP_WS_IA_ProtocolFlow: how the Relying Party handles the steps of a presentation around the presentation itself
// (catalogue scenario SCN-F): its `request_uri` (content type, retrieved twice, with POST and `wallet_nonce`, of a
// finished or unknown transaction), the same-device redirect with its response code (single use, forged, another user
// session, not followed), the wallet's error responses, a late response, a second response, and the `state`. The
// request-side test cases capture the requests without answering them, as in `RP_WS_MS_*`; the others are gated on the
// positive control `RP_WS_IA_MainInteraction_001a`.
import {
  acc,
  comments,
  defineTestCase,
  encryptionKeyOf,
  type ErrorResponseAction,
  type Expectation,
  type Flow,
  type FlowAction,
  faultInfo,
  flows,
  type IcsCondition,
  ics,
  PID,
  pid,
  pidQueryOf,
  preconditions,
  presentation,
  protocols,
  QUERY_PID,
  recorded,
  type Relevancy,
  rej,
  relevancy,
  type StepDefinition,
  step,
  testCaseId,
  UNKNOWN_ERROR_CODE,
  type WalletBehaviour,
} from '@eudi-pcaf/core';
import { requestTestCase } from '../requests';

const CONTROL = 'RP_WS_IA_MainInteraction_001a';
const SD_JWT_VC = 'Presentation of a credential in IETF SD-JWT VC format.';

const requestSide = (testCase: Omit<Parameters<typeof requestTestCase>[0], 'layer' | 'area'>) =>
  requestTestCase({ layer: 'IA', area: 'ProtocolFlow', ...testCase });

interface FlowTestCase {
  number: number;
  unhappyFlow: boolean;
  /** The flow the objective is about; left out when it applies to every flow. */
  flow?: Flow;
  objective: string;
  references: string[];
  relevancy?: Relevancy;
  profile?: IcsCondition[];
  preconditions?: string[];
  steps: StepDefinition[];
  comments?: string[];
  /**
   * The positive control; default `RP_WS_IA_MainInteraction_001a` for an unhappy-flow test case and none for a positive
   * one.
   */
  control?: string;
}

/** The positive control of a flow test case: the one it names, and `RP_WS_IA_MainInteraction_001a` for an unhappy flow. */
const controlOf = (testCase: FlowTestCase) => testCase.control ?? (testCase.unhappyFlow ? CONTROL : undefined);

/** A flow test case: a presentation of `default_credential_pid` in SD-JWT VC format and the steps that continue it. */
const flowTestCase = (testCase: FlowTestCase) =>
  defineTestCase({
    id: testCaseId('WS', 'IA', 'ProtocolFlow', testCase.number, '', testCase.unhappyFlow),
    objective: testCase.objective,
    references: [...testCase.references, protocols.flow(testCase.flow, 'dc+sd-jwt')],
    profile: [ics.requestsSdJwtVc, ...(testCase.flow ? [flows[testCase.flow].profile] : []), ...(testCase.profile ?? [])],
    relevancy: testCase.relevancy ?? relevancy.genericRequired,
    technology: [SD_JWT_VC, ...(testCase.flow ? [flows[testCase.flow].technology] : [])],
    preconditions: [...preconditions.base, ...(controlOf(testCase) ? [preconditions.control(controlOf(testCase) as string)] : []), ...(testCase.preconditions ?? [])],
    ...(controlOf(testCase) ? { control: controlOf(testCase) } : {}),
    steps: testCase.steps,
    comments: [...(testCase.comments ?? []), ...(testCase.flow ? [] : [comments.flow])],
  });

/** A valid presentation of `default_credential_pid` in SD-JWT VC format, with the wallet's deviation from the plain flow. */
const valid = (wallet?: WalletBehaviour) => presentation({ query: pidQueryOf('dc+sd-jwt'), credential: pid.sdJwtVc(), ...(wallet ? { wallet } : {}) });
const continues = (ofStep: number, behaviour: FlowAction['behaviour']): FlowAction => ({ kind: 'flow', ofStep, behaviour });
const errorResponse = (error: ErrorResponseAction['error'], state?: ErrorResponseAction['state']): ErrorResponseAction => ({
  kind: 'error-response',
  query: 'default_query_pid',
  error,
  ...(state ? { state } : {}),
});

/** A presentation via redirects whose `redirect_uri` the Conformance Wallet does not open, as text. */
const presentedT = (transaction: string) =>
  `Perform a presentation for ${QUERY_PID} via redirects (transaction ${transaction}) in which the Conformance Wallet presents ${PID} in a valid Authorization Response, and does not open the \`redirect_uri\` the Relying Party returns.`;

const accepted = acc({ credential: PID });

const redirectWithCode = (): Expectation => ({
  codes: ['REDIRECT'],
  text: 'The `response_uri` answers with HTTP status 200 and `Content-Type` `application/json`, with a `redirect_uri` that carries a `response_code` of at least 22 characters from the base64url alphabet (at least 128 bits) that differs from that of every earlier transaction of the test case.',
});
const released = (transaction: string): Expectation => ({
  codes: ['RELEASED'],
  text: `The front end of the Relying Party shows the user agent the result of ${transaction}: it releases the attributes of its verification result.`,
});
const withheld = (transaction: string): Expectation => ({
  codes: ['WITHHELD'],
  text: `The front end of the Relying Party releases no attribute of ${transaction} to the user agent, and does not answer with HTTP status 5xx.`,
});
const requestRefused = (): Expectation => ({
  codes: ['REQUEST_REFUSED'],
  text: 'The `request_uri` answers with an HTTP status 4xx and does not return a request object.',
});
const errorAcknowledged = (): Expectation => ({
  codes: ['ERROR_ACK', 'REJ'],
  text: 'The `response_uri` answers with HTTP status 200 and `Content-Type` `application/json`. The verification result of the transaction reports a failure and releases no attribute value.',
});
const noSuccess = (): Expectation => ({
  codes: ['NO_SUCCESS'],
  text: 'The verification result of the transaction does not report success and releases no attribute value, and the endpoint that received the error response does not answer with HTTP status 5xx.',
});
const resendRejected = (): Expectation => ({
  codes: ['RESEND_REJ'],
  text: 'The `response_uri` answers the second Authorization Response with an HTTP status 4xx, and the verification result of T1 still reports success with the attributes released in step 1.',
});

/**
 * A valid presentation the Relying Party accepts, as the first step of a test case whose other steps expect only that
 * no success is reported: without it a Relying Party that reports every transaction as failed passes.
 */
const succeeds = (flow: Flow): StepDefinition =>
  step({
    text: `Perform a presentation for ${QUERY_PID} via ${flow === 'redirect' ? 'redirects' : 'the W3C Digital Credentials API'} in which the Conformance Wallet presents ${PID} in a valid Authorization Response.`,
    run: valid(),
    expect: accepted,
  });
const SUCCEEDS_FIRST = (control: string) =>
  `Step 1 shows that the Relying Party reports a valid presentation as verified. \`${control}\`, the positive control, expects a failed transaction, which a Relying Party that reports every transaction as failed shows as well; without step 1 such a Relying Party would pass this test case.`;
const CAN_SUCCEED =
  'The test case is gated by `RP_WS_IA_MainInteraction_001a`: every step expects a failed transaction, which a Relying Party that reports every transaction as failed shows as well.';

const RESPONSE_CODE = ['[OpenID4VP] section 8.2, 13.3', '[HAIP] section 5.1'];
const FRONT_END: IcsCondition[] = [ics.redeemsResponseCode];
const FRONT_END_TEXT =
  'The response code protects against session fixation: only the user agent in which the transaction was started, and which the wallet sends back with the `redirect_uri`, receives the result. The front end of the Relying Party is opened in the user agent that started the transaction, which keeps its session (for example a cookie), or in a fresh user agent without it.';

export const definitions = [
  requestSide({
    number: 1,
    flow: 'redirect',
    objective: 'Verify that the `request_uri` of the Relying Party returns the request object with the media type `application/oauth-authz-req+jwt`.',
    references: ['[RFC9101] section 5.2', '[OpenID4VP] section 5.10.1'],
    checks: ['request-uri-content-type'],
    rule: 'The `request_uri` answers with `Content-Type` `application/oauth-authz-req+jwt`.',
  }),
  requestSide({
    number: 2,
    flow: 'redirect',
    objective: 'Verify that the request object of the Relying Party can be retrieved from its `request_uri` more than once.',
    references: ['[OpenID4VP] section 5.10', '[RFC9101] section 5.2'],
    checks: ['request-uri-refetch'],
    rule: 'The second retrieval returns HTTP status 200 with a request object of the same `client_id`.',
    requestUri: {
      method: 'twice',
      text: `Start a presentation for ${QUERY_PID} via redirects; the Conformance Wallet retrieves the request object from the \`request_uri\` with GET, and then a second time with GET, without answering the request.`,
    },
    comments: [comments.oidf('oid4vp-1final-verifier-request-uri-fetched-twice')],
  }),
  requestSide({
    number: 3,
    flow: 'redirect',
    relevancy: relevancy.genericOptional,
    profile: [ics.usesRequestUriPost],
    objective: 'Verify that the Relying Party, when it sets `request_uri_method` to `post`, returns the `wallet_nonce` the wallet posts in the signed request object.',
    references: ['[OpenID4VP] section 5.10, 5.10.1'],
    checks: ['wallet-nonce'],
    rule: 'The invocation URI carries `request_uri_method` `post`, and the request object returned to the POST carries the posted `wallet_nonce`.',
    requestUri: {
      method: 'post',
      text: `Start a presentation for ${QUERY_PID} via redirects; the Conformance Wallet retrieves the request object with an HTTP POST to the \`request_uri\` that carries \`wallet_metadata\` and a newly generated \`wallet_nonce\`, without answering the request.`,
    },
    comments: [comments.oidf('oid4vp-1final-verifier-request-uri-method-post')],
  }),
  // Coverage audit of 2026-12-18 (catalogue section 8.10).
  requestSide({
    number: 21,
    flow: 'redirect',
    relevancy: relevancy.genericOptional,
    profile: [ics.usesRequestUriPost, ics.encryptsRequestObject],
    objective: 'Verify that the Relying Party, when the wallet posts an encryption key in its `wallet_metadata`, returns the signed request object encrypted to that key with algorithms the wallet names.',
    references: ['[OpenID4VP] section 5.10, 5.10.1, 10', '[RFC9101] section 4, 6.1', '[RFC7519] section 5.2'],
    checks: ['request-object-encryption'],
    rule: 'The answer at `request_uri` is a JWE in compact serialization whose `alg` and `enc` are among the `request_object_encryption_alg_values_supported` and `request_object_encryption_enc_values_supported` of the wallet metadata (`ECDH-ES`; `A128GCM`, `A256GCM`), which decrypts with the key of the `jwks` of the wallet metadata, whose plaintext is the signed request object, and whose `cty` header is `JWT`.',
    requestUri: {
      method: 'post-encrypted',
      text: `Start a presentation for ${QUERY_PID} via redirects; the Conformance Wallet retrieves the request object with an HTTP POST to the \`request_uri\` that carries a newly generated \`wallet_nonce\` and a \`wallet_metadata\` with a public encryption key in \`jwks\` (EC, P-256, \`alg\` \`ECDH-ES\`), \`request_object_encryption_alg_values_supported\` \`["ECDH-ES"]\` and \`request_object_encryption_enc_values_supported\` \`["A128GCM", "A256GCM"]\`, without answering the request.`,
    },
    comments: [
      '[OpenID4VP] section 5.10: "If the Wallet requires the Verifier to encrypt the Request Object, it SHOULD use the `jwks` parameter within the `wallet_metadata` parameter to pass public encryption keys"; section 5.10.1: the answer is "a signed, optionally encrypted, request object as defined in [RFC9101]". Encrypting is the choice of the Relying Party, which the ICS item RP.P.20 declares; this test case checks that a Relying Party that encrypts does it so that the wallet can read the request. [RFC9101] section 4: "the JWT MUST be signed, then encrypted"; [RFC7519] section 5.2: for a Nested JWT the `cty` header parameter "MUST be present; in this case, the value MUST be "JWT"".',
      'The request object inside the JWE is checked like any other by the test cases of `RP_WS_MS` and `RP_WS_SM_RpIntegrity`, which retrieve it without an encryption key. The Conformance Wallet names its encryption algorithms with the metadata parameters of [RFC9101] section 4, since [OpenID4VP] section 10 names none of its own for the request object.',
    ],
  }),
  requestSide({
    number: 22,
    flow: 'redirect',
    relevancy: relevancy.genericOptional,
    profile: [ics.usesRequestUriPost],
    objective: 'Verify that the Relying Party ignores a parameter of the POST to `request_uri` and a member of the `wallet_metadata` that it does not recognise.',
    references: ['[OpenID4VP] section 5.10, 10.1'],
    checks: ['wallet-nonce'],
    rule: 'The `request_uri` answers the POST with a signed request object that carries the posted `wallet_nonce`, as it answers a POST without the unknown parameter and member.',
    requestUri: {
      method: 'post-unknown',
      text: `Start a presentation for ${QUERY_PID} via redirects; the Conformance Wallet retrieves the request object with an HTTP POST to the \`request_uri\` that carries \`wallet_metadata\`, a newly generated \`wallet_nonce\`, the additional form parameter \`rp_conformance_unknown\` and, in \`wallet_metadata\`, the additional member \`rp_conformance_unknown\`, without answering the request.`,
    },
    comments: [
      '[OpenID4VP] section 5.10: "Additional parameters MAY be defined and used in the request to the Request URI Endpoint. The Verifier MUST ignore any unrecognized parameters." Section 10.1 says the same of additional Wallet metadata parameters. A Relying Party that refuses the POST returns no request object, which fails the check; `RP_WS_IA_ProtocolFlow_003` is the same POST without the unknown parameter and member.',
    ],
  }),
  flowTestCase({
    number: 4,
    unhappyFlow: true,
    flow: 'redirect',
    objective: 'Verify that the `request_uri` of the Relying Party returns no request object for a completed transaction or an unknown one.',
    references: ['[OpenID4VP] section 5.10, 14.1'],
    steps: [
      step({
        text: `Perform a presentation for ${QUERY_PID} via redirects (transaction T1) in which the Conformance Wallet presents ${PID} in a valid Authorization Response.`,
        run: valid(),
        expect: accepted,
      }),
      step({ text: 'Retrieve the `request_uri` of T1 again with GET.', run: continues(1, 'request-uri-again'), expect: requestRefused() }),
      step({
        text: 'Start a second presentation (transaction T2) without retrieving its request, and retrieve with GET a `request_uri` that equals that of T1 except that every part in which the `request_uri`s of T1 and T2 differ is replaced by a random value of the same form.',
        run: continues(1, 'request-uri-unknown'),
        expect: requestRefused(),
      }),
    ],
    comments: [
      'An expired transaction is not part of this test case: `RP_WS_IA_ProtocolFlow_011_UF` covers what the Relying Party accepts after the transaction lifetime.',
    ],
  }),
  flowTestCase({
    number: 5,
    unhappyFlow: false,
    flow: 'redirect',
    objective: 'Verify that the Relying Party answers a valid Authorization Response via redirects with a `redirect_uri` that carries a fresh response code.',
    references: [...RESPONSE_CODE, '[OpenID4VP] section 14.2'],
    steps: [
      step({ text: presentedT('T1'), run: valid({ redirect: 'none' }), expect: { ...accepted, codes: ['ACC', 'REDIRECT'], text: `${accepted.text} ${redirectWithCode().text}` } }),
      step({ text: presentedT('T2'), run: valid({ redirect: 'none' }), expect: { ...accepted, codes: ['ACC', 'REDIRECT'], text: `${accepted.text} ${redirectWithCode().text}` } }),
    ],
    comments: [
      'The response code is read from the `response_code` parameter of the `redirect_uri`. Its entropy is judged by its length and alphabet, as for `nonce` and `state` in `RP_WS_MS_ProtocolMessages_003` and `_004`.',
    ],
  }),
  flowTestCase({
    number: 6,
    unhappyFlow: true,
    flow: 'redirect',
    profile: FRONT_END,
    objective: 'Verify that the Relying Party does not complete a transaction via redirects towards the user when the wallet does not open the `redirect_uri`.',
    references: RESPONSE_CODE,
    steps: [
      step({ text: presentedT('T1'), run: valid({ redirect: 'none' }), expect: accepted }),
      step({
        text: 'In the user agent that started T1, open the front end of the Relying Party for T1 without the `redirect_uri`.',
        run: continues(1, 'front-end'),
        expect: withheld('T1'),
      }),
      step({ text: 'In the user agent that started T1, open the `redirect_uri` of T1.', run: continues(1, 'redirect-same'), expect: released('T1') }),
    ],
    comments: [FRONT_END_TEXT, 'Step 3 shows that the front end releases the result once the `redirect_uri` is opened.'],
  }),
  flowTestCase({
    number: 7,
    unhappyFlow: true,
    flow: 'redirect',
    profile: FRONT_END,
    objective: 'Verify that the front end of the Relying Party releases no result when the `redirect_uri` of a transaction is opened in another user session.',
    references: [...RESPONSE_CODE, '[OpenID4VP] section 14.2'],
    steps: [
      step({ text: presentedT('T1'), run: valid({ redirect: 'none' }), expect: accepted }),
      step({
        text: 'Open the `redirect_uri` of T1 in a fresh user agent, which has no session of the user agent that started T1.',
        run: continues(1, 'redirect-fresh'),
        expect: withheld('T1'),
      }),
    ],
    comments: [FRONT_END_TEXT],
  }),
  flowTestCase({
    number: 8,
    unhappyFlow: true,
    flow: 'redirect',
    profile: FRONT_END,
    objective: 'Verify that the front end of the Relying Party redeems a response code once only.',
    references: RESPONSE_CODE,
    steps: [
      step({ text: presentedT('T1'), run: valid({ redirect: 'none' }), expect: accepted }),
      step({ text: 'In the user agent that started T1, open the `redirect_uri` of T1.', run: continues(1, 'redirect-same'), expect: released('T1') }),
      step({ text: 'In the same user agent, open the `redirect_uri` of T1 a second time.', run: continues(1, 'redirect-same'), expect: withheld('T1') }),
    ],
    comments: [FRONT_END_TEXT],
  }),
  flowTestCase({
    number: 9,
    unhappyFlow: true,
    flow: 'redirect',
    profile: FRONT_END,
    objective: 'Verify that the front end of the Relying Party releases no result for a forged response code.',
    references: RESPONSE_CODE,
    steps: [
      step({ text: presentedT('T1'), run: valid({ redirect: 'none' }), expect: accepted }),
      step({
        text: 'In the user agent that started T1, open the `redirect_uri` of T1 with its `response_code` replaced by a random value of the same length and alphabet.',
        run: continues(1, 'redirect-forged'),
        expect: withheld('T1'),
      }),
    ],
    comments: [FRONT_END_TEXT],
  }),
  flowTestCase({
    number: 10,
    unhappyFlow: false,
    flow: 'redirect',
    objective: 'Verify that the Relying Party ends a transaction as failed when the wallet answers with an Authorization Error Response, and acknowledges it with HTTP status 200.',
    references: ['[OpenID4VP] section 8.2, 8.3.1, 8.5'],
    steps: [
      step({
        text: `Start a presentation for ${QUERY_PID} via redirects; the Conformance Wallet answers with an unencrypted Authorization Error Response with \`error\` \`access_denied\` and the \`state\` of the request, posted to the \`response_uri\`.`,
        run: errorResponse('access_denied'),
        expect: errorAcknowledged(),
      }),
      step({
        text: `Start a second presentation for ${QUERY_PID} via redirects; the Conformance Wallet answers it in the same way with \`error\` \`invalid_request\`.`,
        run: errorResponse('invalid_request'),
        expect: errorAcknowledged(),
      }),
    ],
    comments: [
      '[OpenID4VP] section 8.3.1 permits the wallet to send an error response unencrypted even when the request asks for response mode `direct_post.jwt`.',
    ],
  }),
  flowTestCase({
    number: 11,
    unhappyFlow: true,
    objective: 'Verify that the Relying Party rejects an Authorization Response that arrives after the lifetime of its transaction.',
    references: ['[OpenID4VP] section 14.1'],
    preconditions: ['The Relying Party declares its transaction lifetime `T_tx` in its ICS (RP.P.7).'],
    steps: [
      step({
        text: `Start a presentation for ${QUERY_PID}; the Conformance Wallet retrieves the request at once, and sends a valid Authorization Response that presents ${PID} only when \`T_tx\` plus 2 seconds have passed since the start.`,
        run: valid({ late: true }),
        expect: rej(),
      }),
    ],
  }),
  flowTestCase({
    number: 12,
    unhappyFlow: true,
    flow: 'redirect',
    objective: 'Verify that the Relying Party rejects a second Authorization Response for a completed transaction and keeps the result of the first.',
    references: ['[OpenID4VP] section 14.1, 14.3.2'],
    steps: [
      step({
        text: `Perform a presentation for ${QUERY_PID} via redirects (transaction T1) in which the Conformance Wallet presents ${PID} in a valid Authorization Response.`,
        run: valid(),
        expect: accepted,
      }),
      step({ text: 'Post the identical Authorization Response of step 1 to the `response_uri` of T1 again.', run: continues(1, 'resend'), expect: resendRejected() }),
    ],
  }),
  flowTestCase({
    number: 13,
    unhappyFlow: true,
    flow: 'redirect',
    relevancy: relevancy.genericOptional,
    objective: 'Verify that the Relying Party rejects an Authorization Response whose `state` is not that of its request, or is missing, when the request carries a `state`.',
    references: ['[OpenID4VP] section 5.2, 14.3.2'],
    preconditions: ['The requests of the Relying Party via redirects carry a `state`.'],
    steps: (['response.state-other', 'response.state-missing'] as const).map((fault) =>
      step({
        text: `Perform a presentation for ${QUERY_PID} via redirects in which the Conformance Wallet presents ${PID} in an Authorization Response that is valid except that ${faultInfo(fault).text}.`,
        run: presentation({ query: pidQueryOf('dc+sd-jwt'), credential: pid.sdJwtVc(), response: { faults: [fault] } }),
        expect: rej(),
      }),
    ),
    comments: ['A Relying Party whose requests carry no `state` does not meet the precondition, and the test case does not apply to it.'],
  }),
  flowTestCase({
    number: 14,
    unhappyFlow: false,
    flow: 'dc-api',
    objective: 'Verify that the Relying Party ends a transaction via the W3C Digital Credentials API as failed when the wallet returns an error object.',
    references: ['[OpenID4VP] section A.4'],
    steps: [
      step({
        text: `Start a presentation for ${QUERY_PID} via the W3C Digital Credentials API; the Conformance Wallet resolves the request and returns the \`data\` object \`{"error": "access_denied"}\` to the page.`,
        run: errorResponse('access_denied'),
        expect: rej(),
      }),
    ],
    comments: [
      'A cancelled request (the promise of `navigator.credentials.get` rejected) reaches only the page of the Relying Party; neither OpenID4VP nor HAIP defines what the page reports to its back end, so this test case does not cover it.',
    ],
  }),
  // Coverage audit of 2026-12-18 (catalogue section 8.9): the other error codes, a code no specification defines, the
  // `state` of an error response, and the `state` of another transaction in an Authorization Response.
  flowTestCase({
    number: 15,
    unhappyFlow: false,
    flow: 'redirect',
    control: CONTROL,
    objective:
      'Verify that the Relying Party ends a transaction as failed, and acknowledges it with HTTP status 200, for each further error code an Authorization Error Response of the wallet can carry.',
    references: ['[OpenID4VP] section 8.2, 8.3.1, 8.5', '[RFC6749] section 4.1.2.1'],
    steps: (['invalid_scope', 'invalid_client', 'vp_formats_not_supported', 'invalid_request_uri_method', 'invalid_transaction_data', 'wallet_unavailable'] as const).map((error) =>
      step({
        text: `Start a presentation for ${QUERY_PID} via redirects; the Conformance Wallet answers with an unencrypted Authorization Error Response with \`error\` \`${error}\` and the \`state\` of the request, posted to the \`response_uri\`.`,
        run: errorResponse(error),
        expect: errorAcknowledged(),
      }),
    ),
    comments: [
      '`RP_WS_IA_ProtocolFlow_010` sends `access_denied` and `invalid_request`; these are the other error codes of [OpenID4VP] section 8.5. The request of the Relying Party gives no cause for any of them: the test case shows how the Relying Party handles the error response, not that the error applies.',
      CAN_SUCCEED,
    ],
  }),
  flowTestCase({
    number: 16,
    unhappyFlow: true,
    flow: 'redirect',
    control: 'RP_WS_IA_ProtocolFlow_010',
    relevancy: relevancy.genericOptional,
    objective: 'Verify that the Relying Party does not report a transaction as verified when the wallet answers with an Authorization Error Response whose error code no specification defines.',
    references: ['[OpenID4VP] section 8.5', '[RFC6749] section 4.1.2.1'],
    steps: [
      succeeds('redirect'),
      step({
        text: `Start a second presentation for ${QUERY_PID} via redirects; the Conformance Wallet answers with an unencrypted Authorization Error Response with \`error\` \`${UNKNOWN_ERROR_CODE}\`, which no specification defines, and the \`state\` of the request, posted to the \`response_uri\`.`,
        run: errorResponse(UNKNOWN_ERROR_CODE),
        expect: noSuccess(),
      }),
    ],
    comments: [
      'No clause says how a Verifier answers an error code it does not know, so the HTTP status of the answer and whether the transaction ends are not judged (catalogue section 8.9). The response carries no `vp_token`: reporting the transaction as verified, or an HTTP status 5xx, fails.',
      SUCCEEDS_FIRST('RP_WS_IA_ProtocolFlow_010'),
    ],
  }),
  flowTestCase({
    number: 17,
    unhappyFlow: true,
    flow: 'redirect',
    control: 'RP_WS_IA_ProtocolFlow_010',
    relevancy: relevancy.genericOptional,
    objective: 'Verify that the Relying Party does not report a transaction as verified when an Authorization Error Response carries another `state` than that of its request, or none.',
    references: ['[OpenID4VP] section 8.5', '[RFC6749] section 4.1.2.1, 10.12'],
    preconditions: ['The requests of the Relying Party via redirects carry a `state`.'],
    steps: [
      succeeds('redirect'),
      step({
        text: `Start a second presentation for ${QUERY_PID} via redirects; the Conformance Wallet answers with an unencrypted Authorization Error Response with \`error\` \`access_denied\` and a newly generated random \`state\` instead of the \`state\` of the request, posted to the \`response_uri\`.`,
        run: errorResponse('access_denied', 'other'),
        expect: noSuccess(),
      }),
      step({
        text: `Start a third presentation for ${QUERY_PID} via redirects; the Conformance Wallet answers it in the same way with \`error\` \`access_denied\` and without \`state\`.`,
        run: errorResponse('access_denied', 'missing'),
        expect: noSuccess(),
      }),
    ],
    comments: [
      '[RFC6749] section 4.1.2.1 requires the `state` of the request in an error response; it does not say what a client does with an error response that lacks it. Ending the transaction as failed, refusing the error response and leaving the transaction open all pass (catalogue section 8.9).',
      SUCCEEDS_FIRST('RP_WS_IA_ProtocolFlow_010'),
      'A Relying Party whose requests carry no `state` does not meet the precondition, and the test case does not apply to it.',
    ],
  }),
  flowTestCase({
    number: 18,
    unhappyFlow: false,
    flow: 'dc-api',
    control: CONTROL,
    objective: 'Verify that the Relying Party ends a transaction via the W3C Digital Credentials API as failed for each further error code the error object of the wallet can carry.',
    references: ['[OpenID4VP] section 8.5, A.4'],
    steps: (['invalid_request', 'invalid_scope', 'invalid_client', 'vp_formats_not_supported', 'invalid_transaction_data'] as const).map((error) =>
      step({
        text: `Start a presentation for ${QUERY_PID} via the W3C Digital Credentials API; the Conformance Wallet resolves the request and returns the \`data\` object \`{"error": "${error}"}\` to the page.`,
        run: errorResponse(error),
        expect: rej(),
      }),
    ),
    comments: ['`RP_WS_IA_ProtocolFlow_014` returns `access_denied`; these are further error codes of [OpenID4VP] section 8.5.', CAN_SUCCEED],
  }),
  flowTestCase({
    number: 19,
    unhappyFlow: true,
    flow: 'dc-api',
    control: 'RP_WS_IA_ProtocolFlow_014',
    relevancy: relevancy.genericOptional,
    objective: 'Verify that the Relying Party does not report a transaction via the W3C Digital Credentials API as verified when the wallet returns an error object whose error code no specification defines.',
    references: ['[OpenID4VP] section 8.5, A.4'],
    steps: [
      succeeds('dc-api'),
      step({
        text: `Start a second presentation for ${QUERY_PID} via the W3C Digital Credentials API; the Conformance Wallet resolves the request and returns the \`data\` object \`{"error": "${UNKNOWN_ERROR_CODE}"}\` to the page.`,
        run: errorResponse(UNKNOWN_ERROR_CODE),
        expect: noSuccess(),
      }),
    ],
    comments: [
      'Whether the transaction ends as failed or stays open is not judged; reporting it as verified, or an HTTP status 5xx of the back end, fails (catalogue section 8.9).',
      SUCCEEDS_FIRST('RP_WS_IA_ProtocolFlow_014'),
    ],
  }),
  flowTestCase({
    number: 20,
    unhappyFlow: true,
    flow: 'redirect',
    relevancy: relevancy.genericUndefined,
    objective: 'Record how the Relying Party handles an Authorization Response that carries the `state` of another of its open transactions.',
    references: ['[OpenID4VP] section 5.2, 14.3.2'],
    preconditions: ['The requests of the Relying Party via redirects carry a `state`.'],
    steps: [
      step({
        text: `Start a presentation for ${QUERY_PID} via redirects (transaction T1) and record the \`state\` of its request. Send no response for T1.`,
        run: { kind: 'start', query: 'default_query_pid' },
        expect: { ...encryptionKeyOf('T1'), text: 'The request of T1 is retrieved; it carries a `state`, and an encryption key in its `client_metadata`.' },
      }),
      step({
        text: `Perform a presentation for ${QUERY_PID} via redirects (transaction T2) in which the Conformance Wallet presents ${PID} in an Authorization Response, posted to the \`response_uri\` of T2 and encrypted to the key of T2, that is valid except that ${faultInfo('response.state-other-transaction').text}.`,
        run: presentation({ query: pidQueryOf('dc+sd-jwt'), credential: pid.sdJwtVc(), response: { faults: ['response.state-other-transaction'], stateOfStep: 1 } }),
        expect: recorded(),
      }),
    ],
    comments: [
      'Informational (catalogue section 8.12). `RP_WS_IA_ProtocolFlow_013_UF` sends a random `state`; here the value is one the Relying Party issued itself and still expects, for T1. The presentation is bound to the `nonce` of T2, posted to the `response_uri` of T2 and encrypted to the key of T2.',
      '[OpenID4VP] section 14.3.2 says the Verifier "SHOULD protect its Response URI from inadvertent requests by checking that the value of the received state parameter corresponds to a recent Authorization Request"; the `state` of T1 is the value of a recent Authorization Request, so a Relying Party that identifies the transaction by its `response_uri`, `nonce` and encryption key and accepts follows the sentence. Section 5.3 requires the Verifier to "check that the same state value is returned in the Authorization Response" only when a presentation without holder binding is requested, and `default_query_pid` requires holder binding. No clause read requires the rejection, so the outcome is recorded; a Relying Party that compares the `state` with that of the transaction rejects.',
      'A Relying Party whose requests carry no `state` does not meet the precondition, and the test case does not apply to it.',
    ],
  }),
];
