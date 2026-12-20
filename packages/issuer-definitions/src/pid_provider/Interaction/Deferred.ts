// PP_WS_IA_Deferred (`P-DEF`, issuer catalogue section 5.1.2): a deferred credential response, followed at the
// deferred credential endpoint.
import { defineIssuerTestCase, type FormatVariant, type GrantVariant, relevancy } from '@eudi-pcaf/core';
import { iss, issuance, preconditions, rej, technologyOf } from '../../wording';
import { both, conf, FORMAT, faultStep, GRANT, INTEGRITY, ISOLATED, integrityFaults, MAIN, profileOf, rejUnauthenticated, TIMED_BY_IAT, ufPreconditions } from '../session';

const DEFERRAL = 'The adapter can make the Provider defer an issuance for `SUBJ-1` and complete it later (ICS-10).';
const deferred = (format: FormatVariant, grant: GrantVariant) => issuance(format, grant, { deferred: true });
/**
 * Why the negatives are gated on `PP_WS_IA_MainInteraction_001` and carry the deferred issuance as their first step,
 * instead of naming `PP_WS_IA_Deferred_001` as positive control.
 */
const CONTROL_COMMENT =
  'Step 1 is the positive control of the feature in the same flow: a deferred issuance that the Provider completes. `PP_WS_IA_Deferred_001` is not the gate, since it also requires the HTTP 202 of a pending poll (OpenID4VCI 1.0 section 9.2), which is a separate requirement: a Provider that defers and completes, but answers a pending poll otherwise, still shows here whether it refuses a wrong `transaction_id`.';
/** Issuer catalogue section 8.9: the one faulty deferred credential request of a step is sent while the issuance is complete. */
const COMPLETED_FIRST =
  'The adapter completes the deferred issuance before the deferred credential request that carries the fault is sent, so "still pending" is no second reason to refuse it: a Provider that accepts the request answers with the credential, and the step fails. An answer that the issuance is still pending (HTTP 202, or the HTTP 400 `issuance_pending` of the drafts before OpenID4VCI 1.0) is not a rejection.';
const NOT_DEFERRED =
  'Where the Provider answers the credential request of a step with the credential instead of deferring it, the deferred credential request that carries the fault is never sent, and the step is INCONCLUSIVE.';
const SCN =
  '`CW-1` runs `SCN-I` for `SUBJ-1` without mutation. The credential response is deferred (HTTP 202 with `transaction_id` and `interval`); `CW-1` polls the deferred credential endpoint with the `transaction_id` and its access token, at the `interval`, until the credential arrives.';

const deferred001 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_IA_Deferred_001',
    variants: [format, grant],
    objective: 'Verify that a deferred response carries `transaction_id` and `interval`, and that polling answers HTTP 202 while the issuance is pending and then the credential.',
    references: ['[OpenID4VCI] section 9'],
    profile: profileOf(format, grant, 'P-DEF'),
    relevancy: relevancy.genericOptional,
    technology: technologyOf(format),
    preconditions: [...preconditions.base, DEFERRAL],
    steps: [
      {
        text: `${SCN} The adapter completes the issuance after the first poll answered HTTP 202 (still pending).`,
        run: deferred(format, grant),
        expect: both(iss(format), conf(['deferred-pending'], 'The credential response is HTTP 202 with `transaction_id` and `interval`; at least one poll answers HTTP 202 with `transaction_id` and `interval` (OpenID4VCI 1.0 section 9.2), and a later one the credential.')),
      },
    ],
  });

const deferred002 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_IA_Deferred_002_UF',
    variants: [format, grant],
    control: MAIN,
    objective: 'Verify that the PID Provider rejects an unknown, or already redeemed, `transaction_id`.',
    references: ['[OpenID4VCI] section 9.3'],
    profile: profileOf(format, grant, 'P-DEF'),
    relevancy: relevancy.genericOptional,
    technology: technologyOf(format),
    preconditions: ufPreconditions(DEFERRAL),
    steps: [
      { text: SCN, run: deferred(format, grant), expect: iss(format) },
      faultStep(format, grant, 'deferred.transaction-id-unknown', rej('invalid_transaction_id'), { deferred: true }),
      {
        text: '`CW-1` sends the deferred credential request of step 1 again, with its `transaction_id`, already redeemed, and its access token.',
        run: { kind: 'token-reuse', artifact: 'transaction-id', ofStep: 1 },
        expect: rej('invalid_transaction_id'),
      },
    ],
    comments: [
      CONTROL_COMMENT,
      'The rejection of steps 2 and 3 is judged at the deferred credential endpoint: a flow that the Provider ends at the credential endpoint, with an error or with the credential, did not reach the request with the `transaction_id`, and is INCONCLUSIVE. So is step 3 where step 1 was not deferred: there is no `transaction_id` to redeem again.',
    ],
  });

const deferred003 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_IA_Deferred_003_UF',
    variants: [format, grant],
    control: MAIN,
    objective: 'Verify that the PID Provider rejects a `transaction_id` redeemed with the access token of another session.',
    references: ['[OpenID4VCI] section 9.1'],
    profile: profileOf(format, grant, 'P-DEF'),
    relevancy: relevancy.genericOptional,
    technology: technologyOf(format),
    preconditions: ufPreconditions(DEFERRAL, 'Wallet Unit `CW-2` of `WP-A` (section 3.4).'),
    steps: [
      {
        text: '`CW-2` runs `SCN-I` for `SUBJ-1` without mutation (another session; its access token is used in step 2).',
        run: { ...deferred(format, grant), walletUnit: 'CW-2' },
        expect: iss(format),
      },
      faultStep(format, grant, 'deferred.access-token-foreign', rej(), { deferred: true }),
    ],
    comments: [
      CONTROL_COMMENT,
      'Step 2 is judged at the deferred credential endpoint, where `CW-2` presents the `transaction_id` of `CW-1`.',
      COMPLETED_FIRST,
      NOT_DEFERRED,
    ],
  });

// Catalogue section 8.6: the access token and the DPoP proof at the deferred credential endpoint.

const AT_DEFERRED = 'Steps 2 and later are judged at the deferred credential endpoint: the credential request before it is valid and is answered HTTP 202, and the first deferred credential request carries the fault.';

const deferred004 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_IA_Deferred_004_UF',
    variants: [format, grant],
    control: MAIN,
    objective:
      'Verify that the deferred credential endpoint of the PID Provider rejects a request that presents no access token, a value the Authorization Server never issued, its access token with one character changed, or its access token after it expired.',
    references: ['[OpenID4VCI] sections 9, 9.3 and 8.3.1.1', '[RFC 6750] sections 3 and 3.1'],
    profile: profileOf(format, grant, 'P-DEF'),
    relevancy: relevancy.genericOptional,
    technology: technologyOf(format),
    preconditions: ufPreconditions(DEFERRAL),
    steps: [
      { text: SCN, run: deferred(format, grant), expect: iss(format) },
      faultStep(format, grant, 'access-token.deferred-missing', rejUnauthenticated(), { deferred: true }),
      faultStep(format, grant, 'access-token.deferred-random', rej(), { deferred: true }),
      faultStep(format, grant, 'access-token.deferred-tampered', rej(), { deferred: true }),
      faultStep(format, grant, 'access-token.deferred-expired', rej(), { deferred: true }),
    ],
    comments: [
      CONTROL_COMMENT.replace("whether it refuses a wrong `transaction_id`", 'whether it requires the access token'),
      AT_DEFERRED,
      'OpenID4VCI 1.0 section 9: "The Wallet MUST present to the Deferred Endpoint an Access Token that is valid for the issuance of the Credential(s) previously requested at the Credential Endpoint"; section 9.3 has the Credential Issuer construct the error response "as defined in Section 8.3.1", whose section 8.3.1.1 names the authorization error response of RFC 6750 section 3. The expected results name no error code (issuer catalogue decision 1): RFC 6750 section 3 has the `error` attribute as a SHOULD; `invalid_token` is the code it defines, and the code the Provider answers with is recorded.',
      NOT_DEFERRED,
      `In step 5 the credential request is sent with the fresh access token and answered HTTP 202. ${COMPLETED_FIRST}`,
      'Step 5 waits out the access token: `expires_in`, plus the `T_skew` the Provider declares (ICS-14), plus one minute, counted from the token response, as `PP_WS_SM_TokenBinding_007_UF` does at the credential endpoint. A run executes it only when `ISSUER_MAX_WAIT_SECONDS` (default 600) allows the wait; otherwise the step is NOT APPLICABLE and the verdict is that of the other steps.',
    ],
  });

const deferred005 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_IA_Deferred_005_UF',
    variants: [format, grant],
    control: MAIN,
    objective:
      'Verify that the deferred credential endpoint of the PID Provider rejects a request without a DPoP proof, with a DPoP proof signed with another key than the one the access token is bound to, or with a DPoP proof whose `htm`, `htu` or `ath` is missing or wrong.',
    references: ['[RFC 9449] sections 4.3 and 7.1', '[OpenID4VCI] section 9'],
    profile: profileOf(format, grant, 'P-DEF'),
    relevancy: relevancy.genericOptional,
    technology: technologyOf(format),
    preconditions: ufPreconditions(DEFERRAL),
    steps: [
      { text: SCN, run: deferred(format, grant), expect: iss(format) },
      ...(['dpop.deferred-missing', 'dpop.deferred-other-key', 'dpop.deferred-htm-wrong', 'dpop.deferred-htu-wrong', 'dpop.deferred-ath-missing', 'dpop.deferred-ath-wrong'] as const).map((fault) =>
        faultStep(format, grant, fault, rej(), { deferred: true }),
      ),
    ],
    comments: [
      CONTROL_COMMENT.replace("whether it refuses a wrong `transaction_id`", 'whether it checks the DPoP proof'),
      AT_DEFERRED,
      NOT_DEFERRED,
      'The deferred credential endpoint is a protected resource as the credential endpoint is: RFC 9449 section 7.1 has the resource server "check that a DPoP proof was also received in the DPoP header field of the HTTP request, check the DPoP proof according to the rules in Section 4.3" (items 8, 9 and 12: `htm`, `htu`, `ath`) "and check that the public key of the DPoP proof matches the public key to which the access token is bound per Section 6", and it "MUST NOT grant access to the resource unless all checks are successful". `PP_WS_SM_TokenBinding_002_UF` to `_004_UF` send the same faults to the credential endpoint.',
      'The expected results name no error code (issuer catalogue decision 1): RFC 9449 section 7.1 has the error parameter as a SHOULD. The replay of a DPoP proof is not sent here: a `transaction_id` is redeemed once, so a second request that differs in the proof only does not exist.',
    ],
  });

// Issuer catalogue section 8.8: the DPoP proof itself at the deferred credential endpoint.
const deferred006 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_IA_Deferred_006_UF',
    variants: [format, grant],
    control: MAIN,
    objective:
      'Verify that the deferred credential endpoint of the PID Provider rejects a request whose DPoP proof has a signature that does not verify, `alg` `none` or a MAC algorithm, another `typ`, a `jwk` header with a private key or none, an `iat` outside the acceptance window or none, or no `jti`.',
    references: ['[RFC 9449] sections 4.2, 4.3, 7.1 and 11.1', '[RFC 8725] section 2.1', '[OpenID4VCI] section 9'],
    profile: profileOf(format, grant, 'P-DEF'),
    relevancy: relevancy.genericOptional,
    technology: technologyOf(format),
    preconditions: ufPreconditions(DEFERRAL),
    steps: [{ text: SCN, run: deferred(format, grant), expect: iss(format) }, ...integrityFaults('deferred').map((fault) => faultStep(format, grant, fault, rej(), { deferred: true }))],
    comments: [
      CONTROL_COMMENT.replace("whether it refuses a wrong `transaction_id`", 'whether it validates the DPoP proof'),
      AT_DEFERRED,
      NOT_DEFERRED,
      `${INTEGRITY} Section 7.1 has the resource server "check the DPoP proof according to the rules in Section 4.3", and it "MUST NOT grant access to the resource unless all checks are successful"; the deferred credential endpoint is a protected resource as the credential endpoint is (OpenID4VCI 1.0 section 9).`,
      ISOLATED,
      TIMED_BY_IAT,
      'The expected results name no error code (issuer catalogue decision 1): RFC 9449 section 7.1 has the error parameter as a SHOULD. `PP_WS_IA_Deferred_005_UF` sends the binding faults (no proof, another key, `htm`, `htu`, `ath`) to this endpoint; `PP_WS_SM_TokenBinding_009_UF` and `_010_UF` send the faults of this test case to the credential endpoint.',
    ],
  });

export const definitions = [deferred001, deferred002, deferred003, deferred004, deferred005, deferred006].map((d) => d(FORMAT, GRANT));
