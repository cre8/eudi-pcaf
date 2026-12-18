// PP_WS_IA_Notification (`P-NOT`, issuer catalogue section 5.1.2): the notification endpoint, with the
// `notification_id` of a credential response and the access token of its session.
import { defineIssuerTestCase, type FormatVariant, type GrantVariant, type IssuerExpectation, type IssuerStepDefinition, relevancy, SESSION_FAULTS, type SessionFaultId } from '@eudi-pcaf/core';
import { iss, issuance, preconditions, rej, technologyOf } from '../../wording';
import { conf, FORMAT, GRANT, INTEGRITY, ISOLATED, integrityFaults, MAIN, profileOf, recorded, rejAny, rejUnauthenticated, TIMED_BY_IAT, ufPreconditions } from '../session';

type NotificationEvent = 'credential_accepted' | 'credential_failure' | 'credential_deleted';
const VCI = '[OpenID4VCI] section 11';

const issue = (format: FormatVariant, grant: GrantVariant): IssuerStepDefinition => ({
  text: '`CW-1` runs `SCN-I` for `SUBJ-1` without mutation; the credential response carries a `notification_id`.',
  run: issuance(format, grant),
  expect: iss(format),
});

const notify = (ofStep: number, event: NotificationEvent): IssuerStepDefinition => ({
  text: `\`CW-1\` sends a notification request with the \`notification_id\` of step ${ofStep}, \`event\` \`${event}\`, the access token of step ${ofStep} and a DPoP proof.`,
  run: { kind: 'notification', ofStep, event, faults: [] },
  expect: conf(['notification-2xx'], 'The notification endpoint answers with HTTP 2xx (OpenID4VCI 1.0 section 11.2: "MUST respond with an HTTP status code in the 2xx range"); whether it is the RECOMMENDED 204 is recorded.'),
});

const notification001 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_IA_Notification_001',
    variants: [format, grant],
    objective: 'Verify that the PID Provider accepts the notification events `credential_accepted`, `credential_failure` and `credential_deleted` with HTTP 2xx.',
    references: [`${VCI}.1`, `${VCI}.2`],
    profile: profileOf(format, grant, 'P-NOT'),
    relevancy: relevancy.genericOptional,
    technology: technologyOf(format),
    preconditions: preconditions.base,
    steps: [issue(format, grant), notify(1, 'credential_accepted'), issue(format, grant), notify(3, 'credential_failure'), issue(format, grant), notify(5, 'credential_deleted')],
    comments: [
      'Each event is sent for a credential of its own, since a `notification_id` belongs to one credential response.',
      'OpenID4VCI 1.0 section 11.2 requires a 2xx and only RECOMMENDS 204, so another 2xx (EUDIPLO answers 201) passes and is recorded in the check detail (spec review 2026-11-20, issuer catalogue section 8.3).',
    ],
  });

const notification002 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_IA_Notification_002_UF',
    variants: [format, grant],
    control: MAIN,
    objective: 'Verify that the PID Provider rejects an unknown `notification_id`, and record how it answers an unknown event.',
    references: [`${VCI}.3`],
    profile: profileOf(format, grant, 'P-NOT'),
    relevancy: relevancy.genericOptional,
    technology: technologyOf(format),
    preconditions: ufPreconditions(),
    steps: [
      issue(format, grant),
      {
        text: '`CW-1` sends the notification request of the positive case for step 1, except that its `notification_id` is a random value the credential response did not issue (fault `notification.id-unknown`).',
        run: { kind: 'notification', ofStep: 1, event: 'credential_accepted', faults: ['notification.id-unknown'] },
        expect: rejAny('invalid_notification_id', 'invalid_notification_request'),
      },
      {
        text: '`CW-1` sends the notification request of the positive case for step 1, except that its `event` is `foo` (fault `notification.event-unknown`).',
        run: { kind: 'notification', ofStep: 1, event: 'credential_accepted', faults: ['notification.event-unknown'] },
        expect: {
          codes: ['INFO'],
          text: 'The answer is recorded. OpenID4VCI 1.0 section 11.3 prescribes HTTP 400 with an error object only "When the `notification_id` value is invalid"; for an unknown `event` it names `invalid_notification_request` as a code that SHOULD be used, without requiring an error response, so no verdict is given on it.',
        },
      },
    ],
    comments: [
      'Step 3 is informational (spec review 2026-11-20, issuer catalogue section 8.3): the MUST of section 11.3 is scoped to an invalid `notification_id`, which step 2 tests.',
    ],
  });

const notification003 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_IA_Notification_003',
    variants: [format, grant],
    objective: 'Verify that a `credential_deleted` notification, or no notification at all, does not revoke the credential or otherwise act against the User.',
    references: ['[ARF] Annex 2, PAD_03', `${VCI}.1`],
    profile: profileOf(format, grant, 'P-NOT'),
    relevancy: relevancy.specificOptional,
    technology: technologyOf(format),
    preconditions: preconditions.base,
    steps: [
      issue(format, grant),
      {
        text: '`CW-1` sends a notification request with the `notification_id` of step 1 and `event` `credential_deleted`.',
        run: { kind: 'notification', ofStep: 1, event: 'credential_deleted', faults: [] },
        expect: { codes: ['UNCHANGED'], text: 'The credential of step 1 stays valid in the status list the Provider publishes after the notification.' },
      },
      {
        text: '`CW-1` runs `SCN-I` for `SUBJ-1` without mutation and sends no notification.',
        run: issuance(format, grant),
        expect: { codes: ['ISS', 'UNCHANGED'], text: 'The Provider issues the credential, and it stays valid in the status list the Provider publishes.' },
      },
    ],
    comments: ['`UNCHANGED` is observed once, right after the step: the Provider re-signs its status list on every change (ICS-06.T_rev), so a revocation would show.'],
  });

// Catalogue section 8.6: the access token and the DPoP proof at the notification endpoint.

/** A notification request for the credential of step `ofStep` with one fault, worded against the valid one of step `valid`. */
const faultyNotification = (ofStep: number, valid: number, fault: SessionFaultId, expect: IssuerExpectation): IssuerStepDefinition => ({
  text: `\`CW-1\` sends the notification request of step ${valid} again (the \`notification_id\` of step ${ofStep}, \`event\` \`credential_accepted\`), except that ${SESSION_FAULTS[fault].text.replace('the earlier step', `step ${valid}`)} (fault \`${fault}\`).`,
  run: { kind: 'notification', ofStep, event: 'credential_accepted', faults: [fault] },
  expect,
});

const VALID_FIRST =
  'Step 2 is the positive control of the endpoint in the same flow: the valid notification request, which the faulty ones repeat with one property changed. OpenID4VCI 1.0 section 11 makes the notification idempotent ("When the Credential Issuer receives multiple identical calls from the Wallet for the same `notification_id`, it returns success"), so the repetition itself is no fault.';

const notification004 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_IA_Notification_004_UF',
    variants: [format, grant],
    control: MAIN,
    objective:
      'Verify that the notification endpoint of the PID Provider rejects a request that presents no access token, a value the Authorization Server never issued, its access token with one character changed, or its access token after it expired; and record how it answers the `notification_id` of one session sent with the access token of another.',
    references: [VCI, `${VCI}.3`, '[RFC 6750] sections 3 and 3.1'],
    profile: profileOf(format, grant, 'P-NOT'),
    relevancy: relevancy.genericOptional,
    technology: technologyOf(format),
    preconditions: ufPreconditions('Wallet Unit `CW-2` of `WP-A` (section 3.4).'),
    steps: [
      issue(format, grant),
      notify(1, 'credential_accepted'),
      faultyNotification(1, 2, 'access-token.notification-missing', rejUnauthenticated()),
      faultyNotification(1, 2, 'access-token.notification-random', rej()),
      faultyNotification(1, 2, 'access-token.notification-tampered', rej()),
      {
        text: '`CW-2` runs `SCN-I` for `SUBJ-1` without mutation (another session; its access token and DPoP key are used in step 7).',
        run: { ...issuance(format, grant), walletUnit: 'CW-2' },
        expect: iss(format),
      },
      {
        ...faultyNotification(
          1,
          2,
          'notification.id-foreign',
          recorded(
            'OpenID4VCI 1.0 section 11.3 requires HTTP 400 "When the `notification_id` value is invalid" and does not say that a `notification_id` is invalid for another access token than the one of its credential response; section 11.1 only has it identify "an issuance flow". Refusing it is the hardened behaviour.',
          ),
        ),
        text: `\`CW-2\` sends a notification request with \`event\` \`credential_accepted\`, in which ${SESSION_FAULTS['notification.id-foreign'].text.replace('its notification request is sent by another Wallet Unit, with', 'it presents').replace('that unit\'s own session', 'its own session of step 6')} to \`CW-1\` in step 1 (fault \`notification.id-foreign\`).`,
      },
      faultyNotification(1, 2, 'access-token.notification-expired', rej()),
    ],
    comments: [
      VALID_FIRST,
      'OpenID4VCI 1.0 section 11: "The Wallet MUST present to the Notification Endpoint a valid Access Token issued at the Token Endpoint as defined in Section 6"; section 11.3: "If the Notification Request does not contain an Access Token or contains an invalid Access Token, the Notification Endpoint returns an Authorization Error Response, such as defined in Section 3 of [RFC6750]." The expected results name no error code (issuer catalogue decision 1): RFC 6750 section 3 has the `error` attribute as a SHOULD, and RFC 9449 section 7.1 the error parameter.',
      'Step 7 is informational by the rule of issuer catalogue section 8.3: no specification binds a `notification_id` to the access token of its credential response.',
      'Step 8 waits out the access token of step 1: `expires_in`, plus the `T_skew` the Provider declares (ICS-14), plus one minute, counted from the token response of step 1. It runs last, since no later step could use that token. A run executes it only when `ISSUER_MAX_WAIT_SECONDS` (default 600) allows the wait; otherwise the step is NOT APPLICABLE.',
    ],
  });

const notification005 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_IA_Notification_005_UF',
    variants: [format, grant],
    control: MAIN,
    objective:
      'Verify that the notification endpoint of the PID Provider rejects a request without a DPoP proof, with a DPoP proof signed with another key than the one the access token is bound to, or with a DPoP proof whose `htm`, `htu` or `ath` is missing or wrong; and record whether it accepts a DPoP proof it has seen before.',
    references: ['[RFC 9449] sections 4.3, 7.1 and 11.1', VCI],
    profile: profileOf(format, grant, 'P-NOT'),
    relevancy: relevancy.genericOptional,
    technology: technologyOf(format),
    preconditions: ufPreconditions(),
    steps: [
      issue(format, grant),
      notify(1, 'credential_accepted'),
      ...(
        ['dpop.notification-missing', 'dpop.notification-other-key', 'dpop.notification-htm-wrong', 'dpop.notification-htu-wrong', 'dpop.notification-ath-missing', 'dpop.notification-ath-wrong'] as const
      ).map((fault) => faultyNotification(1, 2, fault, rej())),
      faultyNotification(
        1,
        2,
        'dpop.notification-jti-replayed',
        recorded('RFC 9449 section 11.1 says that servers "can store the jti value of each DPoP proof" to prevent its reuse, and states no rejection the server MUST give (issuer catalogue section 8.4).'),
      ),
    ],
    comments: [
      VALID_FIRST,
      'The notification endpoint is a protected resource as the credential endpoint is: RFC 9449 section 7.1 has the resource server check that a DPoP proof was received, check it by section 4.3 and check that its key is the one the access token is bound to, and it "MUST NOT grant access to the resource unless all checks are successful". `PP_WS_SM_TokenBinding_002_UF` to `_004_UF` send the same faults to the credential endpoint. The expected results name no error code (issuer catalogue decision 1).',
      'Step 9 sends the DPoP proof of the notification request of step 2 unchanged, within `T_proof` of it; step 2 is its control, the same request with a fresh proof. A Provider that uses a DPoP server nonce may refuse the proof for its nonce (`use_dpop_nonce`); the Conformance Wallet sends the replayed proof once.',
    ],
  });

// Issuer catalogue section 8.8: the DPoP proof itself at the notification endpoint.
const notification006 = (format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: 'PP_WS_IA_Notification_006_UF',
    variants: [format, grant],
    control: MAIN,
    objective:
      'Verify that the notification endpoint of the PID Provider rejects a request whose DPoP proof has a signature that does not verify, `alg` `none` or a MAC algorithm, another `typ`, a `jwk` header with a private key or none, an `iat` outside the acceptance window or none, or no `jti`.',
    references: ['[RFC 9449] sections 4.2, 4.3, 7.1 and 11.1', '[RFC 8725] section 2.1', VCI],
    profile: profileOf(format, grant, 'P-NOT'),
    relevancy: relevancy.genericOptional,
    technology: technologyOf(format),
    preconditions: ufPreconditions(),
    steps: [issue(format, grant), notify(1, 'credential_accepted'), ...integrityFaults('notification').map((fault) => faultyNotification(1, 2, fault, rej()))],
    comments: [
      VALID_FIRST,
      `${INTEGRITY} Section 7.1 has the resource server "check the DPoP proof according to the rules in Section 4.3", and it "MUST NOT grant access to the resource unless all checks are successful"; the notification endpoint is a protected resource as the credential endpoint is (OpenID4VCI 1.0 section 11).`,
      ISOLATED,
      TIMED_BY_IAT,
      'The expected results name no error code (issuer catalogue decision 1). `PP_WS_IA_Notification_005_UF` sends the binding faults (no proof, another key, `htm`, `htu`, `ath`) and the replay to this endpoint; `PP_WS_SM_TokenBinding_009_UF` and `_010_UF` send the faults of this test case to the credential endpoint.',
    ],
  });

export const definitions = [notification001, notification002, notification003, notification004, notification005, notification006].map((d) => d(FORMAT, GRANT));
