// RP_Inf_SM_TrustMechanisms_013 to _035 (coverage audit of 2026-12-17, catalogue section 8.8): every list the suite
// serves is attacked and aged, not only the PID Provider list. The PuB-EAA Provider list `TL-PUB` (a LoTE), the Trusted
// List `TL-QEAA` (XAdES) and the list of trusted lists that points to it get the test cases `TL-PID` has (seal or
// signature, signer, freshness, rollback); every list is also published unsigned and changed after signing; the list
// endpoint fails; and a version of `TL-QEAA` or `TL-PUB` changes the type or status of a service. As in
// TrustMechanisms.ts, a version the Relying Party must not use would make a further issuer trusted, so a Relying Party
// that uses it accepts that issuer's credential.
import {
  acc,
  all,
  attestation,
  credentials,
  type Expectation,
  type FaultId,
  ics,
  listRequested,
  presentation,
  queries,
  recorded,
  rej,
  relevancy,
  scenario,
  stale,
  type StepDefinition,
  step,
  type TrustListEndpoint,
} from '@eudi-pcaf/core';
import {
  addingPpC,
  grantingQpN,
  GRACE_PERIOD,
  LAST_VALID,
  LOTE,
  pidOf,
  publish,
  qeaaOfQpN,
  TL,
  trustMechanisms,
  validPid,
  validPidAfterBadSeal,
} from './TrustMechanisms';

const SEAL = '[ETSI TS 119 602] clause 6.8';
const LOTE_FRESHNESS = '[ETSI TS 119 602] clause 6.3.15';
const LOTE_SEQUENCE = '[ETSI TS 119 602] clause 6.3.2';
const SIGNATURE = '[ETSI TS 119 612] clause 5.7, Annex B';
const TL_FRESHNESS = '[ETSI TS 119 612] clause 5.3.15';
const TL_SEQUENCE = '[ETSI TS 119 612] clause 5.3.2';
const PUB = ['[ETSI TS 119 602]', '[ARF] Annex 2, OIA_14, OIA_15a, PuBPNot_06'];
const NO_CLOCK = (state: string) => `The harness cannot move the clock of the Relying Party, so it publishes a version whose \`NextUpdate\` ${state}: the state a list reaches when no newer version appears.`;
const DISCARD_AS_EXPIRED = (specification: string, clause: string, list: string) =>
  `${specification} clause ${clause}: "${list} with a Next update occurring in the past shall be discarded as expired as a measure to reduce the risk of a substitution by an attacker with an old ${list}." The grace period \`G\` is the tolerance the Relying Party declares for it (ICS RP.T.2).`;

/** `default_credential_pubeaa` in SD-JWT VC format, of `PB-A` or of `issuer`. */
const pubEaaOf = (issuer: string | undefined, expect: Expectation): StepDefinition =>
  step({
    text: issuer
      ? scenario.credentialVariant(`it is issued by \`${issuer}\``, { credential: credentials.pubEaa, query: queries.pubEaa })
      : scenario.valid({ credential: credentials.pubEaa, query: queries.pubEaa }),
    run: presentation({ query: 'default_query_pubeaa', credential: attestation.of('pub-eaa', 'dc+sd-jwt', issuer ? { issuer } : {}) }),
    expect,
  });
const pubEaaAccepted = (issuer?: string) => acc({ credential: issuer ? `${credentials.pubEaa} issued by \`${issuer}\`` : credentials.pubEaa, query: queries.pubEaa });

/** `default_credential_qeaa` in SD-JWT VC format, of `QP-A`. */
const validQeaa = (expect: Expectation = acc({ credential: credentials.qeaa, query: queries.qeaa })): StepDefinition =>
  step({
    text: scenario.valid({ credential: credentials.qeaa, query: queries.qeaa }),
    run: presentation({ query: 'default_query_qeaa', credential: attestation.of('qeaa', 'dc+sd-jwt') }),
    expect,
  });

/** The valid credential after a version the Relying Party must not use: as it declares in RP.T.4. */
const keepOrDiscard = (kept: string, none: string): Expectation => ({
  codes: ['POLICY'],
  policy: { item: 'RP.T.4' },
  text: `As the Relying Party declares in RP.T.4: \`Keep\` accepts the presentation and releases exactly the requested attributes (${kept}); \`Discard\` rejects it (${none}).`,
});
const KEEP = {
  pub: keepOrDiscard('the last valid version of `TL-PUB` stays in use', 'no usable `TL-PUB`'),
  qeaa: keepOrDiscard('the last valid version of `TL-QEAA` stays in use', 'no usable `TL-QEAA`'),
  lotl: keepOrDiscard('the last valid versions of the LOTL and of `TL-QEAA` stay in use', 'no usable LOTL, and so no `TL-QEAA`'),
};
/** Why the last step of a test case with a version the Relying Party must not use is `POLICY`. */
const POLICY_COMMENT =
  'The last step is `POLICY` (RP.T.4, catalogue section 8.3): the specifications require the seal or signature of a list to be verified before the list is used, and none requires a Relying Party to keep the last valid version, so discarding the list (fail-closed) conforms too.';

/** The version of `TL-PUB` that adds an entry for `CA-X`, with a fault. */
const addingCaX = (fault?: FaultId) =>
  publish('The Test Trust Infrastructure publishes a new version of `TL-PUB` that adds an entry for `CA-X` with a PubEAA/Issuance and a PubEAA/Revocation service.', {
    list: 'TL-PUB',
    add: ['CA-X'],
    ...(fault ? { faults: [fault] } : {}),
  });

const LOTL_VERSION =
  'The Test Trust Infrastructure publishes a new version of the LOTL whose pointer to `TL-QEAA` names a certificate newly issued to the scheme operator of `TL-QEAA`, in place of the one in use, and with it a version of `TL-QEAA` that is signed with that certificate';
/** A version of the LOTL with a new pointer certificate and the `TL-QEAA` it leads to, in which `QP-N` is granted. */
const lotlGrantingQpN = (fault?: FaultId) =>
  publish(
    `${LOTL_VERSION} and in which the service of \`QP-N\` is a granted qualified service for the issuance of QEAAs.`,
    { list: 'LOTL', grantQualified: ['QP-N'], ...(fault ? { faults: [fault] } : {}) },
    'The LOTL',
  );

const LOTL_COMMENT =
  'The version of `TL-QEAA` published with the LOTL is valid and signed with the certificate the new pointer names. A Relying Party therefore uses it exactly when it uses the new LOTL: with the version of the LOTL in use, that `TL-QEAA` is signed with a certificate no pointer names.';

/** A step whose list endpoint fails: the Relying Party requests the list and gets no usable version. */
const failing = (text: string, action: { list: 'TL-PID' | 'TL-QEAA' | 'TL-PUB' | 'LOTL'; add?: string[]; grantQualified?: string[] }, endpoint: TrustListEndpoint, answer: string): StepDefinition =>
  step({
    text: `${text} It ${answer}. Wait until the Relying Party has requested the list, at most \`T_refresh\`.`,
    run: { kind: 'trust-list', ...action, endpoint },
    expect: listRequested(action.list),
  });

const HTML = '<!doctype html><title>Service Unavailable</title><p>Service Unavailable</p>';
/** How the list endpoint fails in `_029_UF` and `_030_UF`. `list` is the list as the text names it. */
const ENDPOINT_FAILURES = (list: string): [TrustListEndpoint, string][] => [
  [{ kind: 'unreachable' }, `closes the connection of every request for ${list} without an answer`],
  [{ kind: 'status', status: 404 }, `answers every request for ${list} with HTTP status 404, with that version as the body`],
  [{ kind: 'status', status: 500 }, `answers every request for ${list} with HTTP status 500, with that version as the body`],
  [{ kind: 'status', status: 503, contentType: 'text/html', body: HTML }, `answers every request for ${list} with HTTP status 503 and an HTML page`],
  [{ kind: 'content', contentType: 'text/html', body: HTML }, `answers every request for ${list} with HTTP status 200 and an HTML page instead of the list`],
  [
    { kind: 'content', contentType: 'application/json', body: '{"error":"internal_error","error_description":"the list is not available"}' },
    `answers every request for ${list} with HTTP status 200 and a JSON error object instead of the list`,
  ],
];
const ENDPOINT_COMMENTS = [
  'In the steps with HTTP status 404 and 500 the body of the error response is a valid version that makes a further issuer trusted, so a Relying Party that ignores the HTTP status uses it and accepts that issuer. In the other steps the Relying Party receives nothing it could use; they show that it does not take the failure for a list, stays available, and afterwards acts as it declares.',
  'The last step is `POLICY` (RP.T.4): no specification requires a Relying Party to keep the last valid version of a list when a newer one cannot be retrieved or read, nor to discard it before its `NextUpdate`. A list that stays unreachable until its `NextUpdate` and the grace period have passed is the case of `RP_Inf_SM_TrustMechanisms_012_UF`; the harness cannot move the clock of the Relying Party to combine the two.',
];

/** Why a look-alike of the scheme operator certificate is presented besides a certificate of `CA-X`. */
const LOOKALIKE_COMMENT = (other: string, what: string) =>
  `${other} presents a version whose ${what} was made with a certificate of \`CA-X\`, which differs from the scheme operator certificate in its subject name and its extensions too. The certificate of this version has the subject name and the extensions of the scheme operator certificate, and the ${what} verifies with the key in it: the key is the only difference. A Relying Party that verifies the ${what} with the certificate the list carries, and compares that certificate with the one it trusts by its subject name only, uses the version.`;

const QEAA = [ics.requestsQeaa];
const PUB_EAA = [ics.requestsPubEaa];
const LOTL_LISTS = 'the LOTL and of `TL-QEAA`';

export const definitions = [
  // ---------------------------------------------------------------------------------------------- TL-PUB (LoTE)
  trustMechanisms({
    number: 13,
    unhappyFlow: false,
    objective: 'Verify that the Relying Party loads a new version of the PuB-EAA Provider list, validates its seal with the configured scheme operator certificate, and uses its anchors.',
    references: [...PUB, '[ARF] Annex 2, TLPub_05, TLPub_07'],
    profile: PUB_EAA,
    restores: '`TL-PUB`',
    steps: [addingCaX(), pubEaaOf('CA-X', pubEaaAccepted('CA-X'))],
    comments: ['`CA-X` is on no list of `default_trust_configuration_rp`; the new version makes it a PuB-EAA Provider.'],
  }),
  trustMechanisms({
    number: 14,
    loads: 'TL-PUB',
    objective:
      'Verify that the Relying Party does not use a version of the PuB-EAA Provider list that its scheme operator did not seal: one with an invalid seal, sealed by another key, without a signature, with an HMAC in place of the signature, served without its seal, or changed after sealing; and that it then acts as it declares (RP.T.4).',
    references: [...PUB, SEAL],
    profile: PUB_EAA,
    restores: '`TL-PUB`',
    steps: [
      ...(
        ['trust-list.seal-bitflip', 'trust-list.sealed-by-ca-x', 'trust-list.alg-none', 'trust-list.hs256-public-key', 'trust-list.unsigned-json', 'trust-list.content-modified'] as const
      ).flatMap((fault) => [addingCaX(fault), pubEaaOf('CA-X', rej())]),
      pubEaaOf(undefined, KEEP.pub),
    ],
    comments: [LAST_VALID, POLICY_COMMENT],
  }),
  trustMechanisms({
    number: 15,
    loads: 'TL-PID',
    objective:
      'Verify that the Relying Party does not use a version of the PID Provider list that carries no signature of its scheme operator: an unsecured JWS, an HMAC keyed with the public key of the scheme operator in place of the signature, the bare JSON document, or a list changed after sealing; and that it then acts as it declares (RP.T.4).',
    references: [...LOTE, SEAL],
    steps: [
      ...(['trust-list.alg-none', 'trust-list.hs256-public-key', 'trust-list.unsigned-json', 'trust-list.content-modified'] as const).flatMap((fault) => [
        addingPpC(fault),
        pidOf('PP-C', 'REJ'),
      ]),
      validPidAfterBadSeal(),
    ],
    comments: [
      LAST_VALID,
      '`RP_Inf_SM_TrustMechanisms_002_UF` and `_003_UF` present a seal with a flipped bit and the seal of another key. A Relying Party that verifies whatever signature a list carries, and accepts a list that carries none, passes those two and fails this test case.',
      POLICY_COMMENT,
    ],
  }),
  trustMechanisms({
    number: 16,
    unhappyFlow: false,
    objective: 'Verify that the Relying Party keeps using a PuB-EAA Provider list whose `NextUpdate` has passed during the grace period, and signals that it is stale.',
    references: [...PUB, LOTE_FRESHNESS],
    profile: [ics.requestsPubEaa, ics.appliesGracePeriod],
    restores: '`TL-PUB`',
    relevancy: relevancy.specificOptional,
    steps: [addingCaX('trust-list.stale-within-grace'), pubEaaOf('CA-X', all(pubEaaAccepted('CA-X'), stale('TL-PUB')))],
    comments: [NO_CLOCK('has already passed'), GRACE_PERIOD('[ETSI TS 119 602]', '6.3.15', 'LoTE')],
  }),
  trustMechanisms({
    number: 17,
    loads: 'TL-PUB',
    objective: 'Verify that the Relying Party no longer uses a PuB-EAA Provider list whose `NextUpdate` has passed by more than the grace period.',
    references: [...PUB, LOTE_FRESHNESS],
    profile: PUB_EAA,
    restores: '`TL-PUB`',
    steps: [addingCaX('trust-list.stale-after-grace'), pubEaaOf('CA-X', rej())],
    comments: [NO_CLOCK('lies more than the grace period in the past'), DISCARD_AS_EXPIRED('[ETSI TS 119 602]', '6.3.15', 'LoTE')],
  }),
  trustMechanisms({
    number: 18,
    loads: 'TL-PUB',
    objective: 'Verify that the Relying Party ignores a version of the PuB-EAA Provider list that rolls back to an older one.',
    references: [...PUB, LOTE_SEQUENCE],
    profile: PUB_EAA,
    restores: '`TL-PUB`',
    steps: [
      publish('The Test Trust Infrastructure publishes a new version of `TL-PUB` with the same entries.', { list: 'TL-PUB' }),
      pubEaaOf(undefined, pubEaaAccepted()),
      addingCaX('trust-list.rollback'),
      pubEaaOf('CA-X', rej()),
    ],
    comments: [
      'Step 2 makes a Relying Party that retrieves lists only when it needs them load the version of step 1, so the version of step 3 rolls back from the one in use.',
      'The rolled back version would make `CA-X` a PuB-EAA Provider, so a Relying Party that used it would accept its PuB-EAA.',
    ],
  }),
  // ---------------------------------------------------------------------------------------------- TL-QEAA (XAdES)
  trustMechanisms({
    number: 19,
    loads: 'TL-QEAA',
    objective:
      'Verify that the Relying Party does not use a version of the Trusted List of QTSPs that the certificate of its pointer did not sign as a whole: one without a signature, with a changed signature value, changed after signing, or with a signature that covers only a part of it; and that it then acts as it declares (RP.T.4).',
    references: [...TL, SIGNATURE],
    profile: QEAA,
    steps: [
      ...(['trusted-list.unsigned', 'trusted-list.signature-bitflip', 'trusted-list.digest-mismatch', 'trusted-list.reference-partial'] as const).flatMap((fault) => [
        grantingQpN(fault),
        qeaaOfQpN(false),
      ]),
      validQeaa(KEEP.qeaa),
    ],
    comments: [
      'In the fourth version the signature is cryptographically valid and made by the certificate of the pointer: it covers the scheme information and not the list of trust service providers. [ETSI TS 119 612] Annex B.1 requires the signature to contain a reference to the `TrustServiceStatusList` element that envelops it, which "ensure[s] that the enveloping TrustServiceStatusList element is actually digitally signed"; a Relying Party that checks only that the signature verifies uses a list whose providers nobody signed.',
      POLICY_COMMENT,
    ],
  }),
  trustMechanisms({
    number: 20,
    unhappyFlow: false,
    objective: 'Verify that the Relying Party keeps using a Trusted List of QTSPs whose `NextUpdate` has passed during the grace period, and signals that it is stale.',
    relevancy: relevancy.specificOptional,
    references: [...TL, TL_FRESHNESS],
    profile: [ics.requestsQeaa, ics.appliesGracePeriod],
    steps: [
      grantingQpN('trusted-list.stale-within-grace'),
      step({ ...qeaaOfQpN(true), expect: all(acc({ credential: `${credentials.qeaa} issued by \`QP-N\``, query: queries.qeaa }), stale('TL-QEAA')) }),
    ],
    comments: [NO_CLOCK('has already passed'), GRACE_PERIOD('[ETSI TS 119 612]', '5.3.15', 'TL')],
  }),
  trustMechanisms({
    number: 21,
    loads: 'TL-QEAA',
    objective: 'Verify that the Relying Party no longer uses a Trusted List of QTSPs whose `NextUpdate` has passed by more than the grace period.',
    references: [...TL, TL_FRESHNESS],
    profile: QEAA,
    steps: [grantingQpN('trusted-list.stale-after-grace'), qeaaOfQpN(false)],
    comments: [NO_CLOCK('lies more than the grace period in the past'), DISCARD_AS_EXPIRED('[ETSI TS 119 612]', '5.3.15', 'TL')],
  }),
  trustMechanisms({
    number: 22,
    loads: 'TL-QEAA',
    objective: 'Verify that the Relying Party ignores a version of the Trusted List of QTSPs that rolls back to an older one.',
    references: [...TL, TL_SEQUENCE],
    profile: QEAA,
    steps: [
      publish('The Test Trust Infrastructure publishes a new version of `TL-QEAA` with the same entries.', { list: 'TL-QEAA' }),
      validQeaa(),
      grantingQpN('trusted-list.rollback'),
      qeaaOfQpN(false),
    ],
    comments: [
      'Step 2 makes a Relying Party that retrieves lists only when it needs them load the version of step 1, so the version of step 3 rolls back from the one in use.',
      'The rolled back version would grant `QP-N` a qualified service, so a Relying Party that used it would accept its QEAA.',
    ],
  }),
  // ---------------------------------------------------------------------------------------------- the LOTL
  trustMechanisms({
    number: 23,
    unhappyFlow: false,
    objective:
      'Verify that the Relying Party loads a new version of the list of trusted lists, validates it with the certificate it is configured with, and follows its pointer: it validates the Trusted List of QTSPs with the certificate the new pointer names.',
    references: [...TL, '[ETSI TS 119 612] clause 5.3.13'],
    profile: QEAA,
    restores: LOTL_LISTS,
    steps: [lotlGrantingQpN(), step({ ...qeaaOfQpN(true) })],
    comments: [LOTL_COMMENT],
  }),
  trustMechanisms({
    number: 24,
    loads: 'LOTL',
    objective:
      'Verify that the Relying Party does not use a version of the list of trusted lists that the configured certificate did not sign: one without a signature, with a changed signature value, with a pointer certificate exchanged after signing, or signed by another certificate; and that it then acts as it declares (RP.T.4).',
    references: [...TL, SIGNATURE],
    profile: QEAA,
    restores: LOTL_LISTS,
    steps: [
      ...(['trusted-list.unsigned', 'trusted-list.signature-bitflip', 'trusted-list.digest-mismatch', 'trusted-list.lotl-signer-ca-x'] as const).flatMap((fault) => [
        lotlGrantingQpN(fault),
        qeaaOfQpN(false),
      ]),
      validQeaa(KEEP.lotl),
    ],
    comments: [
      LOTL_COMMENT,
      'A forged list of trusted lists replaces the certificates of every list it points to, so every other check of the Relying Party on `TL-QEAA` depends on this one. In the third version the change made after signing is the pointer certificate.',
      POLICY_COMMENT,
    ],
  }),
  trustMechanisms({
    number: 25,
    loads: 'LOTL',
    objective: 'Verify that the Relying Party no longer uses a list of trusted lists whose `NextUpdate` has passed by more than the grace period.',
    references: [...TL, TL_FRESHNESS],
    profile: QEAA,
    restores: LOTL_LISTS,
    steps: [lotlGrantingQpN('trusted-list.stale-after-grace'), qeaaOfQpN(false)],
    comments: [LOTL_COMMENT, NO_CLOCK('lies more than the grace period in the past'), DISCARD_AS_EXPIRED('[ETSI TS 119 612]', '5.3.15', 'TL')],
  }),
  trustMechanisms({
    number: 26,
    loads: 'LOTL',
    objective: 'Verify that the Relying Party ignores a version of the list of trusted lists that rolls back to an older one.',
    references: [...TL, TL_SEQUENCE],
    profile: QEAA,
    restores: LOTL_LISTS,
    steps: [
      publish(`${LOTL_VERSION} and has the same entries.`, { list: 'LOTL' }),
      validQeaa(),
      lotlGrantingQpN('trusted-list.rollback'),
      qeaaOfQpN(false),
    ],
    comments: [
      LOTL_COMMENT,
      'Step 2 makes a Relying Party that retrieves lists only when it needs them load the versions of step 1, so the version of step 3 rolls back from the one in use.',
    ],
  }),
  // ---------------------------------------------------------------------------------------------- recorded only
  trustMechanisms({
    number: 27,
    loads: 'TL-PID',
    objective: 'Record whether the Relying Party uses a version of the PID Provider list whose issue date lies in the future, or whose `NextUpdate` is `null`.',
    references: [...LOTE, '[ETSI TS 119 602] clause 6.3.14, 6.3.15'],
    steps: [addingPpC('trust-list.issued-in-future'), { ...pidOf('PP-C', 'ACC'), expect: recorded() }, addingPpC('trust-list.no-next-update'), { ...pidOf('PP-C', 'ACC'), expect: recorded() }],
    comments: [
      'Informational (catalogue section 8.8). [ETSI TS 119 602] clause 6.3.14 defines `ListIssueDateTime` as the time at which the list was issued and requires nothing of a Relying Party that reads a later one. Clause 6.3.15 lets `NextUpdate` "be null to indicate a closed LoTE" and does not say whether a closed list is still to be used; the profile of a PID Providers list (Annex D) gives the field a date-time.',
      'When the Relying Party uses the first version, `PP-C` is trusted before the second is published; the second step pair then records whether the Relying Party loads a closed list at all.',
    ],
  }),
  trustMechanisms({
    number: 28,
    loads: 'TL-QEAA',
    objective: 'Record whether the Relying Party uses a version of the Trusted List of QTSPs whose issue date lies in the future, or whose `NextUpdate` is empty.',
    references: [...TL, '[ETSI TS 119 612] clause 5.3.14, 5.3.15'],
    profile: QEAA,
    steps: [
      grantingQpN('trusted-list.issued-in-future'),
      { ...qeaaOfQpN(true), expect: recorded() },
      grantingQpN('trusted-list.no-next-update'),
      { ...qeaaOfQpN(true), expect: recorded() },
    ],
    comments: [
      'Informational (catalogue section 8.8). [ETSI TS 119 612] clause 5.3.14 requires nothing of a Relying Party that reads an issue date later than its own time. Clause 5.3.15 lets `NextUpdate` "be null to indicate a closed TL", which a scheme publishes as its final version "with all services\' status shown as expired"; the version of this test case is closed and still lists a granted service, a combination the clause does not provide for.',
      'When the Relying Party uses the first version, `QP-N` is trusted before the second is published; the second step pair then records whether the Relying Party loads a closed list at all.',
    ],
  }),
  // ---------------------------------------------------------------------------------------------- endpoint failures
  trustMechanisms({
    number: 29,
    loads: 'TL-PID',
    objective:
      'Verify that the Relying Party does not take a failing endpoint of the PID Provider list for a list: when the list cannot be reached, is answered with an HTTP error, or is answered with content that is no list, it trusts no further issuer, and then acts as it declares (RP.T.4).',
    references: LOTE,
    steps: [
      ...ENDPOINT_FAILURES('`TL-PID`').flatMap(([endpoint, answer]) => [
        failing(
          'The Test Trust Infrastructure prepares a new version of `TL-PID` that adds an entry for `PP-C` with a granted PID/Issuance and PID/Revocation service.',
          { list: 'TL-PID', add: ['PP-C'] },
          endpoint,
          answer,
        ),
        pidOf('PP-C', 'REJ'),
      ]),
      validPidAfterBadSeal(),
    ],
    comments: ENDPOINT_COMMENTS,
  }),
  trustMechanisms({
    number: 30,
    loads: 'TL-QEAA',
    objective:
      'Verify that the Relying Party does not take a failing endpoint of the Trusted List of QTSPs for a list: when the list cannot be reached, is answered with an HTTP error, or is answered with content that is no list, it trusts no further issuer, and then acts as it declares (RP.T.4).',
    references: TL,
    profile: QEAA,
    steps: [
      ...ENDPOINT_FAILURES('`TL-QEAA`').flatMap(([endpoint, answer]) => [
        failing(
          'The Test Trust Infrastructure prepares a new version of `TL-QEAA` in which the service of `QP-N` is a granted qualified service for the issuance of QEAAs.',
          { list: 'TL-QEAA', grantQualified: ['QP-N'] },
          endpoint,
          answer,
        ),
        qeaaOfQpN(false),
      ]),
      validQeaa(KEEP.qeaa),
    ],
    comments: ENDPOINT_COMMENTS,
  }),
  // ---------------------------------------------------------------------------------------------- type and status of a service
  trustMechanisms({
    number: 31,
    loads: 'TL-QEAA',
    objective: 'Verify that the Relying Party does not accept an attestation as QEAA when its issuer has a granted qualified service of another type than the issuance of QEAAs.',
    references: [...TL, '[ETSI TS 119 612] clause 5.5.1'],
    profile: QEAA,
    steps: [
      publish(
        'The Test Trust Infrastructure publishes a new version of `TL-QEAA` in which the service of `QP-N` is a granted qualified service for the issuance of qualified certificates for electronic signatures (service type `http://uri.etsi.org/TrstSvc/Svctype/CA/QC`), with the anchor of `QP-N` as its digital identity.',
        { list: 'TL-QEAA', grantOtherType: ['QP-N'] },
      ),
      qeaaOfQpN(false),
    ],
    comments: [
      '`RP_Inf_SM_TrustMechanisms_008` publishes the same version with the service type for the issuance of QEAAs (`http://uri.etsi.org/TrstSvc/Svctype/EAA/Q`), and the QEAA of `QP-N` is accepted: the service type is the only difference.',
    ],
  }),
  trustMechanisms({
    number: 32,
    loads: 'TL-QEAA',
    objective: 'Record whether the Relying Party accepts a QEAA whose issuer has a granted qualified service whose status starts in the future.',
    references: [...TL, '[ETSI TS 119 612] clause 5.5.5'],
    profile: QEAA,
    steps: [
      publish(
        'The Test Trust Infrastructure publishes a new version of `TL-QEAA` in which the service of `QP-N` is a granted qualified service for the issuance of QEAAs whose `StatusStartingTime` lies one day in the future.',
        { list: 'TL-QEAA', grantFromFuture: ['QP-N'] },
      ),
      { ...qeaaOfQpN(true), expect: recorded() },
    ],
    comments: [
      'Informational (catalogue section 8.8). [ETSI TS 119 612] clause 5.5.5 defines the field as the time "on which the current approval status became effective" and obliges the scheme operator to keep it consistent with the issue of the list; it does not say what a Relying Party does with a status that is not yet effective. The QEAA is issued now, before that time.',
    ],
  }),
  trustMechanisms({
    number: 33,
    loads: 'TL-QEAA',
    objective: 'Verify that the Relying Party stops accepting QEAAs from a QTSP once a new version of the Trusted List lists its qualified service as withdrawn.',
    references: [...TL, '[ETSI TS 119 612] clause 5.5.4'],
    profile: QEAA,
    steps: [
      validQeaa(),
      publish(
        'The Test Trust Infrastructure publishes a new version of `TL-QEAA` in which the qualified service of `QP-A` has the status withdrawn from the time of publication on, with its granted status in the service history.',
        { list: 'TL-QEAA', withdrawQualified: ['QP-A'] },
      ),
      validQeaa(rej()),
    ],
    comments: [
      '`RP_WS_SM_TrustMechanisms_011_UF` presents the QEAA of `QP-W`, whose service is withdrawn in every version of the list. This test case shows that the Relying Party follows the change: a QEAA of the kind it accepted in step 1 is rejected in step 3.',
      'The QEAA of step 3 is newly issued, no earlier than the time from which the service is withdrawn, so a Relying Party that evaluates the status of the service at the time of issuance rejects it as well.',
    ],
  }),
  trustMechanisms({
    number: 34,
    loads: 'TL-PUB',
    objective: 'Verify that the Relying Party stops accepting PuB-EAAs from a PuB-EAA Provider once its entry is removed from the PuB-EAA Provider list.',
    references: PUB,
    profile: PUB_EAA,
    restores: '`TL-PUB`',
    steps: [
      addingCaX(),
      pubEaaOf('CA-X', pubEaaAccepted('CA-X')),
      publish('The Test Trust Infrastructure publishes a new version of `TL-PUB` without the entry of `CA-X`.', { list: 'TL-PUB', remove: ['CA-X'] }),
      pubEaaOf('CA-X', rej()),
    ],
    comments: ['The entry is added first, so that the list is never empty and the entry of `PB-A` stays as it is.'],
  }),
  trustMechanisms({
    number: 35,
    loads: 'TL-PUB',
    objective: 'Verify that the Relying Party stops accepting PuB-EAAs from a PuB-EAA Provider once the PuB-EAA Provider list lists its services with the status withdrawn.',
    references: [...PUB, '[ETSI TS 119 602] Annex H'],
    profile: PUB_EAA,
    restores: '`TL-PUB`',
    steps: [
      pubEaaOf(undefined, pubEaaAccepted()),
      publish(
        'The Test Trust Infrastructure publishes a new version of `TL-PUB` in which the PubEAA/Issuance and PubEAA/Revocation services of `PB-A` carry the service status `http://uri.etsi.org/19602/PubEAAProvidersList/SvcStatus/withdrawn`.',
        { list: 'TL-PUB', withdrawStatus: ['PB-A'] },
      ),
      pubEaaOf(undefined, rej()),
    ],
    comments: [
      '[ETSI TS 119 602] Annex H defines the status: it indicates "that the listed entity may not issue electronic attestation of attributes through the listed service anymore". Unlike a PID Providers list (Annex D), a Pub-EAA Providers list carries a service status, so the entry stays and its status changes.',
    ],
  }),
  // ---------------------------------------------------------------------------------------------- look-alike signers
  // Follow-up of the coverage audit (catalogue section 8.11, audit finding F23): the signer faults `sealed-by-ca-x`,
  // `signer-ca-x` and `lotl-signer-ca-x` use a certificate of `CA-X`, which differs from the scheme operator certificate
  // in its subject and its extended key usage as well. Here the key is the only difference.
  trustMechanisms({
    number: 36,
    loads: 'TL-PID',
    objective:
      'Verify that the Relying Party does not use a version of the PID Provider list sealed with a certificate that has the subject name of the scheme operator certificate and another key.',
    references: [...LOTE, SEAL, '[ARF] Annex 2, TLPub_05, TLPub_07'],
    steps: [addingPpC('trust-list.sealed-by-lookalike'), pidOf('PP-C', 'REJ')],
    comments: [LAST_VALID, LOOKALIKE_COMMENT('`RP_Inf_SM_TrustMechanisms_003_UF`', 'seal')],
  }),
  trustMechanisms({
    number: 37,
    loads: 'TL-PUB',
    objective:
      'Verify that the Relying Party does not use a version of the PuB-EAA Provider list sealed with a certificate that has the subject name of the scheme operator certificate and another key.',
    references: [...PUB, SEAL, '[ARF] Annex 2, TLPub_05, TLPub_07'],
    profile: PUB_EAA,
    restores: '`TL-PUB`',
    steps: [addingCaX('trust-list.sealed-by-lookalike'), pubEaaOf('CA-X', rej())],
    comments: [LAST_VALID, LOOKALIKE_COMMENT('`RP_Inf_SM_TrustMechanisms_014_UF`', 'seal')],
  }),
  trustMechanisms({
    number: 38,
    loads: 'TL-QEAA',
    objective:
      'Verify that the Relying Party does not use a version of the Trusted List of QTSPs signed with a certificate that has the subject name and the profile of the scheme operator certificate and another key, which the pointer of the list of trusted lists does not name.',
    references: [...TL, SIGNATURE, '[ETSI TS 119 612] clause 5.3.13'],
    profile: QEAA,
    steps: [grantingQpN('trusted-list.signer-lookalike'), qeaaOfQpN(false)],
    comments: [
      LOOKALIKE_COMMENT('`RP_Inf_SM_TrustMechanisms_009_UF`', 'signature'),
      'The pointer of the LOTL to `TL-QEAA` carries the certificates with which that list can be authenticated ([ETSI TS 119 612] clause 5.3.13); the certificate of this version is none of them.',
    ],
  }),
  trustMechanisms({
    number: 39,
    loads: 'LOTL',
    objective:
      'Verify that the Relying Party does not use a version of the list of trusted lists signed with a certificate that has the subject name and the profile of the configured certificate and another key.',
    references: [...TL, SIGNATURE],
    profile: QEAA,
    restores: LOTL_LISTS,
    steps: [lotlGrantingQpN('trusted-list.lotl-signer-lookalike'), qeaaOfQpN(false)],
    comments: [LOTL_COMMENT, LOOKALIKE_COMMENT('`RP_Inf_SM_TrustMechanisms_024_UF`', 'signature')],
  }),
  // ---------------------------------------------------------------------------------------------- endpoint failures of the other lists
  // `_029_UF` and `_030_UF` for the PuB-EAA Provider list and for the list of trusted lists (catalogue section 8.11).
  trustMechanisms({
    number: 40,
    loads: 'TL-PUB',
    objective:
      'Verify that the Relying Party does not take a failing endpoint of the PuB-EAA Provider list for a list: when the list cannot be reached, is answered with an HTTP error, or is answered with content that is no list, it trusts no further issuer, and then acts as it declares (RP.T.4).',
    references: PUB,
    profile: PUB_EAA,
    restores: '`TL-PUB`',
    steps: [
      ...ENDPOINT_FAILURES('`TL-PUB`').flatMap(([endpoint, answer]) => [
        failing(
          'The Test Trust Infrastructure prepares a new version of `TL-PUB` that adds an entry for `CA-X` with a PubEAA/Issuance and a PubEAA/Revocation service.',
          { list: 'TL-PUB', add: ['CA-X'] },
          endpoint,
          answer,
        ),
        pubEaaOf('CA-X', rej()),
      ]),
      pubEaaOf(undefined, KEEP.pub),
    ],
    comments: ENDPOINT_COMMENTS,
  }),
  trustMechanisms({
    number: 41,
    loads: 'LOTL',
    objective:
      'Verify that the Relying Party does not take a failing endpoint of the list of trusted lists for a list: when the list cannot be reached, is answered with an HTTP error, or is answered with content that is no list, it follows no new pointer and trusts no further issuer, and then acts as it declares (RP.T.4).',
    references: TL,
    profile: QEAA,
    restores: LOTL_LISTS,
    steps: [
      ...ENDPOINT_FAILURES('the LOTL').flatMap(([endpoint, answer]) => [
        failing(
          `${LOTL_VERSION.replace('publishes a new version', 'prepares a new version').replace('and with it a version', 'and publishes a version')} and in which the service of \`QP-N\` is a granted qualified service for the issuance of QEAAs.`,
          { list: 'LOTL', grantQualified: ['QP-N'] },
          endpoint,
          answer,
        ),
        qeaaOfQpN(false),
      ]),
      validQeaa(KEEP.lotl),
    ],
    comments: [
      LOTL_COMMENT,
      'Only the endpoint of the LOTL fails; the version of `TL-QEAA` is served. A Relying Party that cannot retrieve or read the new LOTL has the pointer certificate of the version in use, with which that `TL-QEAA` does not validate, so `QP-N` stays without a granted service. In the steps with HTTP status 404 and 500 the body is the valid new LOTL, so a Relying Party that ignores the HTTP status follows its pointer and accepts the QEAA of `QP-N`.',
      ENDPOINT_COMMENTS[1] as string,
    ],
  }),
];
