// RP_PP_SM_Revocation_033 to _042: the time values of a Status List Token and of an identifier list, and the validity
// period of the certificate that signs a Status List Token (coverage audit of 2026-12-17, catalogue section 8.7):
// inside the clock tolerance the Relying Party declares, just outside it, missing, of another type, and inconsistent.
// `_004_UF`, `_013_UF`, `_014_UF` and `_030_UF` present values an hour or more outside. Like every `RP_PP` test case
// these have their `RP_AP` variants for QEAA, PuB-EAA and non-qualified EAA.
import {
  acc,
  all,
  comments,
  coreFunctions,
  defineTestCase,
  type Expectation,
  type FaultId,
  type FormatWording,
  fetched,
  fetchedIdentifierList,
  formats,
  type IcsCondition,
  ics,
  nostat,
  PID,
  preconditions,
  presentationStep,
  recorded,
  type Relevancy,
  relevancy,
  type StepDefinition,
  step,
  technology,
  testCaseId,
} from '@eudi-pcaf/core';
import { IDENTIFIER_LIST_CONTROL, IDENTIFIER_LIST_REFERENCES } from './Revocation';
import { futureIat } from './RevocationPolicy';

const sdJwtVc = formats.sdJwtVc;
const mdoc = formats.mdoc;

const COMMON_REFERENCES = ['[ARF] Annex 2, PPNot_05, VCR_13, VCR_14', '[ETSI TS 119 602]'];
const tokenReferences = (format: FormatWording, ...extra: string[]) => [
  ...(format === sdJwtVc ? ['[Token Status List] section 5.1, 8.3, 13.7', '[RFC7519] section 4.1'] : ['[Token Status List] section 5.2, 8.3, 13.7', '[RFC8392] section 3.1']),
  ...extra,
  ...COMMON_REFERENCES,
  coreFunctions.statusListToken(format.credentialFormat),
];
const tokenFormat = (format: FormatWording) => (format === sdJwtVc ? 'JWT' : 'CWT');
/** The claims of a Status List Token as each format names them. */
const claim = (format: FormatWording) =>
  format === sdJwtVc ? { exp: '`exp`', iat: '`iat`', ttl: '`ttl`' } : { exp: 'expiration time (4)', iat: 'issued at claim (6)', ttl: 'time to live (65534)' };

/** `RP_PP_SM_Revocation_001`: the positive test case of the Status List Token in the format, which gates these test cases. */
const tokenControl = (format: FormatWording) => testCaseId('PP', 'SM', 'Revocation', 1, format.letter);

/** A Relying Party that applies its clock tolerance to the claims of a CWT as well (ICS RP.P.5 and RP.P.21). */
const CWT_TOLERANCE: IcsCondition[] = [ics.appliesClockTolerance, ics.appliesClockToleranceBeyondJwt];
const CWT_TOLERANCE_COMMENT =
  '[Token Status List] section 8.3 step 4c and [RFC8392] section 3.1.4 name no tolerance for the expiration time of a CWT, and the leeway of [RFC7519] is that of the time claims of a JWT. The test case therefore applies to a Relying Party that declares that it applies its clock tolerance to these time values as well (ICS RP.P.21); one that compares them with the current time as they are declares No and makes no positive status statement here.';

interface TokenCase {
  number: number;
  unhappyFlow?: boolean;
  objective: string;
  references?: string[];
  relevancy?: Relevancy;
  profile?: IcsCondition[];
  steps: StepDefinition[];
  comments: string[];
}

const statusListToken = (format: FormatWording) => {
  const name = tokenFormat(format);
  const c = claim(format);
  const prefix = format === sdJwtVc ? 'status-list' : 'status-list-cwt';
  /** The fault of the token in the format: the JWT faults name a string, the CWT faults a text string. */
  const fault = (jwt: string, cwt = jwt) => `${prefix}.${format === sdJwtVc ? jwt : cwt}` as FaultId;
  const withFault = (id: FaultId, expect: Expectation) => step({ ...presentationStep.statusListFault(id), expect });
  const unusable = (id: FaultId) => withFault(id, nostat());
  const used = (id: FaultId) => withFault(id, all(acc({ credential: PID }), fetched()));
  const of = (testCase: TokenCase) =>
    defineTestCase({
      id: testCaseId('PP', 'SM', 'Revocation', testCase.number, format.letter, testCase.unhappyFlow ?? true),
      objective: testCase.objective,
      references: tokenReferences(format, ...(testCase.references ?? [])),
      profile: [format.profile, ics.checksPidRevocation, ...(testCase.profile ?? [])],
      relevancy: testCase.relevancy ?? relevancy.genericRequired,
      technology: [format.technology, format.statusListTechnology],
      preconditions: [...preconditions.base, preconditions.control(tokenControl(format)), preconditions.freshStatusList],
      control: tokenControl(format),
      steps: testCase.steps,
      comments: testCase.comments,
    });
  const NOSTAT_COMMENTS = [comments.nostat, comments.flow];
  const EXPIRED =
    '[Token Status List] section 8.3 step 4c: "If the expiration time is defined (exp or 4), it MUST be checked if the Status List Token is expired"; section 13.7: the claim marks "the point in time when the Status List expires and MUST NOT be relied upon any longer".';
  return [
    of({
      number: 33,
      unhappyFlow: false,
      profile: format === sdJwtVc ? [ics.appliesClockTolerance] : CWT_TOLERANCE,
      objective: `Verify that the Relying Party uses a Status List Token in ${name} format whose expiration time has passed, or whose issuance time lies in the future, by less than the declared clock tolerance.`,
      steps: [used(fault('exp-within-skew')), used(fault('iat-within-skew'))],
      comments: [
        `In step 1 the token was issued 300 seconds before its ${c.exp}, so it is minutes old and a maximum age the Relying Party declares (ICS RP.R.7) does not refuse it. In step 2 only the ${c.iat} differs from the valid token.`,
        ...(format === sdJwtVc ? [] : [CWT_TOLERANCE_COMMENT]),
        comments.withinTolerance,
        comments.flow,
      ],
    }),
    of({
      number: 34,
      objective: `Verify that the Relying Party does not use a Status List Token in ${name} format whose expiration time has passed by just more than the declared clock tolerance.`,
      steps: [unusable(fault('exp-just-past'))],
      comments: [
        `${EXPIRED} \`RP_PP_SM_Revocation_004${format.letter}_UF\` presents a token that expired one hour beyond the tolerance and is a day old; this one was issued 300 seconds before its ${c.exp}, so its age is no second reason to refuse it.`,
        comments.boundaryMargin,
        ...NOSTAT_COMMENTS,
      ],
    }),
    of({
      number: 35,
      unhappyFlow: false,
      ...(format === sdJwtVc ? {} : { relevancy: relevancy.genericOptional, references: ['[ISO/IEC 18013-5 ed2] section 12.3.6.3'] }),
      objective:
        format === sdJwtVc
          ? `Verify that the Relying Party uses a Status List Token in ${name} format that carries no expiration time, with or without a time to live.`
          : `Record whether the Relying Party uses a Status List Token in ${name} format that carries no expiration time, with or without a time to live.`,
      steps: (['no-exp', 'no-exp-no-ttl'] as const).map((id) => (format === sdJwtVc ? used(fault(id)) : withFault(fault(id), recorded()))),
      comments: [
        `[Token Status List] section ${format === sdJwtVc ? '5.1' : '5.2'} makes the ${c.exp} and the ${c.ttl} RECOMMENDED, not required; section 8.3 step 3b checks "for the existence of the required claims" (the subject, the issuance time and the status list), and step 4c applies "If the expiration time is defined". ${
          format === sdJwtVc ? 'A token without them is valid, so the Relying Party has a status for the credential.' : 'By [Token Status List] alone a token without them is valid.'
        }`,
        ...(format === sdJwtVc
          ? []
          : [
              'Informational (catalogue section 8.12): the Status List Token of an mdoc is the revocation list of its MSO, and a draft of [ISO/IEC 18013-5 ed2] section 12.3.6.3 is cited with "The exp claim shall be present" for it, as for the identifier list (`RP_PP_SM_Revocation_042_UF` step 2). The text of the second edition was not available to verify the sentence, so neither using nor refusing the token is demanded until the clause is verified: a Relying Party that follows the draft makes no positive status statement, and one that uses the token treats it as one that never expires. `RP_PP_SM_Revocation_035a` demands the use of a token in JWT format, which no such profile governs.',
            ]),
        comments.flow,
      ],
    }),
    of({
      number: 36,
      objective: `Verify that the Relying Party does not use a Status List Token in ${name} format whose expiration time, issuance time or time to live is not a number, or whose time to live is negative.`,
      steps: [unusable(fault('exp-string', 'exp-text')), unusable(fault('iat-string', 'iat-text')), unusable(fault('ttl-string', 'ttl-text')), unusable(fault('ttl-negative'))],
      comments: [
        `[Token Status List] section 8.3 step 4: "All existing claims in the Status List Token MUST be checked according to the rules in Section 5.1 and Section 5.2". Those sections define the ${c.exp} and the ${c.iat} "As generally defined in" ${format === sdJwtVc ? '[RFC7519], whose section 4.1.4 and 4.1.6 say "Its value MUST be a number containing a NumericDate value"' : '[RFC8392], whose section 3.1 gives them the meaning and processing of the JWT claims "except that the value is a NumericDate" as section 2 defines it, a number'}, and say of the ${c.ttl}: "The value of the claim MUST be a positive number${format === sdJwtVc ? ' encoded in JSON as a number' : ''}". The issuance time is a required claim (step 3b).`,
        'In steps 1 to 3 the value holds the digits of the valid one, so a Relying Party that converts it uses the token, and one that skips a value of another type treats the token as one that never expires.',
        ...NOSTAT_COMMENTS,
      ],
    }),
    of({
      number: 37,
      objective: `Verify that the Relying Party does not use a Status List Token in ${name} format whose expiration time lies before its issuance time.`,
      steps: [unusable(fault('exp-before-iat'))],
      comments: [
        `${EXPIRED} The validity period is empty, and the ${c.exp} lies in the past, so the rule of \`RP_PP_SM_Revocation_004${format.letter}_UF\` applies; here the ${c.iat} stays the current time, as a token issued with a negative lifetime has it. An answer with HTTP status 5xx fails the test case.`,
        ...NOSTAT_COMMENTS,
      ],
    }),
    of({
      number: 38,
      relevancy: relevancy.genericOptional,
      objective: `Verify that the Relying Party handles a Status List Token in ${name} format that was issued in the future by just more than the declared clock tolerance as its declared freshness policy says.`,
      steps: [withFault(fault('iat-just-future'), futureIat())],
      comments: [
        `[Token Status List] section 8.3 step 4b leaves the freshness of a Status List Token to the policy of the Relying Party; the ICS item RP.R.8 declares whether it refuses a token issued in the future by more than \`T_skew\`. \`RP_PP_SM_Revocation_014${format.letter}_UF\` presents a token issued one hour beyond the tolerance, and step 2 of \`RP_PP_SM_Revocation_033${format.letter}\` one inside it.`,
        comments.boundaryMargin,
        ...NOSTAT_COMMENTS,
      ],
    }),
    of({
      number: 39,
      references: ['[RFC5280] section 6.1.3', '[HAIP] section 6.1'],
      objective: `Verify that the Relying Party does not use a Status List Token in ${name} format whose signer certificate is outside its validity period by just more than the declared clock tolerance.`,
      steps: [unusable(fault('signer-expired-just')), unusable(fault('signer-not-yet-valid-just'))],
      comments: [
        `[RFC5280] section 6.1.3 (a)(2): "The certificate validity period includes the current time." \`RP_PP_SM_Revocation_013${format.letter}_UF\` presents signer certificates a day outside their period. The token itself is valid and was issued at the current time.`,
        comments.boundaryMargin,
        ...NOSTAT_COMMENTS,
      ],
    }),
    of({
      number: 40,
      relevancy: relevancy.genericOptional,
      profile: [ics.appliesClockTolerance],
      references: ['[RFC5280] section 6.1.3', '[HAIP] section 6.1'],
      objective: `Record whether the Relying Party uses a Status List Token in ${name} format whose signer certificate is outside its validity period by less than the declared clock tolerance.`,
      steps: [withFault(fault('signer-expired-within-skew'), recorded()), withFault(fault('signer-not-yet-valid-within-skew'), recorded())],
      comments: [
        'Informational (catalogue section 8.7): [RFC5280] section 6.1.3 (a)(2) requires that "The certificate validity period includes the current time" and names no tolerance. Whether the Relying Party applies the clock tolerance it declares (ICS RP.P.4) to the validity period of a certificate is not declared, and both behaviours are defensible. The reference Relying Party applies no tolerance to certificates and makes no positive status statement.',
        comments.flow,
      ],
    }),
  ];
};

const identifierListBase = {
  references: IDENTIFIER_LIST_REFERENCES,
  technology: [mdoc.technology, technology.identifierListCwt],
  control: IDENTIFIER_LIST_CONTROL,
};

const identifierList = [
  defineTestCase({
    id: testCaseId('PP', 'SM', 'Revocation', 41),
    ...identifierListBase,
    relevancy: relevancy.specificRequired,
    objective: 'Verify that the Relying Party uses an identifier list in CWT format whose expiration time has passed by less than the declared clock tolerance.',
    profile: [mdoc.profile, ics.checksPidRevocation, ...CWT_TOLERANCE],
    preconditions: [...preconditions.base, preconditions.control(IDENTIFIER_LIST_CONTROL), preconditions.freshStatusList, preconditions.identifierList, preconditions.identifierListOmits],
    steps: [step({ ...presentationStep.identifierListFault('identifier-list.exp-within-skew'), expect: all(acc({ credential: PID }), fetchedIdentifierList()) })],
    comments: ['The identifier list was issued 300 seconds before its expiration time.', CWT_TOLERANCE_COMMENT, comments.withinTolerance, comments.flow],
  }),
  defineTestCase({
    id: testCaseId('PP', 'SM', 'Revocation', 42, '', true),
    ...identifierListBase,
    relevancy: relevancy.specificRequired,
    objective:
      'Verify that the Relying Party does not use an identifier list in CWT format whose expiration time has passed by just more than the declared clock tolerance or is not a number, and record how it handles an identifier list without expiration time.',
    profile: [mdoc.profile, ics.checksPidRevocation],
    preconditions: [...preconditions.base, preconditions.control(IDENTIFIER_LIST_CONTROL), preconditions.freshStatusList, preconditions.identifierList, preconditions.identifierListOmits],
    steps: (['identifier-list.exp-just-past', 'identifier-list.no-exp', 'identifier-list.exp-text'] as const).map((fault) =>
      step({ ...presentationStep.identifierListFault(fault), expect: fault === 'identifier-list.no-exp' ? recorded() : nostat() }),
    ),
    comments: [
      '[RFC8392] section 3.1.4 gives the expiration time of a CWT the meaning and processing of `exp` in a JWT, with a NumericDate as its value: steps 1 and 3 rest on it. `RP_PP_SM_Revocation_030_UF` presents an identifier list that expired one hour beyond the tolerance; the one of step 1 was issued 300 seconds before its expiration time. In step 3 the text string holds the digits of the valid value.',
      'Step 2 is informational (catalogue section 8.12): [RFC8392] section 3.1.4 defines how the claim is processed when it is present and does not require it. A draft of [ISO/IEC 18013-5 ed2] section 12.3.6.3 is cited with "The exp claim shall be present", but the text of the second edition was not available to verify the sentence, which is why `RP_PP_SM_Revocation_049_UF` records the outcome for an identifier list without `sub` or `iat`. Until the clause is verified the outcome is recorded: a Relying Party that uses the list treats it as one that never expires.',
      comments.boundaryMargin,
      comments.nostat,
      comments.flow,
    ],
  }),
];

export const definitions = [...statusListToken(sdJwtVc), ...statusListToken(mdoc), ...identifierList];
