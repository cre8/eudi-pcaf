// RP_WS_SM_Validity_021 to _037: the time values of a credential beyond the two test cases per format that present a
// value far outside its validity period (coverage audit of 2026-12-17, catalogue section 8.7). For SD-JWT VC `exp`,
// `nbf` and `iat`, for mdoc the `signed`, `validFrom` and `validUntil` of the MSO: inside the clock tolerance the
// Relying Party declares, just outside it, missing, of another type, and inconsistent with the value next to it; and
// the administrative expiry date of the PID in the future (the positive test case of its query) and as a value that is
// no date.
import {
  acc,
  comments,
  defineTestCase,
  type FaultId,
  type FormatWording,
  formats,
  type IcsCondition,
  ics,
  item,
  PID,
  pid,
  positiveControlOf,
  preconditions,
  presentationStep,
  protocols,
  recorded,
  rej,
  type Relevancy,
  relevancy,
  type StepDefinition,
  step,
  testCaseId,
} from '@eudi-pcaf/core';

const sdJwtVc = formats.sdJwtVc;
const mdoc = formats.mdoc;

const SD_JWT_VC = ['[RFC9901] section 7.1', '[SD-JWT VC draft-28] section 2.2.2.3', '[OpenID4VP] section 8.6', protocols.response('dc+sd-jwt')];
const MDOC = ['[ISO/IEC 18013-5] section 9.1.2.4, 9.3.1 (not verified)', '[OpenID4VP] section 8.6', '[HAIP] section 5.3.1', protocols.response('mso_mdoc')];

interface ValidityCase {
  number: number;
  variant?: 'a' | 'b';
  format: FormatWording;
  /** Default true. */
  unhappyFlow?: boolean;
  objective: string;
  /** References besides those of the format. */
  references?: string[];
  relevancy?: Relevancy;
  profile?: IcsCondition[];
  preconditions?: string[];
  /** Default: the positive control of the format. */
  control?: string;
  steps: StepDefinition[];
  comments?: string[];
}

const validity = (testCase: ValidityCase) => {
  const control = testCase.control ?? positiveControlOf(testCase.format);
  return defineTestCase({
    id: testCaseId('WS', 'SM', 'Validity', testCase.number, testCase.variant ?? '', testCase.unhappyFlow ?? true),
    objective: testCase.objective,
    references: [...(testCase.references ?? []), ...(testCase.format === sdJwtVc ? SD_JWT_VC : MDOC)],
    profile: [testCase.format.profile, ...(testCase.profile ?? [])],
    relevancy: testCase.relevancy ?? relevancy.genericRequired,
    technology: [testCase.format.technology],
    preconditions: [...preconditions.base, preconditions.control(control), ...(testCase.preconditions ?? [])],
    control,
    steps: testCase.steps,
    comments: [...(testCase.comments ?? []), comments.flow],
  });
};

const rejected = (fault: FaultId): StepDefinition => step({ ...presentationStep.credentialFault(fault), expect: rej() });
const accepted = (fault: FaultId): StepDefinition => step({ ...presentationStep.credentialFault(fault), expect: acc({ credential: PID }) });
const record = (fault: FaultId): StepDefinition => step({ ...presentationStep.credentialFault(fault), expect: recorded() });

const NUMERIC_DATE =
  '[RFC7519] section 4.1.4 and 4.1.5 say of `exp` and of `nbf`: "Its value MUST be a number containing a NumericDate value", and their processing requires that the current time "MUST be before the expiration date/time listed in the `exp` claim" and "MUST be after or equal to the not-before date/time listed in the `nbf` claim". [RFC9901] section 7.1 step 6 has the Verifier "Check that the SD-JWT is valid using claims such as nbf, exp, and aud in the processed payload, if present", and "If any step fails, the SD-JWT is not valid, and processing MUST be aborted". This test case reads the two together as `RP_WS_SM_SessionBinding_013_UF` reads them for the KB-JWT: a claim that is present and is no NumericDate lists no time the check can use, so the check fails.';

const sdJwtVcCases = [
  validity({
    number: 21,
    format: sdJwtVc,
    objective: 'Verify that the Relying Party rejects a credential in SD-JWT VC format whose expiration time has passed by just more than the declared clock tolerance.',
    references: ['[RFC7519] section 4.1.4'],
    steps: [rejected('credential.exp-just-past')],
    comments: [
      '`RP_WS_SM_Validity_001_UF` presents an `exp` one hour beyond the tolerance, which a Relying Party with a tolerance of many minutes rejects as well; `RP_WS_SM_Validity_002` an `exp` inside it. [RFC7519] section 4.1.4 allows "some small leeway, usually no more than a few minutes", and the Relying Party declares the leeway it applies.',
      comments.boundaryMargin,
    ],
  }),
  validity({
    number: 22,
    format: sdJwtVc,
    unhappyFlow: false,
    objective: 'Verify that the Relying Party accepts a credential in SD-JWT VC format whose not-before time lies in the future by less than the declared clock tolerance.',
    references: ['[RFC7519] section 4.1.5'],
    profile: [ics.appliesClockTolerance],
    steps: [accepted('credential.nbf-within-skew')],
    comments: [comments.withinTolerance],
  }),
  validity({
    number: 23,
    format: sdJwtVc,
    objective: 'Verify that the Relying Party rejects a credential in SD-JWT VC format whose not-before time lies in the future by just more than the declared clock tolerance.',
    references: ['[RFC7519] section 4.1.5'],
    steps: [rejected('credential.nbf-just-future')],
    comments: ['`RP_WS_SM_Validity_003_UF` presents an `nbf` one hour beyond the tolerance.', comments.boundaryMargin],
  }),
  validity({
    number: 24,
    format: sdJwtVc,
    objective: 'Verify that the Relying Party rejects a credential in SD-JWT VC format whose `exp` or `nbf` claim is a string instead of a NumericDate.',
    references: ['[RFC7519] section 2, 4.1.4, 4.1.5'],
    steps: [rejected('credential.exp-string'), rejected('credential.nbf-string')],
    comments: [
      NUMERIC_DATE,
      'The string holds the digits of the valid value, so a Relying Party that converts it accepts the presentation, and one that skips a claim of another type treats the credential as one without that claim: with `exp`, as a credential that never expires.',
    ],
  }),
  validity({
    number: 25,
    format: sdJwtVc,
    unhappyFlow: false,
    relevancy: relevancy.genericUndefined,
    objective: 'Record how the Relying Party handles a credential in SD-JWT VC format that carries no expiration time, or no issuance time.',
    references: ['[RFC9901] section 9.7'],
    steps: [record('credential.no-exp'), record('credential.no-iat')],
    comments: [
      'Informational (catalogue section 8.7): [SD-JWT VC draft-28] section 2.2.2.3 makes `exp` and `iat` optional. [RFC9901] section 7.1 step 6 requires rejection only "If a required validity-controlling claim is missing (see Section 9.7)", and section 9.7 leaves to the Verifier which claims it deems "necessary for checking the validity of an SD-JWT in the given context". No specification read names `exp` or `iat` as a claim the Relying Party must require of a PID. In step 1 the credential keeps its status reference, so its revocation status can still be checked; in step 2 it keeps `nbf` and `exp`, so its validity period is the one of the valid credential.',
    ],
  }),
  validity({
    number: 26,
    format: sdJwtVc,
    relevancy: relevancy.genericUndefined,
    objective: 'Record how the Relying Party handles a credential in SD-JWT VC format whose `iat` claim is a string instead of a NumericDate.',
    references: ['[RFC7519] section 2, 4.1.6'],
    steps: [record('credential.iat-string')],
    comments: [
      'Informational (catalogue section 8.7): [RFC7519] section 4.1.6 says of `iat` that "Its value MUST be a number containing a NumericDate value" and attaches no processing rule to the claim, unlike `exp` and `nbf` (`RP_WS_SM_Validity_024_UF`); [RFC9901] section 7.1 step 6 names `nbf`, `exp` and `aud`. As for an `iat` in the future (`RP_WS_SM_Validity_004`, catalogue decision 5), the outcome is recorded.',
    ],
  }),
  validity({
    number: 27,
    format: sdJwtVc,
    objective: 'Verify that the Relying Party rejects a credential in SD-JWT VC format whose expiration time lies before its issuance and not-before time.',
    references: ['[RFC7519] section 4.1.4'],
    steps: [rejected('credential.exp-before-nbf')],
    comments: [
      'The validity period is empty: no time is both at or after `nbf` and before `exp`. Here `exp` lies in the past, so the rule of `RP_WS_SM_Validity_001_UF` applies, and a Relying Party that passes that test case rejects this credential without comparing the two claims; a period that is empty and has not ended does not exist. That test case places `iat` and `nbf` before `exp`, and this one leaves them at the time of issuance, as a credential that was issued with a negative lifetime has them. An answer with HTTP status 5xx, for example from a negative duration, fails the test case.',
    ],
  }),
];

/** A Relying Party that applies its clock tolerance to the `validityInfo` of an MSO as well (ICS RP.P.5 and RP.P.21). */
const MDOC_TOLERANCE: IcsCondition[] = [ics.appliesClockTolerance, ics.appliesClockToleranceBeyondJwt];
const MDOC_TOLERANCE_COMMENT =
  '[ISO/IEC 18013-5] section 9.3.1 names no tolerance, and the leeway of [RFC7519] is that of the time claims of a JWT. The test case therefore applies to a Relying Party that declares that it applies its clock tolerance to the validity period of an MSO as well (ICS RP.P.21); one that compares `validFrom` and `validUntil` with the current time as they are follows the standard, declares No, and rejects this credential.';

const mdocCases = [
  validity({
    number: 28,
    format: mdoc,
    unhappyFlow: false,
    objective: 'Verify that the Relying Party accepts a credential in mdoc format whose validity period has ended by less than the declared clock tolerance.',
    profile: MDOC_TOLERANCE,
    steps: [accepted('mdoc.valid-until-within-skew')],
    comments: ['The counterpart of `RP_WS_SM_Validity_002` for an mdoc.', MDOC_TOLERANCE_COMMENT, comments.withinTolerance],
  }),
  validity({
    number: 29,
    format: mdoc,
    objective: 'Verify that the Relying Party rejects a credential in mdoc format whose validity period has ended by just more than the declared clock tolerance.',
    steps: [rejected('mdoc.valid-until-just-past')],
    comments: ['`RP_WS_SM_Validity_010_UF` presents a `validUntil` one hour beyond the tolerance.', comments.boundaryMargin],
  }),
  validity({
    number: 30,
    format: mdoc,
    unhappyFlow: false,
    objective: 'Verify that the Relying Party accepts a credential in mdoc format whose validity period starts in the future by less than the declared clock tolerance.',
    profile: MDOC_TOLERANCE,
    steps: [accepted('mdoc.valid-from-within-skew')],
    comments: ['The `signed` value of the MSO stays two days in the past, before `validFrom`.', MDOC_TOLERANCE_COMMENT, comments.withinTolerance],
  }),
  validity({
    number: 31,
    format: mdoc,
    objective: 'Verify that the Relying Party rejects a credential in mdoc format whose validity period starts in the future by just more than the declared clock tolerance.',
    steps: [rejected('mdoc.valid-from-just-future')],
    comments: ['`RP_WS_SM_Validity_011_UF` presents a `validFrom` one hour beyond the tolerance.', comments.boundaryMargin],
  }),
  validity({
    number: 32,
    format: mdoc,
    objective: 'Verify that the Relying Party rejects a credential in mdoc format whose MSO lacks the `signed`, the `validFrom` or the `validUntil` element of its `validityInfo`.',
    steps: [rejected('mdoc.no-signed'), rejected('mdoc.no-valid-from'), rejected('mdoc.no-valid-until')],
    comments: [
      '[ISO/IEC 18013-5] section 9.1.2.4 defines `validityInfo` with the three elements, and section 9.3.1 has the reader verify that `signed` lies within the validity period of the document signer certificate, that the current time is not before `validFrom` and not after `validUntil` (clauses cited from the first edition, not verified against the published text). Without the element the comparison cannot be made; a Relying Party that skips it accepts a credential that never expires, or one that was never valid.',
    ],
  }),
  validity({
    number: 33,
    format: mdoc,
    objective:
      'Verify that the Relying Party rejects a credential in mdoc format whose `validUntil`, `validFrom` or `signed` names no time, and record how it handles a `validUntil` that names the valid time in another CBOR encoding than a tdate.',
    references: ['[RFC8949] section 3.4.1, 3.4.2'],
    steps: [
      rejected('mdoc.valid-until-not-a-date'),
      rejected('mdoc.valid-from-not-a-date'),
      rejected('mdoc.signed-not-a-date'),
      record('mdoc.valid-until-untagged'),
      record('mdoc.valid-until-epoch'),
    ],
    comments: [
      'In steps 1 to 3 one element of the `validityInfo` has the encoding of a tdate and no date in it, so the comparison [ISO/IEC 18013-5] section 9.3.1 requires for that element cannot be made, as in `RP_WS_SM_Validity_032_UF`; the two other elements are those of the valid credential.',
      'Steps 4 and 5 are informational (catalogue section 8.7): the value names the valid time, as a text string without tag 0 or as an epoch-based date and time (tag 1), where [ISO/IEC 18013-5] section 9.1.2.4 defines a tdate. The standard was not available to verify whether it requires a reader to refuse an MSO that deviates from its CDDL in this way, and a reader that decodes the time finds the credential within its validity period.',
    ],
  }),
  validity({
    number: 34,
    format: mdoc,
    relevancy: relevancy.genericUndefined,
    objective: 'Record how the Relying Party handles a credential in mdoc format whose MSO was signed in the future, or whose validity period starts before the MSO was signed.',
    steps: [record('mdoc.signed-future'), record('mdoc.valid-from-before-signed')],
    comments: [
      'Informational (catalogue section 8.7). [ISO/IEC 18013-5] section 9.3.1 compares `signed` with the validity period of the document signer certificate, which holds it in both steps, and the current time with `validFrom` and `validUntil`, which hold it too. Section 9.1.2.4 requires of the issuer that `validFrom` is equal to or later than `signed`; no clause read requires the reader to compare `signed` with the current time or with `validFrom` (not verified against the published text). As for the `iat` of an SD-JWT VC in the future (`RP_WS_SM_Validity_004`, catalogue decision 5), the outcome is recorded.',
      'A `signed` in the future cannot be made a clean negative: `validFrom` either stays before it, which is the second step, or lies in the future with it, which is `RP_WS_SM_Validity_011_UF`.',
    ],
  }),
  validity({
    number: 35,
    format: mdoc,
    objective: 'Verify that the Relying Party rejects a credential in mdoc format whose validity period ends before it starts.',
    steps: [rejected('mdoc.valid-until-before-valid-from')],
    comments: [
      'The validity period is empty: no time is both at or after `validFrom` and at or before `validUntil`. Here `validUntil` lies three days in the past, so the rule of `RP_WS_SM_Validity_010_UF` applies, and a Relying Party that passes that test case rejects this credential without comparing the two values; this test case adds that `validUntil` precedes `validFrom` and `signed`. An answer with HTTP status 5xx, for example from a negative duration, fails the test case.',
    ],
  }),
];

/** The administrative expiry date of the PID in each format (PID Rulebook). */
const expiryClaim = (format: FormatWording) => (format === sdJwtVc ? '`date_of_expiry`' : '`expiry_date`');
const expiryQuery = (format: FormatWording) => (format === sdJwtVc ? 'default_query_pid_expiry_date' : 'default_query_pid_mdoc_expiry_date');
const requestsExpiryDate = (format: FormatWording) =>
  `The Relying Party is configured to request, with ${item('default_query_pid')} in ${format.name} format, also the administrative expiry date of the PID, ${expiryClaim(format)}.`;
const EXPIRY_REFERENCES = ['[PID rulebook]', '[ARF] section 5'];

/** `RP_WS_SM_Validity_036`: the positive test case of the query that requests the administrative expiry date. */
export const expiryDateControl = (format: FormatWording) => testCaseId('WS', 'SM', 'Validity', 36, format.letter);

const expiryDate = (format: FormatWording) => [
  validity({
    number: 36,
    variant: format.letter,
    format,
    unhappyFlow: false,
    relevancy: relevancy.specificOptional,
    objective: `Verify that the Relying Party accepts a PID in ${format.name} format whose administrative expiry date lies in the future, and releases the date when it requests it.`,
    references: EXPIRY_REFERENCES,
    preconditions: [requestsExpiryDate(format)],
    steps: [
      step({
        ...(format === sdJwtVc
          ? presentationStep.credentialFault('credential.expiry-date-future', { query: expiryQuery(format) })
          : presentationStep.valid({
              credential: pid.mdoc(),
              query: expiryQuery(format),
              text: { credential: `${PID}, whose element \`expiry_date\` is the \`full-date\` \`2031-08-31\` (a date in the future),` },
            })),
        expect: acc({ credential: PID, extra: `The released attributes include ${expiryClaim(format)} with the value \`2031-08-31\`.` }),
      }),
    ],
    comments: [
      `This test case is the positive control of \`RP_WS_SM_Validity_020${format.letter}\` and \`RP_WS_SM_Validity_037${format.letter}_UF\`, which present for the same query: a Relying Party that cannot process a PID with ${expiryClaim(format)}, or the query that requests it, rejects every one of them.`,
      ...(format === sdJwtVc ? ['`default_credential_pid` in SD-JWT VC format carries no administrative expiry date, so the presented credential is a variant that does.'] : []),
    ],
  }),
  validity({
    number: 37,
    variant: format.letter,
    format,
    relevancy: relevancy.specificOptional,
    objective: `Record how the Relying Party handles a PID in ${format.name} format whose administrative expiry date is not a date.`,
    references: EXPIRY_REFERENCES,
    preconditions: [requestsExpiryDate(format)],
    control: expiryDateControl(format),
    steps:
      format === sdJwtVc
        ? (['credential.expiry-date-impossible', 'credential.expiry-date-integer'] as const).map((fault) =>
            step({ ...presentationStep.credentialFault(fault, { query: expiryQuery(format) }), expect: recorded() }),
          )
        : (['mdoc.expiry-date-impossible', 'mdoc.expiry-date-tstr'] as const).map((fault) =>
            step({ ...presentationStep.credentialFault(fault, { query: expiryQuery(format) }), expect: recorded() }),
          ),
    comments: [
      `Informational (catalogue section 8.3 and 8.7): the PID Rulebook defines ${expiryClaim(format)} as a full-date and binds the PID Provider; no specification requires a Relying Party to validate the data type or the value of an attribute. The policy of ICS RP.P.12 (\`RP_WS_SM_Validity_020${format.letter}\`) is about a date that has passed, and these values name no date that could have passed. A Relying Party that compares the value with the current date as text, or converts it leniently (a parser that reads the thirtieth of February as the second of March), treats the PID as unexpired; the report shows which.`,
    ],
  }),
];

export const definitions = [...sdJwtVcCases, ...mdocCases, ...expiryDate(sdJwtVc), ...expiryDate(mdoc)];
