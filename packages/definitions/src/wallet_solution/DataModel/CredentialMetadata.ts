// RP_WS_DM_CredentialMetadata: attributes beyond the query, and values the query does not allow.
import {
  acc,
  comments,
  type DefaultQueryId,
  defineTestCase,
  type Expectation,
  type FaultId,
  faultInfo,
  ics,
  type FormatWording,
  formats,
  pid,
  positiveControlOf,
  preconditions,
  presentation,
  presentationStep,
  rej,
  relevancy,
  scenario,
  step,
  testCaseId,
} from '@eudi-pcaf/core';
import { CIR_PRESENTATION, queryVariant } from './IdentifyingData';

const sdJwtVc = formats.sdJwtVc;

const base = (format: FormatWording) => ({
  profile: [format.profile],
  technology: [format.technology],
  control: positiveControlOf(format),
});

const unrequested = (format: FormatWording) =>
  defineTestCase({
    id: testCaseId('WS', 'DM', 'CredentialMetadata', 1, format.letter, true),
    ...base(format),
    objective: `Record whether the Relying Party releases attributes of a PID in ${format.name} format that were disclosed without being requested.`,
    references: ['[OpenID4VP] section 6.4', '[GDPR] Art. 5(1)(c)', CIR_PRESENTATION],
    relevancy: relevancy.specificOptional,
    preconditions: [...preconditions.base, preconditions.control(positiveControlOf(format))],
    steps: [
      step({
        ...presentationStep.presentationFault('presentation.unrequested-disclosed', { format: format.credentialFormat }),
        expect: {
          codes: ['INFO'],
          text: `Whether the Relying Party rejects the presentation, or accepts it and releases \`place_of_birth\` or \`${format === sdJwtVc ? 'nationalities' : 'nationality'}\` besides the requested attributes, is recorded; HTTP 5xx fails.`,
        },
      }),
    ],
    comments: [
      'Informational since the spec review of 2026-11-20 (catalogue section 8.3): OpenID4VP 1.0 section 6.4 ("Wallets MUST NOT send selectively disclosable claims that have not been selected") binds the wallet, not the Relying Party. ARF OIA_16 is about discarding unique elements and timestamps, and OpenID4VP section 15.4.2 about which claims a Verifier requests; neither says what a Relying Party does with claims it did not request. Not releasing them is the data-minimising behaviour (GDPR Art. 5(1)(c)).',
      'Whether the Relying Party retains the extra attributes cannot be observed at its interfaces; the test book item `RP_TB_001` covers retention.',
      comments.flow,
    ],
  });

const valuesConstraint = (format: FormatWording) => {
  const fault = format === sdJwtVc ? 'credential.age-over-18-false-required-true' : 'mdoc.age-over-18-false-required-true';
  const allowed = format === sdJwtVc ? 'credential.age-over-18-true-required-true' : 'mdoc.age-over-18-true-required-true';
  const query = faultInfo(fault).query;
  if (!query) throw new Error(`${fault} names no query`);
  const queryText = 'the variant of `default_query_pid` named in the preconditions';
  return defineTestCase({
    id: testCaseId('WS', 'DM', 'CredentialMetadata', 2, format.letter, true),
    ...base(format),
    objective: `Verify that the Relying Party rejects a PID in ${format.name} format whose claim value violates the \`values\` constraint of the query.`,
    references: ['[OpenID4VP] section 6.3, 14.9, 15.4.1', CIR_PRESENTATION],
    relevancy: relevancy.genericRequired,
    preconditions: [...preconditions.base, preconditions.control(positiveControlOf(format)), queryVariant.ageOver18(format, true)],
    steps: [
      step({
        text: scenario.credentialVariant(faultInfo(allowed).text, { query: queryText }),
        run: presentation({ query, credential: pid.of(format.credentialFormat, { faults: [allowed] }) }),
        expect: acc({ query: queryText }),
      }),
      step({
        text: scenario.credentialVariant(faultInfo(fault).text, { query: queryText }),
        run: presentation({ query, credential: pid.of(format.credentialFormat, { faults: [fault] }) }),
        expect: rej(),
      }),
    ],
    comments: [
      'Step 1 shows that the Relying Party accepts a PID for the query with the `values` constraint when the value is the allowed one, so the value of the claim is the only difference in step 2: a Relying Party that rejects every presentation for this query does not pass.',
      comments.flow,
    ],
  });
};

const QUERY_TEXT = 'the variant of `default_query_pid` named in the preconditions';
const mdoc = formats.mdoc;
/** The fault of the format of a test case: `credential.<name>` or `mdoc.<name>`. */
const faultOf = (format: FormatWording, name: string) => `${format === sdJwtVc ? 'credential' : 'mdoc'}.${name}` as FaultId;
const queryOfFormat = (base: string, format: FormatWording) => `${base}${format === mdoc ? '_mdoc' : ''}` as DefaultQueryId;

const variant = (fault: FaultId, format: FormatWording, query: DefaultQueryId, expect: Expectation) =>
  step({
    text: scenario.credentialVariant(faultInfo(fault).text, { query: QUERY_TEXT }),
    run: presentation({ query, credential: pid.of(format.credentialFormat, { faults: [fault] }) }),
    expect,
  });

/**
 * CredentialMetadata_003 and _004 (coverage audit of 2026-12-18, catalogue section 8.9): how strictly a `values`
 * constraint is matched. `_002` shows a boolean; here a string that differs in case or by a trailing space, and a
 * string in place of an integer.
 */
const valuesStrictness = (format: FormatWording) => {
  const familyName = queryOfFormat('default_query_pid_family_name_value', format);
  const ageInYears = queryOfFormat('default_query_pid_age_in_years_value', format);
  const shared = {
    ...base(format),
    references: ['[OpenID4VP] section 6.3, 8.6, 14.9', CIR_PRESENTATION],
    relevancy: relevancy.genericRequired,
  };
  const ageName = format === sdJwtVc ? 'claim' : 'element';
  return [
    defineTestCase({
      id: testCaseId('WS', 'DM', 'CredentialMetadata', 3, format.letter, true),
      ...shared,
      objective: `Verify that the Relying Party rejects a PID in ${format.name} format whose string value differs from the value a \`values\` constraint allows in the case of its letters or by a trailing space.`,
      preconditions: [
        ...preconditions.base,
        preconditions.control(positiveControlOf(format)),
        `The Relying Party is configured with a variant of \`default_query_pid\` in ${format.name} format that differs from it only in that the claim \`family_name\` carries \`values\` \`["Mustermann"]\`.`,
      ],
      steps: [
        step({
          text: scenario.valid({ credential: `\`default_credential_pid\`, whose \`family_name\` is \`Mustermann\`,`, query: QUERY_TEXT }),
          run: presentation({ query: familyName, credential: pid.of(format.credentialFormat) }),
          expect: acc({ query: QUERY_TEXT }),
        }),
        variant(faultOf(format, 'family-name-case'), format, familyName, rej()),
        variant(faultOf(format, 'family-name-trailing-space'), format, familyName, rej()),
      ],
      comments: [
        'Step 1 shows that the Relying Party accepts a PID for the query with the `values` constraint when the value is the allowed one, so the value of the claim is the only difference in steps 2 and 3.',
        '[OpenID4VP] section 6.3 has the wallet return the claim only if "the type and value of the claim both match exactly"; a Relying Party that compares without regard to case, or after trimming, accepts a value it excluded.',
        comments.flow,
      ],
    }),
    defineTestCase({
      id: testCaseId('WS', 'DM', 'CredentialMetadata', 4, format.letter, true),
      ...shared,
      objective: `Verify that the Relying Party rejects a PID in ${format.name} format whose value is a string where a \`values\` constraint allows an integer with the same digits.`,
      preconditions: [
        ...preconditions.base,
        preconditions.control(positiveControlOf(format)),
        `The Relying Party is configured with a variant of \`default_query_pid\` in ${format.name} format that requests only the ${ageName} \`age_in_years\`, with \`values\` \`[60]\`.`,
      ],
      steps: [variant(faultOf(format, 'age-in-years'), format, ageInYears, acc({ query: QUERY_TEXT })), variant(faultOf(format, 'age-in-years-string'), format, ageInYears, rej())],
      comments: [
        'Step 1 shows that the Relying Party accepts a PID for this query when the value is the integer 60, so the data type of the value is the only difference in step 2: a Relying Party that compares the values as text accepts it.',
        comments.flow,
      ],
    }),
  ];
};

/** CredentialMetadata_005 and _006 (catalogue section 8.9): `claim_sets`, the options of claims a credential query takes. */
const claimSets = (format: FormatWording) => {
  const query = queryOfFormat('default_query_pid_claim_sets', format);
  const nationalities = format === sdJwtVc ? 'nationalities' : 'nationality';
  const birthDate = format === sdJwtVc ? 'birthdate' : 'birth_date';
  const configured = `The Relying Party is configured with a variant of \`default_query_pid\` in ${format.name} format whose claims \`family_name\`, \`given_name\`, \`${birthDate}\` and \`${nationalities}\` carry the \`id\`s \`fn\`, \`gn\`, \`bd\` and \`nat\`, with \`claim_sets\` \`[["fn", "gn", "bd", "nat"], ["fn", "gn", "bd"]]\`.`;
  const shared = {
    ...base(format),
    profile: [format.profile, ics.usesClaimSets],
    references: ['[OpenID4VP] section 6.1, 6.4.1, 8.6', CIR_PRESENTATION],
    relevancy: relevancy.genericOptional,
  };
  const positive = testCaseId('WS', 'DM', 'CredentialMetadata', 5, format.letter);
  const requestedOnly = faultOf(format, 'pid-requested-only');
  return [
    defineTestCase({
      id: positive,
      ...shared,
      objective: `Verify that the Relying Party accepts a presentation of a PID in ${format.name} format that satisfies an option of the \`claim_sets\` of its credential query, and releases the claims of that option.`,
      preconditions: [...preconditions.base, preconditions.control(positiveControlOf(format)), configured],
      steps: [
        step({
          text: scenario.valid({ credential: `\`default_credential_pid\`, disclosing the claims of the first option,`, query: QUERY_TEXT }),
          run: presentation({ query, credential: pid.of(format.credentialFormat) }),
          expect: acc({ query: `the first option of the \`claim_sets\` of ${QUERY_TEXT}` }),
        }),
        step({
          text: `${scenario.credentialVariant(faultInfo(requestedOnly).text, { query: QUERY_TEXT })} The Conformance Wallet discloses the claims of the second option, the only one this credential can satisfy.`,
          run: presentation({ query, credential: pid.of(format.credentialFormat, { faults: [requestedOnly] }) }),
          expect: acc({ query: `the second option of the \`claim_sets\` of ${QUERY_TEXT}`, credential: 'the presented variant' }),
        }),
      ],
      comments: [
        `This test case is the positive control of \`RP_WS_DM_CredentialMetadata_006${format.letter}_UF\`. A Relying Party that ignores \`claim_sets\` and expects every claim of the credential query rejects the second step.`,
        comments.flow,
      ],
    }),
    defineTestCase({
      id: testCaseId('WS', 'DM', 'CredentialMetadata', 6, format.letter, true),
      ...shared,
      control: positive,
      objective: `Verify that the Relying Party rejects a presentation of a PID in ${format.name} format that satisfies no option of the \`claim_sets\` of its credential query.`,
      preconditions: [...preconditions.base, preconditions.control(positive), configured],
      steps: [
        step({
          text: `Perform a presentation for ${QUERY_TEXT} in which the Conformance Wallet presents \`default_credential_pid\` in an Authorization Response that is valid except that ${faultInfo('presentation.family-name-withheld').text}, while it discloses the other claims of the first option.`,
          run: presentation({ query, credential: pid.of(format.credentialFormat), response: { faults: ['presentation.family-name-withheld'] } }),
          expect: rej(),
        }),
      ],
      comments: [
        'Both options contain `family_name`, so a presentation without it satisfies neither ([OpenID4VP] section 6.4.1: "If the Wallet cannot satisfy any of the options, it MUST NOT return any claims"; section 8.6: the Verifier checks that the presentations satisfy the requirements of its request). A Relying Party that treats every claim as optional once `claim_sets` is present accepts it.',
        comments.flow,
      ],
    }),
  ];
};

export const definitions = [
  unrequested(formats.sdJwtVc),
  unrequested(formats.mdoc),
  valuesConstraint(formats.sdJwtVc),
  valuesConstraint(formats.mdoc),
  ...valuesStrictness(formats.sdJwtVc),
  ...valuesStrictness(formats.mdoc),
  ...claimSets(formats.sdJwtVc),
  ...claimSets(formats.mdoc),
];
