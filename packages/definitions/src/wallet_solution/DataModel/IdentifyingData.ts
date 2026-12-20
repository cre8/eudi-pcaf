// RP_WS_DM_IdentifyingData: the PID attributes the Relying Party releases, their values and their data types.
import {
  acc,
  comments,
  type DefaultQueryId,
  defineTestCase,
  type Expectation,
  type FaultId,
  faultInfo,
  type FormatWording,
  type IcsCondition,
  ics,
  protocols,
  type Relevancy,
  formats,
  PID,
  pid,
  pidQueryOf,
  positiveControlOf,
  preconditions,
  presentation,
  presentationStep,
  rej,
  rejOrAcc,
  relevancy,
  scenario,
  type StepDefinition,
  step,
  testCaseId,
} from '@eudi-pcaf/core';

const sdJwtVc = formats.sdJwtVc;
const mdoc = formats.mdoc;

/** The variant of `default_query_pid` a step is presented for, as the test case names it. */
const VARIANT = 'the variant of `default_query_pid` named in the preconditions';

/** The mandatory attributes of the PID rulebook, by format. */
const MANDATORY = {
  a: '`family_name`, `given_name`, `birthdate`, `place_of_birth`, `nationalities`, `date_of_expiry`, `issuing_authority` and `issuing_country`',
  b: '`family_name`, `given_name`, `birth_date`, `place_of_birth`, `nationality`, `expiry_date`, `issuing_authority` and `issuing_country`',
};

/** The optional attributes of the PID rulebook that `default_query_pid_optional` requests, by format. */
const OPTIONAL = {
  a: '`address`, `personal_administrative_number`, `picture`, `birth_family_name`, `birth_given_name`, `sex`, `email`, `phone_number`, `date_of_expiry`, `date_of_issuance`, `document_number`, `issuing_authority`, `issuing_country`, `issuing_jurisdiction`, `age_in_years`, `age_birth_year` and the member `18` of `age_equal_or_over`',
  b: '`resident_address`, `resident_country`, `resident_state`, `resident_city`, `resident_postal_code`, `resident_street`, `resident_house_number`, `personal_administrative_number`, `portrait`, `family_name_birth`, `given_name_birth`, `sex`, `email_address`, `mobile_phone_number`, `issuance_date`, `document_number`, `issuing_jurisdiction`, `age_in_years`, `age_birth_year` and `age_over_18`',
};

/** The preconditions that configure a variant of `default_query_pid`. */
export const queryVariant = {
  mandatory: (format: FormatWording) =>
    `The Relying Party is configured with a variant of \`default_query_pid\` in ${format.name} format that requests every mandatory attribute of the PID rulebook: ${MANDATORY[format.letter]}.`,
  ageOver18: (format: FormatWording, values?: boolean) =>
    `The Relying Party is configured with a variant of \`default_query_pid\` in ${format.name} format that requests only ${format === sdJwtVc ? 'the member `18` of the claim `age_equal_or_over` (claims path `["age_equal_or_over", "18"]`)' : 'the element `age_over_18`'}${values ? ', with `values` `[true]`' : ''}.`,
  uriClaim:
    'The Relying Party is configured with a variant of `default_query_pid` in SD-JWT VC format that requests only the claim `https://rp-conformance.example/claims/membership_number` (a claims path with that one element).',
  picture: 'The Relying Party is configured with a variant of `default_query_pid` in SD-JWT VC format that requests only the claim `picture`.',
  nationalityFirst:
    'The Relying Party is configured with a variant of `default_query_pid` in SD-JWT VC format that requests only the first element of the claim `nationalities` (claims path `["nationalities", 0]`).',
  nationalitiesAll:
    'The Relying Party is configured with a variant of `default_query_pid` in SD-JWT VC format that requests only the elements of the claim `nationalities` (claims path `["nationalities", null]`).',
  optional: (format: FormatWording) =>
    `The Relying Party is configured with a variant of \`default_query_pid\` in ${format.name} format that requests the optional attributes of the PID rulebook and no other: ${OPTIONAL[format.letter]}.`,
  address: 'The Relying Party is configured with a variant of `default_query_pid` in SD-JWT VC format that requests only the members `locality`, `postal_code` and `country` of the claim `address` (claims paths `["address", "locality"]`, `["address", "postal_code"]` and `["address", "country"]`).',
};

/** The fault of each format: the attribute variants of the PID differ in name between SD-JWT VC and mdoc. */
type Pair = { a: FaultId; b?: FaultId };
const faultOf = (pair: Pair, format: FormatWording) => {
  const fault = format === sdJwtVc ? pair.a : pair.b;
  if (!fault) throw new Error(`no ${format.name} variant of ${pair.a}`);
  return fault;
};

/**
 * A presentation of the attribute variant `fault` of the PID, for the query the fault names (`default_query_pid` when it
 * names none); the text names the variant of `default_query_pid` when the query is one.
 */
const variantStep = (fault: FaultId, format: FormatWording, expect: (query?: string) => Expectation): StepDefinition => {
  const query: DefaultQueryId = faultInfo(fault).query ?? pidQueryOf(format.credentialFormat);
  const named = faultInfo(fault).query ? VARIANT : undefined;
  return step({
    text: scenario.credentialVariant(faultInfo(fault).text, named ? { query: named } : {}),
    run: presentation({ query, credential: pid.of(format.credentialFormat, { faults: [fault] }) }),
    expect: expect(named),
  });
};

/**
 * `INFO` (spec review 2026-11-20): how the Relying Party handles a value of the wrong data type is recorded. Rejecting
 * it, or accepting it and flagging the attribute (`attribute-invalid`), is the hardened behaviour; no specification
 * requires a Relying Party to validate attribute types.
 */
const typeInfo = (attribute: string): Expectation => ({
  codes: ['INFO'],
  text: `Whether the Relying Party rejects the presentation, flags \`${attribute}\` as invalid (\`attribute-invalid\`), or accepts it as it is, is recorded; HTTP 5xx fails.`,
});

interface Options {
  number: number;
  format: FormatWording;
  unhappyFlow?: boolean;
  objective: string;
  references: string[];
  relevancy?: Relevancy;
  preconditions?: string[];
  steps: StepDefinition[];
  comments?: string[];
  /** The positive control; default the positive control of the format. */
  control?: string;
  /** ICS items the test case needs besides that of its format. */
  profile?: IcsCondition[];
}

const identifyingData = (options: Options) =>
  defineTestCase({
    id: testCaseId('WS', 'DM', 'IdentifyingData', options.number, options.format.letter, options.unhappyFlow ?? false),
    objective: options.objective,
    references: [...options.references, protocols.attributes(options.format.credentialFormat)],
    profile: [options.format.profile, ...(options.profile ?? [])],
    relevancy: options.relevancy ?? relevancy.specificRequired,
    technology: [options.format.technology],
    preconditions: [...preconditions.base, preconditions.control(options.control ?? positiveControlOf(options.format)), ...(options.preconditions ?? [])],
    control: options.control ?? positiveControlOf(options.format),
    steps: options.steps,
    comments: [...(options.comments ?? []), comments.flow],
  });

const PID_RULEBOOK = '[PID rulebook]';
/** The EUDI anchor of the presentation test cases. */
export const CIR_PRESENTATION = protocols.attributes();

const forFormat = (format: FormatWording) => {
  const name = format.name;
  const birthDate = format === sdJwtVc ? '`birthdate`' : '`birth_date`';
  return [
    identifyingData({
      number: 1,
      format,
      objective: `Verify that the Relying Party releases every mandatory attribute of a PID in ${name} format with its value and data type, including names with characters outside Latin-1.`,
      references: [PID_RULEBOOK, '[ARF] Annex 2, ARB_06', ...(format === sdJwtVc ? ['[SD-JWT VC draft-28] section 2.2'] : ['[ISO/IEC 18013-5] section 8.3.2.1.2.2'])],
      preconditions: [queryVariant.mandatory(format)],
      steps: [
        variantStep(faultOf({ a: 'credential.pid-mandatory-utf8', b: 'mdoc.pid-mandatory-utf8' }, format), format, (query) =>
          acc({
            credential: 'the presented variant',
            query,
            extra: 'Each value equals the issued one exactly: the names as the same sequence of Unicode characters, the dates as `YYYY-MM-DD` text, the nationalities as an array of country codes and the place of birth as an object.',
          }),
        ),
      ],
    }),
    identifyingData({
      number: 2,
      format,
      objective: `Verify that the Relying Party accepts a PID in ${name} format that carries no attribute besides the requested ones.`,
      references: [PID_RULEBOOK, '[ARF] Annex 2, ARB_09'],
      steps: [variantStep(faultOf({ a: 'credential.pid-requested-only', b: 'mdoc.pid-requested-only' }, format), format, () => acc({ credential: 'the presented variant' }))],
      comments: [
        `\`default_credential_pid\` carries none of the optional attributes of the PID rulebook. The variant also leaves out every attribute that \`default_query_pid\` does not request, so no attribute the Relying Party did not ask for can make up for one it expects.`,
      ],
    }),
    identifyingData({
      number: 3,
      format,
      unhappyFlow: true,
      relevancy: relevancy.genericRequired,
      objective: `Verify that the Relying Party rejects a presentation of a PID in ${name} format that does not disclose a requested claim.`,
      references: ['[OpenID4VP] section 6.4, 8.6'],
      steps: [step({ ...presentationStep.presentationFault('presentation.family-name-withheld', { format: format.credentialFormat }), expect: rej() })],
      comments: ['`default_query_pid` requests every claim it names: it has no `claim_sets`, so a presentation without `family_name` does not satisfy it.'],
    }),
    identifyingData({
      number: 4,
      format,
      unhappyFlow: true,
      relevancy: relevancy.specificOptional,
      objective: `Record how the Relying Party handles PID attributes in ${name} format whose values have the wrong data type.`,
      references: [PID_RULEBOOK, '[ISO 8601-1:2019]', ...(format === mdoc ? ['[RFC8943]'] : []), '[OpenID4VP] section 8.6'],
      preconditions: [queryVariant.mandatory(format)],
      steps: [
        variantStep(faultOf({ a: 'credential.birthdate-integer', b: 'mdoc.birth-date-integer' }, format), format, () => typeInfo(birthDate.slice(1, -1))),
        variantStep(faultOf({ a: 'credential.nationalities-string', b: 'mdoc.nationality-string' }, format), format, () =>
          typeInfo(format === sdJwtVc ? 'nationalities' : 'nationality'),
        ),
      ],
      comments: [
        'Informational since the spec review of 2026-11-20 (catalogue section 8.3): the PID Rulebook and ISO 8601-1 bind the issuer of the value; neither OpenID4VP 1.0 section 8.6 nor the ARF requires a Relying Party to validate the data type of an attribute. Rejecting the presentation or flagging the attribute invalid is the hardened behaviour.',
      ],
    }),
    identifyingData({
      number: 5,
      format,
      objective: `Verify that the Relying Party releases the age-over attribute of a PID in ${name} format as a boolean with its value.`,
      references: [PID_RULEBOOK],
      preconditions: [queryVariant.ageOver18(format)],
      steps: [
        variantStep(faultOf({ a: 'credential.age-over-18-true', b: 'mdoc.age-over-18-true' }, format), format, (query) =>
          acc({ credential: 'the presented variant', query, extra: 'The released value is the boolean `true`.' }),
        ),
        variantStep(faultOf({ a: 'credential.age-over-18-false', b: 'mdoc.age-over-18-false' }, format), format, (query) =>
          acc({ credential: 'the presented variant', query, extra: 'The released value is the boolean `false`.' }),
        ),
      ],
    }),
  ];
};

export const definitions = [
  ...forFormat(sdJwtVc),
  ...forFormat(mdoc),
  identifyingData({
    number: 6,
    format: sdJwtVc,
    objective: 'Verify that the Relying Party releases the disclosed members of a structured PID attribute in SD-JWT VC format with their values.',
    references: [PID_RULEBOOK, '[RFC9901] section 4.2.6, 7.1', '[OpenID4VP] section 7'],
    preconditions: [queryVariant.address],
    steps: [
      variantStep('credential.address-structured', sdJwtVc, (query) =>
        acc({
          credential: 'the presented variant',
          query,
          extra: 'It releases `locality`, `postal_code` and `country` of the address, and not `street_address` or `house_number`, which the Conformance Wallet does not disclose.',
        }),
      ),
    ],
    comments: [
      'The Conformance Wallet discloses `address` with only the disclosures of the three requested members. The PID in mdoc format has no structured address: the PID rulebook encodes its address as separate data elements (`resident_city`, `resident_postal_code`, …), which `RP_WS_DM_IdentifyingData_001b` covers as any other element.',
    ],
  }),
  identifyingData({
    number: 7,
    format: sdJwtVc,
    relevancy: relevancy.genericRequired,
    objective: 'Verify that the Relying Party accepts a PID in SD-JWT VC format that carries a claim it does not know.',
    references: ['[SD-JWT VC draft-28] section 2.2.2', '[OpenID4VP] section 6.4, 8.6'],
    steps: [
      variantStep('credential.private-claim', sdJwtVc, () =>
        acc({ credential: 'the presented variant', extra: 'Whether it also passes the unknown claim along is not judged: the claim is not selectively disclosable.' }),
      ),
    ],
    comments: [
      'The claim is not selectively disclosable, so it reaches the Relying Party with every presentation. An mdoc has no such element: the Conformance Wallet presents only requested elements, and a presentation with an element the query does not request is `RP_WS_DM_CredentialMetadata_001b_UF`.',
      'Since the spec review of 2026-11-20 (catalogue section 8.3) the step checks acceptance only: a claim that is always disclosed cannot be withheld (OpenID4VP 1.0 section 6.4 lets a presentation contain claims that "are not selectively disclosable"), so it is treated like the technical claims (`iss`, `vct`, …) when the released attributes are compared.',
    ],
  }),
  // Coverage audit of 2026-12-18 (catalogue section 8.9): shapes of an SD-JWT VC, awkward attribute values, and claims
  // paths into an array.
  identifyingData({
    number: 8,
    format: sdJwtVc,
    relevancy: relevancy.genericRequired,
    objective: 'Verify that the Relying Party accepts a PID in SD-JWT VC format that has no selectively disclosable claim.',
    references: ['[SD-JWT VC draft-28] section 2.2, 2.2.2.5', '[RFC9901] section 4.1, 7.1'],
    steps: [
      variantStep('credential.no-selective-disclosure', sdJwtVc, () =>
        acc({ credential: 'the presented variant', extra: 'Whether it also passes along the attributes that `default_query_pid` does not request is not judged: no claim of this credential can be withheld.' }),
      ),
    ],
    comments: [
      '[SD-JWT VC draft-28] section 2.2.2.5: "An SD-JWT VC can have no selectively disclosable claims. In that case, the SD-JWT VC MUST NOT contain the `_sd` claim in the JWT body." The presented SD-JWT is the Issuer-signed JWT, a `~` and the KB-JWT.',
    ],
  }),
  identifyingData({
    number: 9,
    format: sdJwtVc,
    relevancy: relevancy.genericRequired,
    objective: 'Verify that the Relying Party releases a requested attribute of a PID in SD-JWT VC format that the credential carries as a plain claim, not as a selectively disclosable one.',
    references: ['[RFC9901] section 4.1, 7.1', '[OpenID4VP] section 6.4, 7.1'],
    steps: [variantStep('credential.family-name-plain', sdJwtVc, () => acc({ credential: 'the presented variant' }))],
    comments: ['Which claims an issuer makes selectively disclosable is its choice ([RFC9901] section 4.1); a claims path selects a claim of the processed payload wherever its value came from.'],
  }),
  identifyingData({
    number: 10,
    format: sdJwtVc,
    relevancy: relevancy.genericOptional,
    objective: 'Verify that the Relying Party releases a claim of a credential in SD-JWT VC format whose name is a URI.',
    references: ['[RFC7519] section 4.2', '[OpenID4VP] section 7.1'],
    preconditions: [queryVariant.uriClaim],
    steps: [
      variantStep('credential.uri-claim', sdJwtVc, (query) =>
        acc({ credential: 'the presented variant', query, extra: 'The released value is `M-4711`, under the claim name as the credential carries it.' }),
      ),
    ],
    comments: ['The name contains the characters `:`, `/` and `.`: a Relying Party that reads a claims path element as a path of its own, or normalises it as a URL, does not find the claim.'],
  }),
  identifyingData({
    number: 11,
    format: sdJwtVc,
    relevancy: relevancy.specificOptional,
    objective: 'Verify that the Relying Party releases an attribute of a PID in SD-JWT VC format whose value is a data URL, unchanged.',
    references: [PID_RULEBOOK, '[SD-JWT VC draft-28] section 2.2.2.4', '[RFC2397]'],
    preconditions: [queryVariant.picture],
    steps: [
      variantStep('credential.picture-data-url', sdJwtVc, (query) =>
        acc({ credential: 'the presented variant', query, extra: 'The released value equals the issued one exactly, character for character.' }),
      ),
    ],
  }),
  ...[sdJwtVc, mdoc].flatMap((format) => [
    identifyingData({
      number: 12,
      format,
      relevancy: relevancy.genericRequired,
      objective: `Verify that the Relying Party releases an attribute value of a PID in ${format.name} format that contains markup characters, unchanged.`,
      references: [PID_RULEBOOK, '[ARF] Annex 2, ARB_06', ...(format === sdJwtVc ? ['[RFC8259] section 7'] : ['[RFC8949] section 3.1'])],
      steps: [
        variantStep(faultOf({ a: 'credential.family-name-markup', b: 'mdoc.family-name-markup' }, format), format, () =>
          acc({ credential: 'the presented variant', extra: 'The released `family_name` equals the issued one exactly: no character is removed, replaced or escaped.' }),
        ),
      ],
      comments: [
        'The value is a valid string of the credential format. Escaping it belongs where a value is written into HTML, SQL or a log, not into the verification result: a Relying Party that changes the value releases an attribute the issuer did not sign. How a front end displays the value is not observable here.',
      ],
    }),
    identifyingData({
      number: 13,
      format,
      relevancy: relevancy.specificOptional,
      objective: `Verify that the Relying Party does not release an altered value for an attribute of a PID in ${format.name} format that contains control characters or is very long.`,
      references: [PID_RULEBOOK, ...(format === sdJwtVc ? ['[RFC8259] section 7'] : ['[RFC8949] section 3.1']), '[OpenID4VP] section 8.6'],
      steps: [
        variantStep(faultOf({ a: 'credential.family-name-control-characters', b: 'mdoc.family-name-control-characters' }, format), format, () => rejOrAcc({ credential: 'the presented variant' })),
        variantStep(faultOf({ a: 'credential.family-name-long', b: 'mdoc.family-name-long' }, format), format, () => rejOrAcc({ credential: 'the presented variant' })),
      ],
      comments: [
        'Both outcomes pass (catalogue section 8.3 and 8.9): the PID Rulebook limits the length of a name and binds the issuer, and no specification requires a Relying Party to validate an attribute value, so it may reject the presentation. A Relying Party that accepts releases the issued value exactly: a value cut at the NUL character or at a length limit, or with characters removed, fails.',
      ],
    }),
  ]),
  identifyingData({
    number: 14,
    format: sdJwtVc,
    relevancy: relevancy.genericOptional,
    objective: 'Verify that the Relying Party releases the array element that a claims path with an index selects from a PID in SD-JWT VC format.',
    references: ['[OpenID4VP] section 7.1.1', '[RFC9901] section 4.2.2, 7.1'],
    preconditions: [queryVariant.nationalityFirst],
    steps: [
      variantStep('credential.nationality-element', sdJwtVc, (query) =>
        acc({ credential: 'the presented variant', query, extra: 'It releases the first element of `nationalities`, the string `DE`.' }),
      ),
    ],
    comments: ['This test case is the positive control of `RP_WS_DM_IdentifyingData_016a_UF`.'],
  }),
  identifyingData({
    number: 15,
    format: sdJwtVc,
    relevancy: relevancy.genericOptional,
    objective: 'Verify that the Relying Party releases every element of an array that a claims path with `null` selects from a PID in SD-JWT VC format.',
    references: ['[OpenID4VP] section 7.1.1', '[RFC9901] section 4.2.2, 7.1'],
    profile: [ics.usesNullClaimsPath],
    preconditions: [queryVariant.nationalitiesAll],
    steps: [
      variantStep('credential.nationalities-elements', sdJwtVc, (query) =>
        acc({ credential: 'the presented variant', query, extra: 'It releases `nationalities` as the array of the strings `DE` and `FR`, in that order.' }),
      ),
    ],
    comments: ['This test case is the positive control of `RP_WS_DM_IdentifyingData_017a_UF`.'],
  }),
  identifyingData({
    number: 16,
    format: sdJwtVc,
    unhappyFlow: true,
    relevancy: relevancy.genericOptional,
    control: 'RP_WS_DM_IdentifyingData_014a',
    objective: 'Verify that the Relying Party rejects a presentation of a PID in SD-JWT VC format that does not disclose the array element a claims path with an index selects.',
    references: ['[OpenID4VP] section 6.4, 7.1.1, 8.6', '[RFC9901] section 7.1'],
    preconditions: [queryVariant.nationalityFirst],
    steps: [variantStep('credential.nationality-element-withheld', sdJwtVc, () => rej())],
    comments: [
      'The presentation discloses the claim `nationalities` and withholds its element: the digest of the element stays in the array, and a recipient removes it ([RFC9901] section 7.1), so the array is empty and the claims path selects nothing ([OpenID4VP] section 7.1.1: "If the set of elements currently selected is empty, abort processing and return an error"). The credential is that of `RP_WS_DM_IdentifyingData_014a` without the disclosure of the element.',
    ],
  }),
  identifyingData({
    number: 17,
    format: sdJwtVc,
    unhappyFlow: true,
    relevancy: relevancy.genericOptional,
    control: 'RP_WS_DM_IdentifyingData_015a',
    objective: 'Verify that the Relying Party rejects a presentation of a PID in SD-JWT VC format that discloses no element of the array a claims path with `null` selects.',
    references: ['[OpenID4VP] section 6.4, 7.1.1, 8.6', '[RFC9901] section 7.1'],
    profile: [ics.usesNullClaimsPath],
    preconditions: [queryVariant.nationalitiesAll],
    steps: [variantStep('credential.nationalities-elements-withheld', sdJwtVc, () => rej())],
    comments: [
      'The presentation discloses the claim `nationalities` and withholds both of its elements, so the array is empty and the claims path selects nothing. A presentation that withholds one of two elements cannot be told from a credential with one nationality, so only the empty selection is tested. The credential is that of `RP_WS_DM_IdentifyingData_015a` without the disclosures of the elements.',
    ],
  }),
  // Coverage audit of 2026-12-18 (catalogue section 8.10): the optional attributes of the PID rulebook, which no other
  // test case presents.
  ...[sdJwtVc, mdoc].map((format) =>
    identifyingData({
      number: 18,
      format,
      relevancy: relevancy.specificOptional,
      objective: `Verify that the Relying Party releases the optional attributes of a PID in ${format.name} format with their values and data types.`,
      references: [PID_RULEBOOK, '[ARF] Annex 2, ARB_06', ...(format === sdJwtVc ? ['[SD-JWT VC draft-28] section 2.2', '[RFC2397]'] : ['[ISO/IEC 18013-5] section 8.3.2.1.2.2', '[RFC8943]'])],
      preconditions: [queryVariant.optional(format)],
      steps: [
        variantStep(faultOf({ a: 'credential.pid-optional', b: 'mdoc.pid-optional' }, format), format, (query) =>
          acc({
            credential: 'the presented variant',
            query,
            extra:
              format === sdJwtVc
                ? 'Each value equals the issued one exactly: `sex`, `age_in_years` and `age_birth_year` as numbers, the member `18` of `age_equal_or_over` as the boolean `true`, the dates as `YYYY-MM-DD` text, `picture` as its data URL character for character, and `address` as an object with its seven members.'
                : 'Each value equals the issued one exactly: `sex`, `age_in_years` and `age_birth_year` as numbers, `age_over_18` as the boolean `true`, `issuance_date` as `YYYY-MM-DD` text, and `portrait`, a byte string, as the base64url or base64 encoding of its octets or as an array of them.',
          }),
        ),
      ],
      comments: [
        `\`default_credential_pid\` carries none of these attributes, and \`RP_WS_DM_IdentifyingData_001${format.letter}\` presents the mandatory ones. The values are those of one person: the resident address in Köln, the name at birth, the sex code 2, the document number and the administrative number of the test subject.`,
        ...(format === mdoc
          ? ['The elements have the CBOR types of the PID rulebook: text strings, unsigned integers for `sex`, `age_in_years` and `age_birth_year`, a boolean for `age_over_18`, a `full-date` (tag 1004) for `issuance_date` and a byte string for `portrait`. A byte string has no JSON form of its own, so the released `portrait` is compared by its octets.']
          : ['`sex` is an integer and `picture` a data URL ([RFC2397]); a Relying Party that reads every attribute as text, or that shortens a long value, releases another value than the issued one.']),
      ],
    }),
  ),
];
