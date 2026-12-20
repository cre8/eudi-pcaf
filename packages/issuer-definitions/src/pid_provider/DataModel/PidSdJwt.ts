// PP_WS_DM_PidSdJwt: the PID in SD-JWT VC format against the PID Rulebook, ARF Annex 3.01 chapter 5 (issuer catalogue
// section 5.1.4). Every test case runs `SCN-I` for the SD-JWT VC PID without mutation and checks one rule (`CONF`).
import { defineIssuerTestCase, type FormatVariant, type GrantVariant, type IssuerOutputCheck, relevancy, type Relevancy } from '@eudi-pcaf/core';
import { conf, expand, OUTPUT_COMMENTS } from '../../output';
import { GRANT_NAMES, issuance, pidProfile, preconditions, technologyOf } from '../../wording';

/** When the Type Metadata test cases apply (issuer catalogue section 8.7). */
const TYPE_METADATA_APPLICABILITY =
  'NOT APPLICABLE where the Provider publishes no Type Metadata for the type: a `vct` that is no https URL without a URL declared in the ICS (`ICS-02.type_metadata.SD`), or an https `vct` that does not answer HTTP 200. SD-JWT VC section 5.3.1 says only that Type Metadata "might be retrievable" from an https `vct`, so a type without it there is no failure. A URL the ICS declares must serve the document.';

interface Rule {
  number: number;
  objective: string;
  references: string[];
  relevancy: Relevancy;
  check: IssuerOutputCheck;
  rule: string;
  comments?: string[];
}

const RULES: Rule[] = [
  {
    number: 1,
    objective: 'Verify that the `vct` of the PID in SD-JWT VC format is `urn:eudi:pid:1`, or a domestic type in the `urn:eudi:pid:` namespace that extends it.',
    references: ['[ARF] Annex 2, PID_14', '[ARF] Annex 3.01 (PID Rulebook), chapter 5'],
    relevancy: relevancy.specificRequired,
    check: 'pid-type',
    rule: '`vct` is `urn:eudi:pid:1` or in the `urn:eudi:pid:` namespace',
  },
  {
    number: 2,
    objective:
      'Verify that the PID in SD-JWT VC format carries every mandatory attribute and metadata of the PID Rulebook section 5.2, with the claim names and encodings of its tables.',
    references: ['[ARF] Annex 2, PID_17, PID_18, ISSU_14', '[ARF] Annex 3.01 (PID Rulebook), section 5.2'],
    relevancy: relevancy.specificRequired,
    check: 'pid-attributes',
    rule: '`family_name`, `given_name`, `birthdate`, `place_of_birth`, `nationalities`, `issuing_authority` and `issuing_country` are present, and every claim of the Rulebook has its JSON type: strings, `birthdate` and the dates as `full-date` strings, `place_of_birth` and `address` as objects, `nationalities` as a non-empty array of ISO 3166-1 alpha-2 codes, `age_equal_or_over` as an object of booleans, `sex`, `age_in_years` and `age_birth_year` as unsigned integers',
  },
  {
    number: 3,
    objective: "Verify that the values of the PID in SD-JWT VC format equal `SUBJ-1`'s data, and that every value, including the age claims, is valid at `nbf` or `iat`.",
    references: ['[ARF] Annex 2, PID_19, ISSU_14'],
    relevancy: relevancy.specificRequired,
    check: 'pid-values',
    rule: "`family_name`, `given_name`, `birthdate`, `place_of_birth` and `nationalities` equal `SUBJ-1`'s data, and `age_equal_or_over`, `age_in_years` and `age_birth_year`, where present, hold for `SUBJ-1`'s birth date at `nbf` (or `iat`)",
  },
  {
    number: 4,
    objective: 'Verify that `date_of_issuance` and `date_of_expiry` of the PID in SD-JWT VC format, if present, are consistent with `iat`/`nbf` and `exp`.',
    references: ['[ARF] Annex 2, PID_20'],
    relevancy: relevancy.specificRequired,
    check: 'pid-dates',
    rule: 'the credential is not valid before the day of `date_of_issuance` (`nbf`, or `iat`, not before its start) and not beyond the day of `date_of_expiry` (`exp` not after its end), within `T_skew`',
    comments: [
      'The policy checked is the one the PID Rulebook implies for the administrative dates: the technical validity period lies within the administrative one. A Provider that declares another policy is reviewed against it.',
    ],
  },
  {
    number: 5,
    objective: "Verify that a domestic extension's claims of the PID in SD-JWT VC format are documented in a published rulebook.",
    references: ['[ARF] Annex 2, PID_16'],
    relevancy: relevancy.specificOptional,
    check: 'pid-extension',
    rule: 'every claim outside the PID Rulebook belongs to a domestic `vct` whose published rulebook documents it; under `urn:eudi:pid:1` there is no such claim',
  },
  {
    number: 6,
    objective: 'Verify that `vct#integrity` of the PID in SD-JWT VC format, if present, is an integrity metadata string, and that the Type Metadata an https `vct` serves names that `vct` and matches it.',
    references: ['[SD-JWT VC draft-28] section 5.3', '[SD-JWT VC draft-28] section 5.3.1', '[SD-JWT VC draft-28] section 6'],
    relevancy: relevancy.genericOptional,
    check: 'type-metadata',
    rule: '`vct#integrity`, when present, is a string of one or more `sha256-`, `sha384-` or `sha512-` hash expressions; for an https `vct`, what a GET of that URL answers with HTTP 200 is a JSON object that names the same `vct` and matches `vct#integrity`; an https `vct` that does not serve the document, and a URN `vct`, for which SD-JWT VC defines no retrieval, are recorded',
    comments: [
      'SD-JWT VC section 5.3.1: "If the type is a URL using the HTTPS scheme, Type Metadata might be retrievable from that URL, and it is at the consumer\'s discretion whether to attempt to retrieve Type Metadata from the URL." The `/.well-known/vct` path of the first drafts is not part of the specification, and the suite does not request it.',
      'No sentence has the issuer publish Type Metadata at the `vct` URL, and sections 5.3.2 to 5.3.4 name a registry, a defined retrieval method and a local cache beside it: a URL that does not answer HTTP 200 is recorded, not failed. What it serves must be right. Section 5.3.1: "A successful response carries a JSON object as defined in Section 5.2 as its content, using the application/json media type." Section 5.3: "A Consumer retrieving Type Metadata MUST ensure that the vct value in the retrieved document is identical to the reference used to retrieve it", and "If the claim vct#integrity is present in the SD-JWT VC, its value MUST be an "integrity metadata" string as defined in Section 6." Section 6 has the Consumer verify the document against `vct#integrity`, with "the hash expressions with the strongest hash algorithm it supports".',
    ],
  },
  // Issuer catalogue section 8.7: the Type Metadata a Provider publishes for the type of its PID (candidate C17).
  {
    number: 7,
    objective:
      'Verify that the Type Metadata the PID Provider publishes for the type of the PID in SD-JWT VC format, and for every type it extends, is a document as SD-JWT VC defines it, served as `application/json`.',
    references: ['[SD-JWT VC draft-28] section 5.2', '[SD-JWT VC draft-28] section 5.3.1', '[SD-JWT VC draft-28] section 5.5', '[SD-JWT VC draft-28] section 5.6'],
    relevancy: relevancy.genericOptional,
    check: 'type-metadata-document',
    rule: 'every Type Metadata document retrieved is a JSON object with `vct`; `display`, where present, is an array of objects with `locale` and `name`, its `rendering` an object whose `simple` logo and background image have a `uri` and whose `svg_templates` is an array of objects with a `uri` (and `properties` where there is more than one), each `uri` an HTTPS URL or a `data:` URI; a `dir`, where a display object has one, is `ltr`, `rtl` or `auto`; `claims`, where present, is an array of objects with a `path` that is a non-empty array of strings, null values and non-negative integers, a boolean `mandatory`, an `sd` of `always`, `allowed` or `never`, a `display` array of objects with `locale` and `label`, and an `svg_id` of letters, digits and underscores that is unique in the document and stands in no object whose `path` has a null component; a document served at the URL of its type has the `application/json` content type, and another content type at a URL the ICS declares is recorded',
    comments: [TYPE_METADATA_APPLICABILITY, 'Unknown members are no failure: SD-JWT VC section 5.2, "A Type Metadata document MAY contain additional top level or subordinate properties."'],
  },
  {
    number: 8,
    objective:
      'Verify that the `extends` chain of the Type Metadata the PID Provider publishes for the PID in SD-JWT VC format ends without a cycle, that each document matches its `extends#integrity`, and that no extending type loosens `sd` or `mandatory` of a type it extends.',
    references: ['[SD-JWT VC draft-28] section 5.4', '[SD-JWT VC draft-28] section 5.6.5.1', '[SD-JWT VC draft-28] section 6', '[SD-JWT VC draft-28] section 7.4'],
    relevancy: relevancy.genericOptional,
    check: 'type-metadata-extends',
    rule: 'each `extends` is a URI; the Type Metadata an https `extends` serves names that type as its `vct` and matches `extends#integrity`, which, where present, is an integrity metadata string; no type occurs twice in the chain; an extending type changes neither an `sd` of `always` or `never` nor a `mandatory` of `true`; a type that extends no other passes, and an `extends` whose Type Metadata cannot be retrieved is recorded',
    comments: [
      TYPE_METADATA_APPLICABILITY,
      'SD-JWT VC section 7.4: "A type MUST NOT extend another type that extends (either directly or with steps in-between) the first type." Section 5.6.5.1: an extending type "MUST NOT change a claim that is marked as always or never in the extended type to a different value" and "MUST NOT change a claim that is mandatory in the extended type to false".',
      'The suite follows a chain of at most 16 types; a longer one fails as a chain that does not end. The specification names no limit.',
    ],
  },
  {
    number: 9,
    objective:
      'Verify that the PID in SD-JWT VC format follows the claim metadata of its published Type Metadata, including what it inherits: every `path` fits the credential, every mandatory claim is present, and every claim is selectively disclosable as `sd` says.',
    references: ['[SD-JWT VC draft-28] section 5.6', '[SD-JWT VC draft-28] section 5.6.1.2', '[SD-JWT VC draft-28] section 5.6.3', '[SD-JWT VC draft-28] section 5.6.4', '[SD-JWT VC draft-28] section 5.6.5', '[SD-JWT VC draft-28] section 5.7'],
    relevancy: relevancy.genericOptional,
    check: 'type-metadata-claims',
    rule: 'with every Disclosure applied, each `path` of the claim metadata of the type and of the types it extends is processed as section 5.6.1.2 says, without a component that selects a key of a value that is no object or an element of a value that is no array; for a claim with `mandatory` `true`, no object the path traverses lacks its key and no array its index (an empty array under a null component is no missing claim); every element a claim with `sd` `always` selects has a Disclosure of its own, and no element a claim with `sd` `never` selects has one',
    comments: [
      TYPE_METADATA_APPLICABILITY,
      'SD-JWT VC section 5.6.3: "if set to true, the claim MUST be included in the credential by the Issuer"; section 5.6.1.2: for a mandatory claim "every object traversed contains the respective key and every array traversed contains the respective index", and "A null component applied to an empty array selects nothing without violating this requirement"; section 5.6.4: `always`, "The Issuer MUST make the claim selectively disclosable", and `never`, "The Issuer MUST NOT make the claim selectively disclosable". `PP_WS_DM_PidSdJwt_002` and `PP_WS_SM_IssuerIntegrity_005` check the same properties against the PID Rulebook; this test case checks them against what the Provider itself publishes. Section 5.7 has a Holder or Verifier that processes Type Metadata reject such a credential: "If claim metadata processing or validation fails, the SD-JWT VC MUST be rejected."',
      'NOT APPLICABLE also where the published Type Metadata has no `claims`.',
    ],
  },
  {
    number: 10,
    objective:
      'Verify that every `uri#integrity` of a logo, background image or SVG template in the Type Metadata the PID Provider publishes for the PID in SD-JWT VC format matches the resource, and that the placeholders of its SVG templates name claims of the Type Metadata.',
    references: ['[SD-JWT VC draft-28] section 5.5.1', '[SD-JWT VC draft-28] section 5.5.1.2.2', '[SD-JWT VC draft-28] section 6'],
    relevancy: relevancy.genericOptional,
    check: 'type-metadata-rendering',
    rule: 'each `uri#integrity` of `rendering.simple.logo`, `rendering.simple.background_image` and of an entry of `rendering.svg_templates` is an integrity metadata string and matches what its `uri` serves (an https or data URL); every `{{svg_id}}` placeholder of an SVG template retrieved names an `svg_id` of the claim metadata and stands in text content, not in a tag or a comment; a resource that cannot be retrieved is recorded',
    comments: [
      TYPE_METADATA_APPLICABILITY,
      'SD-JWT VC section 6: "The value MUST be an "integrity metadata" string as defined in Section 3 of [W3C.SRI]", and the Consumer verifies the retrieved document against it, so a wallet does not show a logo or template whose value is wrong ("If verification fails ... the retrieved document MUST be rejected and MUST NOT be processed further"). Section 5.5.1.2.2: placeholders use "an identifier defined in the claim metadata" and "MUST only be used in the text content of the SVG template".',
      'NOT APPLICABLE also where the published Type Metadata names no logo, background image or SVG template.',
    ],
  },
];

const pidSdJwt = (rule: Rule) => (_format: FormatVariant, grant: GrantVariant) =>
  defineIssuerTestCase({
    id: `PP_WS_DM_PidSdJwt_${String(rule.number).padStart(3, '0')}`,
    variants: ['SD', grant],
    objective: rule.objective,
    references: rule.references,
    profile: pidProfile('SD', grant),
    relevancy: rule.relevancy,
    technology: technologyOf('SD'),
    preconditions: preconditions.base,
    steps: [
      {
        text: `The adapter creates a credential offer for \`SUBJ-1\` and the PID configuration in SD-JWT VC format; \`CW-1\` runs \`SCN-I\` in the ${GRANT_NAMES[grant]} without mutation.`,
        run: issuance('SD', grant),
        expect: conf([rule.check], rule.rule, 'SD'),
      },
    ],
    comments: [...(rule.comments ?? []), ...OUTPUT_COMMENTS],
  });

export const definitions = RULES.flatMap((rule) => expand(['SD'], pidSdJwt(rule)));
