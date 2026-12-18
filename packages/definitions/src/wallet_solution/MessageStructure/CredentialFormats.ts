// RP_WS_MS_CredentialFormats: the DCQL query of the Relying Party's request.
import { type DefaultQueryId, formats, type FormatWording, ics, item, pidQueryOf, preconditions, relevancy } from '@eudi-pcaf/core';
import { requestTestCase } from '../requests';

const credentialFormats = (testCase: Omit<Parameters<typeof requestTestCase>[0], 'layer' | 'area'>) =>
  requestTestCase({ layer: 'MS', area: 'CredentialFormats', ...testCase });

/** The rule of the `dcql` check for the credential queries of a request. */
const DCQL_RULE = (format: FormatWording) =>
  `\`dcql_query\` is a JSON object with a non-empty \`credentials\` array. Every credential query has an \`id\` (a non-empty string of alphanumeric, underscore or hyphen characters) that no other has, a \`meta\` object and the format \`${format.credentialFormat}\` with ${format.credentialFormat === 'mso_mdoc' ? '`meta.doctype_value`, a string' : '`meta.vct_values`, a non-empty array of non-empty strings'}. \`multiple\` and \`require_cryptographic_holder_binding\`, where present, are booleans; \`trusted_authorities\`, \`claims\` and each \`values\`, where present, are non-empty arrays; every \`trusted_authorities\` entry has a \`type\` and a non-empty \`values\` array of strings; every claims path pointer is a non-empty array of strings, nulls and non-negative integers${format.credentialFormat === 'mso_mdoc' ? ', of the form `[namespace, element]`' : ''}, and no two claims of a credential query have the same path; every \`values\` element is a string, an integer or a boolean.`;

/** Why the `dcql` check reads more than the Conformance Wallet needs to answer. */
const DCQL_SYNTAX =
  'A Wallet may refuse a DCQL query that breaks a rule of [OpenID4VP] section 6, or evaluate it in another way than the Relying Party intends: section 6.1 for example requires that `claims`, where present, is "A non-empty array" and that "Verifiers MUST NOT point to the same claim more than once in a single query". The Conformance Wallet answers such a query all the same in the other test cases, so this check is the place where it shows.';

const perFormat = (format: FormatWording) => [
  credentialFormats({
    number: 1,
    format,
    objective: `Verify that the DCQL query of the Relying Party's request for a credential in ${format.name} format is valid.`,
    references: ['[OpenID4VP] section 6, 6.1, 6.1.1, 6.3, 7, B.2.3, B.3.5', '[HAIP] section 5.3.1, 5.3.2'],
    checks: ['dcql'],
    rule: `${DCQL_RULE(format)}`,
    comments: [DCQL_SYNTAX],
  }),
  credentialFormats({
    number: 2,
    format,
    relevancy: relevancy.specificRequired,
    objective: `Verify that the Relying Party requests only attributes in ${format.name} format that its registration certificate lists.`,
    references: ['[ETSI TS 119 475]', '[ARF] Annex 2, RPRC_19, RPRC_21'],
    checks: ['registered-attributes'],
    rule: 'Every credential and claim the DCQL query requests is covered by a credential and claim the registration certificate in `verifier_info` lists.',
  }),
  credentialFormats({
    number: 3,
    format,
    relevancy: relevancy.genericOptional,
    profile: [ics.usesTrustedAuthorities],
    preconditions: [preconditions.trustedAuthoritiesOfPpA],
    query: pidQueryOf(format.credentialFormat, { trustedAuthorities: true }),
    objective: `Verify that the \`trusted_authorities\` of the Relying Party's request for a credential in ${format.name} format names anchors of the list that is the root of trust of the requested category.`,
    references: ['[OpenID4VP] section 6.1.1.1', '[HAIP] section 5'],
    checks: ['trusted-authorities'],
    rule: 'Every `trusted_authorities` entry is of type `aki` and names only key identifiers of PID/Issuance anchors of `TL-PID`.',
  }),
  credentialFormats({
    number: 4,
    format,
    relevancy: relevancy.specificOptional,
    objective: `Verify that the Relying Party requests a PID in ${format.name} format with cryptographic holder binding.`,
    references: ['[OpenID4VP] section 6.1', '[ARF] section 6.6.3.8', '[ARF] Annex 2, OIA_17'],
    checks: ['holder-binding'],
    rule: 'No credential query for a PID sets `require_cryptographic_holder_binding` to false.',
  }),
];

/** The query of a format: the plain ID for SD-JWT VC, `…_mdoc` for mdoc. */
const queryOfFormat = (base: string, format: FormatWording) => `${base}${format.credentialFormat === 'mso_mdoc' ? '_mdoc' : ''}` as DefaultQueryId;
const VARIANT = 'the variant of `default_query_pid` named in the preconditions';

/**
 * `RP_WS_MS_CredentialFormats_005` to `_007` (catalogue section 8.10): the syntax of the DCQL features that
 * `default_query_pid` does not use, on the queries of the Relying Party that use them.
 */
const dcqlFeatures = (format: FormatWording) => [
  credentialFormats({
    number: 5,
    format,
    profile: [ics.requestsEaa, ics.requestsPubEaa],
    query: queryOfFormat('default_query_pid_or_eaa', format),
    queryText: item('default_query_pid_or_eaa'),
    objective: `Verify that the \`credential_sets\` of the Relying Party's DCQL query for credentials in ${format.name} format are valid.`,
    references: ['[OpenID4VP] section 6, 6.2'],
    checks: ['dcql'],
    rule: '`credential_sets` is a non-empty array of objects; the `options` of each is a non-empty array of non-empty arrays that name only `id`s of credential queries of the same DCQL query; `required`, where present, is a boolean. The credential queries themselves follow the rule of `RP_WS_MS_CredentialFormats_001`.',
    comments: ['`default_query_pid_or_eaa` has a required credential set with the options `pid` and `eaa`, and an optional credential set with the option `pubeaa`.', DCQL_SYNTAX],
  }),
  credentialFormats({
    number: 6,
    format,
    relevancy: relevancy.genericOptional,
    profile: [ics.usesClaimSets],
    query: queryOfFormat('default_query_pid_claim_sets', format),
    queryText: VARIANT,
    preconditions: [
      `The Relying Party is configured with a variant of \`default_query_pid\` in ${format.name} format whose claims \`family_name\`, \`given_name\`, \`${format.credentialFormat === 'mso_mdoc' ? 'birth_date' : 'birthdate'}\` and \`${format.credentialFormat === 'mso_mdoc' ? 'nationality' : 'nationalities'}\` carry the \`id\`s \`fn\`, \`gn\`, \`bd\` and \`nat\`, with \`claim_sets\` \`[["fn", "gn", "bd", "nat"], ["fn", "gn", "bd"]]\`.`,
    ],
    objective: `Verify that the \`claim_sets\` and claim \`id\`s of the Relying Party's DCQL query for a credential in ${format.name} format are valid.`,
    references: ['[OpenID4VP] section 6.1, 6.3, 6.4.1'],
    checks: ['dcql'],
    rule: '`claim_sets` is a non-empty array of arrays that name only `id`s of claims of the same credential query; every claim of that credential query has an `id`, a non-empty string of alphanumeric, underscore or hyphen characters that no other claim of it has. The credential query itself follows the rule of `RP_WS_MS_CredentialFormats_001`.',
    comments: [DCQL_SYNTAX],
  }),
  credentialFormats({
    number: 7,
    format,
    relevancy: relevancy.genericOptional,
    profile: [ics.usesMultiple],
    query: queryOfFormat('default_query_pid_multiple', format),
    queryText: VARIANT,
    preconditions: [
      `The Relying Party is configured with a variant of \`default_query_pid\` in ${format.name} format that differs from it only in that its credential query sets \`multiple\` to \`true\`.`,
    ],
    objective: `Verify that the Relying Party's DCQL query for a credential in ${format.name} format that allows several presentations is valid.`,
    references: ['[OpenID4VP] section 6.1'],
    checks: ['dcql'],
    rule: '`multiple` is the boolean `true`, not a string or a number. The credential query itself follows the rule of `RP_WS_MS_CredentialFormats_001`.',
    comments: [DCQL_SYNTAX],
  }),
];

export const definitions = [...perFormat(formats.sdJwtVc), ...perFormat(formats.mdoc), ...dcqlFeatures(formats.sdJwtVc), ...dcqlFeatures(formats.mdoc)];
