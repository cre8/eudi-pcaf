// Issue 27: the objectives specific to Attestation Providers, numbered from 100 (issuer catalogue section 5.4):
// `AP_WS_MS_Metadata_100` to `_103`, `AP_WS_SM_KeyAttestation_100` to `_105_UF`, `AP_WS_SM_Revocation_100` to `_103` and
// `AP_WS_DM_Rulebook_100` to `_103`. One definition per test case and variant; every test case runs in the categories
// its `Var` column allows, `Q`, `PB` and `E` unless it names some. The attestation is FCAF `default_credential_A`; a
// configuration that is not device-bound is named in the ICS under `ICS-04.NDB.SD` (ICS-04, `P-NDB`), and the
// configuration whose embedded disclosure policy `AP_WS_SM_Revocation_102` changes under `ICS-19.EDP.SD` (ICS-19, `P-EDP`).
import {
  type AttestationCategory,
  ATTESTATION_CATEGORIES,
  CATEGORY_PROFILES,
  defineIssuerTestCase,
  type FormatVariant,
  issuanceProtocol,
  type IssuanceAction,
  type IssuerExpectation,
  type IssuerFaultId,
  type IssuerProfile,
  type IssuerStepDefinition,
  type IssuerTestCaseDefinition,
  issuerFaultInfo,
  issuerProfiles,
  type Relevancy,
  relevancy,
} from '@eudi-pcaf/core';
import { definitions as clientAttestation } from '../pid_provider/SecurityMechanisms/ClientAttestation';
import { conf } from '../pid_provider/MessageStructure/conf';
import { revokedWithin } from '../inspection';
import { FORMAT_NAMES, issuance, technologyOf } from '../wording';
import { apIdOf, CATEGORY_WORDING, reword } from './variants';

const CONTROL = 'AP_WS_IA_MainInteraction_001';
/** The configuration of the attestation that is not device-bound (ICS-04, `P-NDB`); SD-JWT VC, since an mdoc always is. */
export const NDB_CONFIGURATION = 'ICS-04.NDB.SD';
/**
 * The configuration `AP_WS_SM_Revocation_102` issues from and changes the embedded disclosure policy of (ICS-19,
 * `P-EDP`): one no other test case issues from, since EDP_11 revokes every attestation issued under the old policy.
 */
export const EDP_CONFIGURATION = 'ICS-19.EDP.SD';

/** Preconditions of every `AP_*` test case (catalogue sections 3.3 to 3.5, for an Attestation Provider). */
export const apPreconditions = [
  'The Provider is enrolled by the Test Registrar (issuer catalogue section 3.3) as the entity of its category: its credential signer under `QP-T` (a granted qualified EAA service on `TL-QEAA`), `PB-T` (on `TL-PUB`) or `EP-T` (under the rulebook anchor `CA-EP-T`), its status list signer under the revocation anchor of that entity, its access and registration certificates.',
  'The Provider is configured as `default_configuration_PP_1` (section 3.5) with FCAF `default_credential_A` as its attestation, and trusts `TL-WP` for Wallet Providers.',
  'Wallet Unit `CW-1` of `WP-A` (section 3.4): a valid WIA and a valid KA with `iso_18045_high`, neither revoked.',
  'The adapter can create an offer for `SUBJ-1` (ICS-17).',
];
const ufPreconditions = (control = CONTROL) => [...apPreconditions, `The positive control \`${control}\` passed in the same variant.`];

const ISS_TEXT = (format: FormatVariant) =>
  `The Provider issues the attestation (HTTP 200) in ${FORMAT_NAMES[format]} format. It passes format, \`issuer-trust\` to the entity of the Provider's category, \`issuer-signature\`, \`disclosures\`, \`validity\`, \`holder-binding\` (bound to a proof key the KA attests) and \`status-reference\`, and the Status List Token it references passes the status list checks.`;

const issAp = (format: FormatVariant): IssuerExpectation => ({ codes: ['ISS'], text: ISS_TEXT(format) });

/** `CONF` on an issuance step: `ISS`, and the named output checks of the reference validator. */
const confIssued = (format: FormatVariant, checks: string[], what: string): IssuerExpectation => ({
  codes: ['CONF'],
  checks,
  text: `${ISS_TEXT(format)} ${what}`,
});

const scnI = (format: FormatVariant, configuration = `the attestation configuration in ${FORMAT_NAMES[format]} format`) =>
  `The adapter creates a credential offer for \`SUBJ-1\` and ${configuration}, pre-authorized code. \`CW-1\` runs \`SCN-I\`: token request with WIA, PoP and DPoP proof, nonce request, credential request`;

interface Options {
  number: string;
  layer: 'MS_Metadata' | 'SM_KeyAttestation' | 'SM_Revocation' | 'DM_Rulebook';
  objective: (category: AttestationCategory) => string;
  references: string[];
  profile?: IssuerProfile[];
  format?: FormatVariant;
  categories?: readonly AttestationCategory[];
  relevancy?: Relevancy;
  technology?: string[];
  steps: (category: AttestationCategory) => IssuerStepDefinition[];
  comments?: string[];
  preconditions?: string[];
  /** The positive control of a `_UF` test case, where it is the positive test case of a feature and not the plain issuance. */
  control?: string;
}

/** One definition per category of an `AP_*` test case, in the format variant (and `PA`) when it names one. */
function apTestCase(options: Options): IssuerTestCaseDefinition[] {
  const id = `AP_WS_${options.layer}_${options.number}`;
  const uf = id.endsWith('_UF');
  return (options.categories ?? ATTESTATION_CATEGORIES).map((category) =>
    defineIssuerTestCase({
      id,
      variants: [...(options.format ? ([options.format, 'PA'] as const) : []), category],
      objective: options.objective(category),
      references: options.references,
      profile: [
        issuerProfiles[CATEGORY_PROFILES[category]],
        ...(options.format ? [issuerProfiles[`P-${options.format}`], issuerProfiles['P-PA']] : []),
        ...(options.profile ?? []).map((p) => issuerProfiles[p]),
      ],
      relevancy: options.relevancy ?? relevancy.specificRequired,
      technology: options.technology ?? (options.format ? technologyOf(options.format) : ['OpenID4VCI', 'HAIP']),
      preconditions: [...(uf ? ufPreconditions(options.control) : apPreconditions), ...(options.preconditions ?? [])],
      ...(uf ? { control: options.control ?? CONTROL } : {}),
      steps: options.steps(category),
      ...(options.comments ? { comments: options.comments } : {}),
    }),
  );
}

const provider = (category: AttestationCategory) => `the ${CATEGORY_WORDING[category].provider}`;

const SCN_M =
  'The Conformance Wallet runs `SCN-M`: it takes the Credential Issuer identifier from an offer the adapter creates, fetches the Credential Issuer metadata as JSON and with `Accept: application/jwt`, and the metadata of every Authorization Server it names.';
const metadataStep = (checks: Parameters<typeof conf>[0]): IssuerStepDefinition => ({ text: SCN_M, run: { kind: 'metadata' }, expect: conf(checks) });

// ------------------------------------------------------------------------------------------- AP_WS_MS_Metadata

const metadata = [
  ...apTestCase({
    number: '100',
    layer: 'MS_Metadata',
    objective: (c) => `Verify that a configuration of ${provider(c)} that is not device-bound states that it needs no KA: it declares no cryptographic binding and offers no proof type that requires one.`,
    references: ['[ARF] Annex 2, WUA_10a', '[OpenID4VCI] section 12.2.4'],
    profile: ['P-NDB'],
    steps: () => [
      metadataStep({
        'metadata-no-key-binding':
          'at least one configuration has no `cryptographic_binding_methods_supported`, and none of them lists `proof_types_supported` or `key_attestations_required`',
      }),
    ],
  }),
  ...apTestCase({
    number: '101',
    layer: 'MS_Metadata',
    objective: (c) => `Verify that every device-bound configuration of ${provider(c)} states the \`key_storage\` and \`user_authentication\` levels it requires of the KA.`,
    references: ['[ARF] Annex 2, ISSU_27d', '[OpenID4VCI] Appendix D and section 12.2.4'],
    profile: ['P-DB'],
    steps: () => [
      metadataStep({
        'metadata-key-attestation-levels':
          'every configuration with `cryptographic_binding_methods_supported` lists `proof_types_supported`, and each proof type carries `key_attestations_required` with a non-empty list of levels in `key_storage` and in `user_authentication`',
      }),
    ],
  }),
  ...apTestCase({
    number: '102',
    layer: 'MS_Metadata',
    objective: (c) => `Verify that the embedded disclosure policy of each configuration of ${provider(c)} is included by value in its metadata.`,
    references: ['[ARF] Annex 2, EDP_09', '[ETSI TS 119 472-3] clause 4.2.5.2 ISS-MDATA-EBD-4.2.5.2-03', issuanceProtocol.disclosurePolicy, '[CIR 2024/2979 amended] Article 10(1), Annex III'],
    profile: ['P-EDP'],
    relevancy: relevancy.specificOptional,
    steps: () => [
      metadataStep({
        'metadata-disclosure-policy':
          'the configurations with an embedded disclosure policy carry it by value, as an object in `disclosure_policy`, `policy` or `credential_metadata.policy`, and none only by reference (`policy_uri`)',
      }),
    ],
    comments: ['No profile names the metadata member of an embedded disclosure policy yet; the check accepts `disclosure_policy`, `policy` or `credential_metadata.policy` of the configuration until one does.'],
  }),
  ...apTestCase({
    number: '103',
    layer: 'MS_Metadata',
    objective: (c) => `Verify that every configuration of ${provider(c)} is in SD-JWT VC or mdoc format.`,
    references: ['[ARF] Annex 2, ARB_01', '[OpenID4VCI] Appendix A'],
    categories: ['Q', 'PB'],
    steps: () => [metadataStep({ 'metadata-attestation-formats': 'the `format` of every configuration in `credential_configurations_supported` is `dc+sd-jwt` or `mso_mdoc`' })],
  }),
];

// --------------------------------------------------------------------------------------- AP_WS_SM_KeyAttestation

const faultStep = (format: FormatVariant, fault: IssuerFaultId, expect: IssuerExpectation, action: Partial<IssuanceAction> = {}): IssuerStepDefinition => ({
  text: `${scnI(format)} with an \`openid4vci-proof+jwt\` that carries the KA, all valid except that ${issuerFaultInfo(fault).text}.`,
  run: issuance(format, 'PA', { ...action, faults: [fault] }),
  expect,
});

const invalidProof: IssuerExpectation = {
  codes: ['REJ:invalid_proof'],
  text: 'The Provider issues no credential for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.',
};

/** The CA faults of `PP_WS_SM_ClientAttestation_002_UF` to `_012_UF` (SD+PA), as `AP_WS_SM_KeyAttestation_103` reuses them. */
function clientAttestationStimuli(category: AttestationCategory): IssuerStepDefinition[] {
  const ids = Array.from({ length: 11 }, (_, i) => `PP_WS_SM_ClientAttestation_${String(i + 2).padStart(3, '0')}_UF`);
  return ids.flatMap((id) => {
    const definition = clientAttestation.find((d) => d.id === id && d.variants?.join('+') === 'SD+PA');
    if (!definition) throw new Error(`${id} [SD+PA] has no definition`);
    return definition.steps.map((step) => ({
      ...step,
      text: `${reword(step.text, CATEGORY_WORDING[category]).replace('the attestation configuration in SD-JWT VC format', 'the attestation configuration that is not device-bound (`ICS-04.NDB.SD`)')} (stimulus of \`${apIdOf(id)}\`)`,
      ...(step.run?.kind === 'issuance' ? { run: { ...step.run, configurations: [NDB_CONFIGURATION] } } : {}),
      expect: { ...step.expect, text: reword(step.expect.text, CATEGORY_WORDING[category]) },
    }));
  });
}

const ndbIssuance = (why: string, action: Partial<IssuanceAction> = {}): IssuerStepDefinition => ({
  text: `${scnI('SD', 'the attestation configuration that is not device-bound (`ICS-04.NDB.SD`)')} ${why}.`,
  run: issuance('SD', 'PA', { configurations: [NDB_CONFIGURATION], ...action }),
  expect: {
    codes: ['ISS'],
    text: 'The Provider issues the attestation (HTTP 200) in SD-JWT VC format, bound to no key (no `cnf`), as the configuration declares. It passes format, `issuer-trust` to the entity of its category, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (no binding) and `status-reference`, and the status list checks.',
  },
});

const LEVEL_FAULTS = ['ka.key-storage-moderate', 'ka.key-storage-basic', 'ka.user-authentication-moderate', 'ka.user-authentication-basic'] as const;

const keyAttestation = [
  ...apTestCase({
    number: '100',
    layer: 'SM_KeyAttestation',
    format: 'SD',
    objective: (c) => `Verify that ${provider(c)} binds a device-bound attestation to a key the KA of \`CW-1\` attests (as \`AP_WS_SM_KeyAttestation_001\`).`,
    references: ['[ARF] Annex 2, ISSU_27, ISSU_30, WUA_09a', '[OpenID4VCI] Appendix D and F.1'],
    profile: ['P-DB'],
    steps: () => [{ text: `${scnI('SD')} with an \`openid4vci-proof+jwt\` that carries the KA, all valid.`, run: issuance('SD', 'PA'), expect: { ...issAp('SD'), text: `${ISS_TEXT('SD')} \`cnf.jwk\` is the proof key, and the KA lists it in \`attested_keys\`.` } }],
  }),
  ...apTestCase({
    number: '101_UF',
    layer: 'SM_KeyAttestation',
    format: 'SD',
    objective: (c) => `Verify that ${provider(c)} rejects a KA whose \`key_storage\` or \`user_authentication\` is one level below what the configuration's metadata requires (\`key_attestations_required\`, declared in ICS-04).`,
    references: ['[ARF] Annex 2, ISSU_27d, WUA_05a', '[OpenID4VCI] Appendix D'],
    profile: ['P-DB'],
    steps: () => LEVEL_FAULTS.map((fault) => faultStep('SD', fault, invalidProof)),
    comments: [
      'A level the Provider accepts (ICS-04.key_storage, ICS-04.user_authentication) is not below what it requires: the step with that level is NOT APPLICABLE, and the steps with the levels below the lowest accepted one decide the verdict.',
    ],
  }),
  ...apTestCase({
    number: '102',
    layer: 'SM_KeyAttestation',
    format: 'SD',
    objective: (c) => `Verify that ${provider(c)} issues an attestation that is not device-bound with the WIA only, and that a KA sent anyway does not change the result.`,
    references: ['[ARF] Annex 2, WUA_10a, ISSU_30a', '[OpenID4VCI] section 8.2'],
    profile: ['P-NDB'],
    steps: () => [
      ndbIssuance('without key proof and without KA', { proof: 'never' }),
      ndbIssuance('with an `openid4vci-proof+jwt` that carries the KA anyway', { proof: 'always' }),
    ],
  }),
  ...apTestCase({
    number: '103',
    layer: 'SM_KeyAttestation',
    format: 'SD',
    objective: (c) => `Verify that ${provider(c)} still requires a valid, non-revoked WIA of a Wallet Provider on \`TL-WP\` for an attestation that is not device-bound: the stimuli of \`AP_WS_SM_ClientAttestation_002_UF\` to \`_012_UF\` are rejected.`,
    references: ['[ARF] Annex 2, ISSU_30a, WUA_25', '[Attestation-Based Client Auth draft-12] sections 7.1 and 7.2'],
    profile: ['P-NDB'],
    technology: ['OpenID4VCI', 'SD-JWT VC', 'Attestation-Based Client Authentication'],
    steps: (c) => [ndbIssuance('without key proof and without KA, all valid (the valid half of this test case)', { proof: 'never' }), ...clientAttestationStimuli(c)],
    comments: [
      'The stimuli of `AP_WS_SM_ClientAttestation_012_UF` (revoked WIA) run last, since they revoke the Wallet Instance of `CW-1` for the rest of the test case.',
      'The stimuli concern the WIA and its PoP at the token endpoint, before any credential request; where the Provider\'s metadata lists proof types for the configuration, the Conformance Wallet sends a key proof as the metadata asks.',
    ],
  }),
  ...apTestCase({
    number: '104_UF',
    layer: 'SM_KeyAttestation',
    format: 'SD',
    objective: (c) => `Verify that ${provider(c)} rejects a request for a device-bound attestation whose key proof carries no KA.`,
    references: ['[ARF] Annex 2, WUA_09a, WUA_11a, ISSU_30', '[OpenID4VCI] section 12.2.4, section 8.3.1.2 and Appendix F.1'],
    profile: ['P-DB'],
    // The positive test case of the same feature and category: a device-bound attestation bound to a key the KA attests.
    control: 'AP_WS_SM_KeyAttestation_100',
    steps: () => [
      {
        text: `${scnI('SD')} with an \`openid4vci-proof+jwt\`, all valid except that ${issuerFaultInfo('ka.missing').text}.`,
        run: issuance('SD', 'PA', { faults: ['ka.missing'] }),
        expect: invalidProof,
      },
    ],
    comments: [
      'The counterpart of `PP_WS_SM_KeyAttestation_002_UF`, which is PID only. An Attestation Provider binds a device-bound attestation to "one of the public keys attested in the KA" (WUA_09a) and verifies that KA (WUA_11a): without a KA there is no attested key to bind to. A requirement of the EUDI profile; OpenID4VCI 1.0 section 12.2.4 has the Provider state the requirement in `key_attestations_required` (`AP_WS_MS_Metadata_101`), and section 8.3.1.2 names `invalid_proof` for an invalid key proof.',
      'The key proof itself stays valid and is signed by the key it names in `jwk`: only the `key_attestation` header is absent. A configuration that is not device-bound needs no KA (`AP_WS_SM_KeyAttestation_102`).',
    ],
  }),
  ...apTestCase({
    number: '105_UF',
    layer: 'SM_KeyAttestation',
    format: 'SD',
    objective: (c) => `Verify that ${provider(c)} rejects a KA sent as the \`attestation\` proof type whose \`key_storage\` or \`user_authentication\` is one level below what the configuration's metadata requires (\`key_attestations_required\`, declared in ICS-04).`,
    references: ['[ARF] Annex 2, ISSU_27d, WUA_05a', '[OpenID4VCI] Appendix D and F.3'],
    profile: ['P-DB'],
    // The positive test case of the same feature and category: a valid KA accepted as the `attestation` proof type.
    control: 'AP_WS_SM_KeyAttestation_001',
    steps: () =>
      LEVEL_FAULTS.map((fault) => ({
        text: `${scnI('SD')} that carries the KA, with the \`c_nonce\` in its \`nonce\` claim, as the only proof of proof type \`attestation\` instead of a \`jwt\` proof, all valid except that ${issuerFaultInfo(fault).text}.`,
        run: issuance('SD', 'PA', { faults: [fault], proofType: 'attestation' }),
        expect: invalidProof,
      })),
    comments: [
      '`AP_WS_SM_KeyAttestation_101_UF` with the `attestation` proof type, the counterpart of the PID only `PP_WS_SM_KeyAttestation_024_UF`. The positive control `AP_WS_SM_KeyAttestation_001` shows in its second step that the Provider accepts a valid KA as that proof type; without it, a Provider that does not support the proof type would pass by rejecting it.',
      'A level the Provider accepts (ICS-04.key_storage, ICS-04.user_authentication) is not below what it requires: the step with that level is NOT APPLICABLE.',
    ],
  }),
];

// ------------------------------------------------------------------------------------------ AP_WS_SM_Revocation

const walletEvent = (text: string, run: Extract<IssuerStepDefinition['run'], { kind: 'wallet-event' }>): IssuerStepDefinition => ({
  text,
  run: run as IssuerStepDefinition['run'],
  expect: { codes: ['INFO'], text: 'What the Test Wallet Provider served, and when, is recorded.' },
});

const validIssuance = (format: FormatVariant, why = ''): IssuerStepDefinition => ({
  text: `${scnI(format)} with an \`openid4vci-proof+jwt\` that carries the KA, all valid${why}.`,
  run: issuance(format, 'PA'),
  expect: issAp(format),
});

const maintenanceConf = (format: FormatVariant, of: 'WIA' | 'KA'): IssuerExpectation =>
  confIssued(format, ['maintenance-period'], `Its \`exp\` is no later than the \`exp\` of the ${of === 'WIA' ? '`client_status`' : '`key_storage_status`'} claim of the ${of} it was issued for (\`maintenance-period\`).`);

const LONG_RUNNING = 'Long running: the steps that wait run after the other test cases, in parallel (issuer harness design section 6.3).';

const revocation = [
  ...(['SD', 'MD'] as const).flatMap((format) =>
    apTestCase({
      number: '100',
      layer: 'SM_Revocation',
      format,
      objective: (c) => `Verify that ${provider(c)} follows the revocation chaining policy it declares (ICS-07): when the Test Wallet Provider revokes the Wallet Instance of \`CW-1\`, the attestation in ${FORMAT_NAMES[format]} format issued to it is revoked within \`T_chain\` if the Provider chains, and stays valid if it does not.`,
      references: ['[ARF] Annex 2, WURevocation_19, VCR_07d', '[TS3] section 2.5'],
      profile: ['P-REV'],
      relevancy: relevancy.specificOptional,
      technology: [...technologyOf(format), 'Token Status List'],
      preconditions: ['The Provider declares in ICS-07 whether it chains revocation (WURevocation_19), and `T_chain` when it does.'],
      steps: () => [
        walletEvent(
          "The Test Wallet Provider serves `SL-WP-A` for this test case under a URL of its own, every entry valid, and the WIA of `CW-1` in the following steps refers to it with the unit's Wallet Instance entry.",
          { kind: 'wallet-event', event: 'status-list', walletUnit: 'CW-1', statusList: { id: 'SL-WP-A', faults: [], of: 'wia' } },
        ),
        validIssuance(format, ' (the WIA refers to the list of step 1)'),
        walletEvent(
          "The Test Wallet Provider revokes the Wallet Instance of `CW-1`: it serves a new version of the list of step 1, under the same URL, with the unit's Wallet Instance entry `0x01` (INVALID) and every other entry unchanged.",
          { kind: 'wallet-event', event: 'revoke-instance', walletUnit: 'CW-1' },
        ),
        {
          text: 'The harness polls the status list of the credential of step 2 anonymously every `min(T_chain / 20, 30 s)` until `T_chain` (ICS-07; for a Provider that does not chain, the `T_chain` of the suite\'s default, the declared value of the ICS) after the revocation of the Wallet Instance, keeping every version.',
          run: { kind: 'observe-status', ofSteps: [2], t: 'T_chain' },
          expect: {
            codes: ['POLICY'],
            policy: 'ICS-07',
            text: 'The outcome follows ICS-07: a Provider that chains shows the entry as `0x01` (INVALID) no later than `T_chain` after the revocation, and in every later version polled (`REVOKED(T_chain)`); one that does not chain shows it as `0x00` (VALID) in every version polled (`UNCHANGED`).',
          },
        },
      ],
      comments: [LONG_RUNNING, 'The catalogue names `P-CHAIN` in the `Var` column, but the objective covers both answers of ICS-07 (`POLICY`), so the test case applies to every Attestation Provider.'],
    }),
  ),
  ...apTestCase({
    number: '101',
    layer: 'SM_Revocation',
    format: 'SD',
    objective: (c) => `Verify that ${provider(c)}, which chains revocation, issues the attestation with an expiry no later than the end of the revocation maintenance period of the WIA and of the KA, when that period ends in 31 days.`,
    references: ['[ARF] Annex 2, ISSU_12d', '[TS3] section 2.4.1', '[TS3] section 2.4.2'],
    profile: ['P-CHAIN'],
    steps: () => [faultStep('SD', 'wia.maintenance-31-days', maintenanceConf('SD', 'WIA')), faultStep('SD', 'ka.maintenance-31-days', maintenanceConf('SD', 'KA'))],
    comments: ['Each step shortens the maintenance period of one attestation; the other keeps its period of more than a year, so only the shortened one bounds the expiry.', 'The stimulus is 31 days, the remaining period TS3 section 2.4.2 guarantees a Wallet Unit can always present; it was 30 days before the spec review of 2026-11-20 (as PP_WS_SM_ClientAttestation_015 and PP_WS_SM_KeyAttestation_011).'],
  }),
  ...apTestCase({
    number: '102',
    layer: 'SM_Revocation',
    format: 'SD',
    objective: (c) => `Verify that ${provider(c)} revokes the attestations issued under an embedded disclosure policy within \`T_rev\` when that policy changes.`,
    references: ['[ARF] Annex 2, EDP_11', '[TokenStatusList] section 7.1'],
    profile: ['P-EDP', 'P-REV'],
    technology: [...technologyOf('SD'), 'Token Status List'],
    steps: () => [
      {
        text: `${scnI('SD', 'the attestation configuration with an embedded disclosure policy that only this test case issues from (`ICS-19.EDP.SD`)')} with an \`openid4vci-proof+jwt\` that carries the KA, all valid.`,
        run: issuance('SD', 'PA', { configurations: [EDP_CONFIGURATION] }),
        expect: issAp('SD'),
      },
      {
        text: 'The adapter changes the embedded disclosure policy of the configuration of step 1 (`changeDisclosurePolicy`) and reports when the Provider has done so (`OBS-ADM`).',
        run: { kind: 'issuer-event', event: 'change-disclosure-policy', ofStep: 1 },
        expect: { codes: ['INFO'], text: 'The time the adapter reports is recorded; the window of the next step counts from it.' },
      },
      revokedWithin([1], 'T_rev', 'the reported change of the policy'),
    ],
    comments: [
      LONG_RUNNING,
      'The configuration of `ICS-19.EDP.SD` is one no other test case issues from: a Provider that meets EDP_11 revokes every attestation issued under the old policy, which would revoke the attestations of test cases running at the same time.',
    ],
  }),
  ...(['SD', 'MD'] as const).flatMap((format) =>
    apTestCase({
      number: '103',
      layer: 'SM_Revocation',
      format,
      categories: ['E'],
      objective: () => `Verify that the non-qualified EAA Provider follows the revocation method the rulebook of \`default_credential_A\` prescribes for the attestation in ${FORMAT_NAMES[format]} format: a Token Status List reference, or a validity period of at most 24 hours.`,
      references: ['[ARF] Annex 2, VCR_01, VCR_02', '[TokenStatusList] section 6'],
      technology: [...technologyOf(format), 'Token Status List'],
      steps: () => [{ ...validIssuance(format), expect: confIssued(format, ['revocation-method'], 'It references a Token Status List, or its validity period is at most 24 hours (`revocation-method`).') }],
      comments: ['The suite reads the rulebook of `default_credential_A` (FCAF defaults) as prescribing the methods of VCR_01: a Token Status List for an attestation valid for more than 24 hours.'],
    }),
  ),
];

// -------------------------------------------------------------------------------------------- AP_WS_DM_Rulebook

/** The Type Metadata objectives of an attestation (issuer catalogue section 8.7): one named check each. */
const TYPE_METADATA_OBJECTIVES: {
  number: string;
  pid: string;
  check: 'type-metadata-document' | 'type-metadata-extends' | 'type-metadata-claims' | 'type-metadata-rendering';
  objective: (attestation: string, provider: string) => string;
  references: string[];
  rule: string;
  comments: string[];
}[] = [
  {
    number: '104',
    pid: 'PP_WS_DM_PidSdJwt_007',
    check: 'type-metadata-document',
    objective: (attestation, provider) => `Verify that the Type Metadata ${provider} publishes for the type of the ${attestation} in SD-JWT VC format, and for every type it extends, is a document as SD-JWT VC defines it, served as \`application/json\`.`,
    references: ['[SD-JWT VC draft-28] section 5.2', '[SD-JWT VC draft-28] section 5.3.1', '[SD-JWT VC draft-28] section 5.5', '[SD-JWT VC draft-28] section 5.6'],
    rule: 'Every Type Metadata document retrieved is a JSON object with `vct`; `display`, where present, is an array of objects with `locale` and `name`, its `rendering` an object whose `simple` logo and background image have a `uri` and whose `svg_templates` is an array of objects with a `uri` (and `properties` where there is more than one), each `uri` an HTTPS URL or a `data:` URI; a `dir`, where a display object has one, is `ltr`, `rtl` or `auto`; `claims`, where present, is an array of objects with a `path` that is a non-empty array of strings, null values and non-negative integers, a boolean `mandatory`, an `sd` of `always`, `allowed` or `never`, a `display` array of objects with `locale` and `label`, and an `svg_id` of letters, digits and underscores that is unique in the document and stands in no object whose `path` has a null component; a document served at the URL of its type has the `application/json` content type, and another content type at a URL the ICS declares is recorded',
    comments: ['Unknown members are no failure: SD-JWT VC section 5.2, "A Type Metadata document MAY contain additional top level or subordinate properties."'],
  },
  {
    number: '105',
    pid: 'PP_WS_DM_PidSdJwt_008',
    check: 'type-metadata-extends',
    objective: (attestation, provider) =>
      `Verify that the \`extends\` chain of the Type Metadata ${provider} publishes for the ${attestation} in SD-JWT VC format ends without a cycle, that each document matches its \`extends#integrity\`, and that no extending type loosens \`sd\` or \`mandatory\` of a type it extends.`,
    references: ['[SD-JWT VC draft-28] section 5.4', '[SD-JWT VC draft-28] section 5.6.5.1', '[SD-JWT VC draft-28] section 6', '[SD-JWT VC draft-28] section 7.4'],
    rule: 'Each `extends` is a URI; the Type Metadata an https `extends` serves names that type as its `vct` and matches `extends#integrity`, which, where present, is an integrity metadata string; no type occurs twice in the chain; an extending type changes neither an `sd` of `always` or `never` nor a `mandatory` of `true`; a type that extends no other passes, and an `extends` whose Type Metadata cannot be retrieved is recorded',
    comments: [
      'SD-JWT VC section 7.4: "A type MUST NOT extend another type that extends (either directly or with steps in-between) the first type." Section 5.6.5.1: an extending type "MUST NOT change a claim that is marked as always or never in the extended type to a different value" and "MUST NOT change a claim that is mandatory in the extended type to false".',
      'The suite follows a chain of at most 16 types; a longer one fails as a chain that does not end. The specification names no limit.',
    ],
  },
  {
    number: '106',
    pid: 'PP_WS_DM_PidSdJwt_009',
    check: 'type-metadata-claims',
    objective: (attestation) =>
      `Verify that the ${attestation} in SD-JWT VC format follows the claim metadata of its published Type Metadata, including what it inherits: every \`path\` fits the credential, every mandatory claim is present, and every claim is selectively disclosable as \`sd\` says.`,
    references: ['[SD-JWT VC draft-28] section 5.6', '[SD-JWT VC draft-28] section 5.6.1.2', '[SD-JWT VC draft-28] section 5.6.3', '[SD-JWT VC draft-28] section 5.6.4', '[SD-JWT VC draft-28] section 5.6.5', '[SD-JWT VC draft-28] section 5.7'],
    rule: 'With every Disclosure applied, each `path` of the claim metadata of the type and of the types it extends is processed as section 5.6.1.2 says, without a component that selects a key of a value that is no object or an element of a value that is no array; for a claim with `mandatory` `true`, no object the path traverses lacks its key and no array its index (an empty array under a null component is no missing claim); every element a claim with `sd` `always` selects has a Disclosure of its own, and no element a claim with `sd` `never` selects has one',
    comments: [
      'SD-JWT VC section 5.6.3: "if set to true, the claim MUST be included in the credential by the Issuer"; section 5.6.1.2: for a mandatory claim "every object traversed contains the respective key and every array traversed contains the respective index", and "A null component applied to an empty array selects nothing without violating this requirement"; section 5.6.4: `always`, "The Issuer MUST make the claim selectively disclosable", and `never`, "The Issuer MUST NOT make the claim selectively disclosable". `AP_WS_DM_Rulebook_100` and `_101` check the same properties against the rulebook; this test case checks them against what the Provider itself publishes. Section 5.7 has a Holder or Verifier that processes Type Metadata reject such a credential: "If claim metadata processing or validation fails, the SD-JWT VC MUST be rejected."',
      'NOT APPLICABLE also where the published Type Metadata has no `claims`.',
    ],
  },
  {
    number: '107',
    pid: 'PP_WS_DM_PidSdJwt_010',
    check: 'type-metadata-rendering',
    objective: (attestation, provider) =>
      `Verify that every \`uri#integrity\` of a logo, background image or SVG template in the Type Metadata ${provider} publishes for the ${attestation} in SD-JWT VC format matches the resource, and that the placeholders of its SVG templates name claims of the Type Metadata.`,
    references: ['[SD-JWT VC draft-28] section 5.5.1', '[SD-JWT VC draft-28] section 5.5.1.2.2', '[SD-JWT VC draft-28] section 6'],
    rule: 'Each `uri#integrity` of `rendering.simple.logo`, `rendering.simple.background_image` and of an entry of `rendering.svg_templates` is an integrity metadata string and matches what its `uri` serves (an https or data URL); every `{{svg_id}}` placeholder of an SVG template retrieved names an `svg_id` of the claim metadata and stands in text content, not in a tag or a comment; a resource that cannot be retrieved is recorded',
    comments: [
      'SD-JWT VC section 6: "The value MUST be an "integrity metadata" string as defined in Section 3 of [W3C.SRI]", and the Consumer verifies the retrieved document against it, so a wallet does not show a logo or template whose value is wrong ("If verification fails ... the retrieved document MUST be rejected and MUST NOT be processed further"). Section 5.5.1.2.2: placeholders use "an identifier defined in the claim metadata" and "MUST only be used in the text content of the SVG template".',
      'NOT APPLICABLE also where the published Type Metadata names no logo, background image or SVG template.',
    ],
  },
];

const rulebook = [
  ...(['SD', 'MD'] as const).flatMap((format) =>
    apTestCase({
      number: '100',
      layer: 'DM_Rulebook',
      format,
      objective: (c) => `Verify that the ${CATEGORY_WORDING[c].attestation} in ${FORMAT_NAMES[format]} format conforms to its rulebook, FCAF \`default_credential_A\`: type identifier, mandatory attributes and their encodings, and the values of \`SUBJ-1\`.`,
      references: ['[ARF] Annex 2, ISSU_25', '[Issuer catalogue] section 5.4, FCAF `default_credential_A`'],
      steps: () => [
        {
          ...validIssuance(format),
          expect: confIssued(
            format,
            ['attestation-type', 'attestation-attributes', 'attestation-values'],
            `${format === 'SD' ? '`vct` is `urn:rp-conformance:credential_a:1`' : 'docType and namespace are `test.rp-conformance.credential_a.1`, no element outside it'} (\`attestation-type\`); \`attribute_A\` is a positive number, \`attribute_B\` a non-empty Latin-1 string of at most 64 characters, \`attribute_C\` a valid date in the past${format === 'MD' ? ' as `full-date`' : ''} (\`attestation-attributes\`); every attribute has the value of \`SUBJ-1\` (\`attestation-values\`).`,
          ),
        },
      ],
    }),
  ),
  ...apTestCase({
    number: '101',
    layer: 'DM_Rulebook',
    format: 'SD',
    objective: (c) => `Verify that the selective disclosure of the ${CATEGORY_WORDING[c].attestation} in SD-JWT VC format follows the rulebook of \`default_credential_A\`: each attribute can be disclosed on its own, and no claim SD-JWT VC forbids is selectively disclosable.`,
    references: ['[ARF] Annex 2, ARB_30', '[SD-JWT VC draft-28] section 2.2.2.3'],
    steps: () => [
      {
        ...validIssuance('SD'),
        expect: confIssued('SD', ['attestation-disclosure'], '`attribute_A`, `attribute_B` and `attribute_C` are each in a disclosure of their own, none in the clear, and `iss`, `nbf`, `exp`, `cnf`, `vct`, `vct#integrity`, `aka_vcts` and `status` are not selectively disclosable (`attestation-disclosure`).'),
      },
    ],
    comments: [
      'The FCAF defaults name no disclosure rule per attribute; the suite reads the rulebook as allowing each attribute to be disclosed on its own (MAY), which the Provider meets by making each one selectively disclosable.',
      '`iat` and `sub` may be selectively disclosable: SD-JWT VC section 2.2.2.3 lists them among the claims that "MAY be included in Disclosures, i.e., can be selectively disclosed". The same section names the claims that "MUST NOT be included in Disclosures and therefore MUST NOT be selectively disclosed", "including any of their subclaims"; `aka_vcts` is among them since draft 18. The FCAF test cases of the same rule cite it as section 3.2.2.2, its number in draft 13.',
    ],
  }),
  ...(['SD', 'MD'] as const).flatMap((format) =>
    apTestCase({
      number: '102',
      layer: 'DM_Rulebook',
      format,
      categories: ['Q'],
      objective: () => `Verify that the QEAA in ${FORMAT_NAMES[format]} format is signed under a granted qualified EAA service (\`EAA/Q\`) in the Trusted List reached via the LOTL (\`TL-QEAA\`).`,
      references: ['[ARF] Annex 2, ISSU_08, ISSU_70, OIA_13', '[ETSI TS 119 612] section 5.5'],
      steps: () => [
        {
          ...validIssuance(format),
          expect: confIssued(format, ['qualified-service'], 'The signing certificate chains to the anchor of a service of type `http://uri.etsi.org/TrstSvc/Svctype/EAA/Q` with status granted, of `QP-T` in `TL-QEAA`, which the LOTL points to (`qualified-service`).'),
        },
      ],
      comments: ['The qualified electronic seal itself (a QSCD-held key, ETSI EN 319 412-3) is a property of the signing key the test book covers (`PP_TB_002`); the protocol shows the qualified service the signer chains to.'],
    }),
  ),
  ...apTestCase({
    number: '103',
    layer: 'DM_Rulebook',
    format: 'SD',
    objective: (c) => `Verify that the type of the ${CATEGORY_WORDING[c].attestation} in SD-JWT VC format is published consistently: \`vct#integrity\`, if present, is an integrity metadata string, and the Type Metadata an https \`vct\` serves names the same \`vct\` and matches \`vct#integrity\`.`,
    references: ['[SD-JWT VC draft-28] section 5.3', '[SD-JWT VC draft-28] section 5.3.1', '[SD-JWT VC draft-28] section 6'],
    relevancy: relevancy.genericOptional,
    steps: () => [
      {
        ...validIssuance('SD'),
        expect: confIssued(
          'SD',
          ['type-metadata'],
          '`vct#integrity`, if the attestation carries it, is a string of one or more `sha256-`, `sha384-` or `sha512-` hash expressions. For an https `vct`, what a GET of that URL answers with HTTP 200 is a JSON object whose `vct` is the one of the attestation and whose bytes match `vct#integrity`. An https `vct` that does not serve the document (section 5.3.1 says only that Type Metadata "might be retrievable" from it), and a `vct` that is no https URL, for which the specification defines no retrieval, are recorded (`type-metadata`).',
        ),
      },
    ],
    comments: [
      'The counterpart of `PP_WS_DM_PidSdJwt_006` for an Attestation Provider. `vct` of `default_credential_A` is the URN `urn:rp-conformance:credential_a:1`, so against the suite\'s own attestation the check is of the form of `vct#integrity` only; the retrieval applies to a Provider whose type is an https URL.',
    ],
  }),
  // Issuer catalogue section 8.7: the Type Metadata an Attestation Provider publishes for the type of its attestation
  // (candidate C17), the counterparts of `PP_WS_DM_PidSdJwt_007` to `_010`.
  ...TYPE_METADATA_OBJECTIVES.flatMap((objective) =>
    apTestCase({
      number: objective.number,
      layer: 'DM_Rulebook',
      format: 'SD',
      objective: (c) => objective.objective(CATEGORY_WORDING[c].attestation, provider(c)),
      references: objective.references,
      relevancy: relevancy.genericOptional,
      steps: () => [{ ...validIssuance('SD'), expect: confIssued('SD', [objective.check], `${objective.rule} (\`${objective.check}\`).`) }],
      comments: [
        `The counterpart of \`${objective.pid}\` for an Attestation Provider.`,
        'NOT APPLICABLE where the Provider publishes no Type Metadata for the type: a `vct` that is no https URL without a URL declared in the ICS (`ICS-02.type_metadata.SD`), or an https `vct` that does not answer HTTP 200. SD-JWT VC section 5.3.1 says only that Type Metadata "might be retrievable" from an https `vct`, so a type without it there is no failure. `vct` of `default_credential_A` is the URN `urn:rp-conformance:credential_a:1`, so the test case applies to a Provider that declares where it publishes the Type Metadata of that type, or whose type is an https URL.',
        ...objective.comments,
      ],
    }),
  ),
];

export const definitions: IssuerTestCaseDefinition[] = [...metadata, ...keyAttestation, ...revocation, ...rulebook];
