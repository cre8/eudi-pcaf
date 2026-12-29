// RP_AP: the Relying Party towards Attestation Providers (catalogue section 2.1): "Same objectives as `RP_PP` for QEAA,
// PuB-EAA and non-qualified EAA. Defined once in `RP_PP`; every `RP_PP_*` objective applies to `RP_AP` with the same
// number and the category variant `Q`, `PB` or `E`." The `RP_AP` definitions are derived from the `RP_PP` ones, which
// stay the source: the same steps, faults and expected results, with `default_credential_A` issued by the entity of the
// category (`QP-A`, `PB-A`, `EP-A`) and presented for the category's default query. What changes with the category is
// the root of trust of the status list (catalogue section 3.2, decision 3) and what `NOSTAT` means (decision 2: the
// policy the Relying Party declares in RP.R.2 instead of a rejection).
import {
  attestation,
  ATTESTATION_VARIANT_CATEGORY,
  type AttestationVariant,
  attestationTestCaseId,
  type CredentialCategory,
  type CredentialSpec,
  defineTestCase,
  type Expectation,
  formats,
  ics,
  type IcsCondition,
  item,
  queryOf,
  rej,
  type StepAction,
  type StepDefinition,
  type TestCaseDefinition,
} from '@eudi-pcaf/core';

interface CategoryWording {
  category: Exclude<CredentialCategory, 'pid'>;
  /** The kind of attestation, as a text names it. */
  name: string;
  article: 'a' | 'an';
  credential: string;
  query: string;
  /** The entity of `default_trust_configuration_rp` that issues the category's default credential. */
  entity: string;
  /** The anchor the entity's status lists are signed under (catalogue section 3.2). */
  anchor: string;
  profile: IcsCondition;
  /** The positive control of the category: `RP_WS_IA_MainInteraction_002` to `_004`. */
  controlNumber: number;
  /** The ARF requirement on the notification of the entity's anchors, if the category has one. */
  notification?: string;
  /** The specification of the list the entity is on, if the category has one. */
  list?: string;
}

const CATEGORIES: Record<AttestationVariant, CategoryWording> = {
  Q: {
    category: 'qeaa',
    name: 'QEAA',
    article: 'a',
    credential: item('default_credential_qeaa'),
    query: item('default_query_qeaa'),
    entity: '`QP-A`',
    anchor: 'the anchor of the granted qualified EAA service of `QP-A` in `TL-QEAA`',
    profile: ics.requestsQeaa,
    controlNumber: 2,
    list: '[ETSI TS 119 612]',
  },
  PB: {
    category: 'pub-eaa',
    name: 'PuB-EAA',
    article: 'a',
    credential: item('default_credential_pubeaa'),
    query: item('default_query_pubeaa'),
    entity: '`PB-A`',
    anchor: 'the PubEAA/Revocation anchor of `PB-A` in `TL-PUB`',
    profile: ics.requestsPubEaa,
    controlNumber: 3,
    notification: 'PuBPNot_06',
    list: '[ETSI TS 119 602]',
  },
  E: {
    category: 'eaa',
    name: 'non-qualified EAA',
    article: 'a',
    credential: item('default_credential_eaa'),
    query: item('default_query_eaa'),
    entity: '`EP-A`',
    anchor: 'the anchor `CA-EP-A` that the rulebook of `default_credential_eaa` defines',
    profile: ics.requestsEaa,
    controlNumber: 4,
  },
};

export const ATTESTATION_VARIANTS = Object.keys(CATEGORIES) as AttestationVariant[];

/**
 * `RP_PP` objectives without an `RP_AP` counterpart. `_011_UF` (and `_044_UF` for the identifier list) presents a status list signed under `PP-A`'s issuance
 * anchor, which `TL-PID` does not publish under its PID/Revocation service; no attestation category separates the two
 * anchors (`TL-QEAA` and the rulebook have one anchor per entity, and `PB-A` lists the same anchor under its
 * PubEAA/Issuance and PubEAA/Revocation services), so the stimulus has no wrong anchor to use.
 */
export const NOT_APPLICABLE = new Set([
  'RP_PP_SM_Revocation_011a_UF',
  'RP_PP_SM_Revocation_011b_UF',
  'RP_PP_SM_Revocation_044_UF',
  // `_050` to `_052_UF` (catalogue section 8.11) present a Status List Token of `PP-I`, whose signer an intermediate CA
  // issues; no entity of the attestation categories has an intermediate CA.
  'RP_PP_SM_Revocation_050a',
  'RP_PP_SM_Revocation_050b',
  'RP_PP_SM_Revocation_051a_UF',
  'RP_PP_SM_Revocation_051b_UF',
  'RP_PP_SM_Revocation_052a_UF',
  'RP_PP_SM_Revocation_052b_UF',
  // `_055` and `_056_UF`: the same for the identifier list of an mdoc of `PP-I`.
  'RP_PP_SM_Revocation_055',
  'RP_PP_SM_Revocation_056_UF',
]);

const PID_CONTROL = /`RP_WS_IA_MainInteraction_001([ab])`/g;
/** An `RP_PP` test case a text names (the control `RP_PP_SM_Revocation_032`, and `_030_UF` it gates): its counterpart is that of the category. */
const PP_CONTROL = /`(RP_PP_[A-Z]{2}_[A-Za-z]+_\d{3}[a-z]?(?:_UF)?)`/g;
const controlOf = (w: CategoryWording, letter: string) => `RP_WS_IA_MainInteraction_00${w.controlNumber}${letter}`;
const variantOf = (w: CategoryWording) => ATTESTATION_VARIANTS.find((v) => CATEGORIES[v] === w) as AttestationVariant;

const REJECTION =
  'its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx';
const STATUS_UNKNOWN = 'or it accepts the presentation and its verification result flags the revocation status as unknown (`status-unknown`)';
const REJ_TEXT = rej().text;
/** `NOSTAT` for an attestation (decision 2): the policy the Relying Party declares in RP.R.2. */
const NOSTAT_TEXT = `The Relying Party makes no positive status statement and handles the presentation as it declares in its ICS (RP.R.2): either it rejects the presentation (${REJECTION}), ${STATUS_UNKNOWN}.`;
/** The refusal of the freshness policy test case (`_014`), worded for an attestation. */
const POLICY_REFUSAL = `it makes no positive status statement: ${REJECTION}`;
const POLICY_REFUSAL_ATTESTATION = `it makes no positive status statement and handles the presentation as it declares in RP.R.2: it rejects it (${REJECTION}), ${STATUS_UNKNOWN}`;

/** Rewords a text of an `RP_PP` test case for the category. */
export function reword(text: string, w: CategoryWording): string {
  return text
    .replaceAll('`default_credential_pid`', w.credential)
    .replaceAll('`default_query_pid`', w.query)
    .replaceAll('a PID whose status', `${w.article} ${w.name} whose status`)
    .replaceAll('the revocation anchor of `PP-A`', w.anchor)
    .replace(PID_CONTROL, (_m, letter: string) => `\`${controlOf(w, letter)}\``)
    .replace(PP_CONTROL, (_m, id: string) => `\`${attestationTestCaseId(id, variantOf(w))}\``);
}

const rewordReference = (reference: string, w: CategoryWording): string | undefined => {
  if (reference === '[ETSI TS 119 602]') return w.list;
  return reference.replace('PPNot_05, ', w.notification ? `${w.notification}, ` : '');
};

const rewordExpectation = (expect: Expectation, w: CategoryWording): Expectation => {
  let text = expect.text;
  if (expect.codes.includes('NOSTAT')) text = text.replace(REJ_TEXT, NOSTAT_TEXT);
  if (expect.policy?.item === 'RP.R.7' || expect.policy?.item === 'RP.R.8') text = text.replace(POLICY_REFUSAL, POLICY_REFUSAL_ATTESTATION);
  return { ...expect, text: reword(text, w) };
};

/** The attestation of the category in place of a PID: the same format, faults and (for `PP-A`) the category's issuer. */
const credentialOf = (credential: CredentialSpec, w: CategoryWording): CredentialSpec => {
  if (credential.defaultCredential !== 'default_credential_pid') throw new Error(`${credential.defaultCredential} has no attestation counterpart`);
  if (credential.issuer !== 'PP-A') throw new Error(`a PID issued by ${credential.issuer} has no attestation counterpart`);
  return attestation.of(w.category, credential.format, { faults: credential.faults });
};

const actionOf = (action: StepAction, w: CategoryWording): StepAction => {
  if (action.kind !== 'presentation') throw new Error(`an RP_PP step ${action.kind} has no attestation counterpart`);
  if (action.alongside?.length) throw new Error('a combined presentation has no attestation counterpart');
  const credential = credentialOf(action.credential, w);
  const signer = action.statusList?.signer;
  if (signer && signer.entity !== 'PP-A') throw new Error(`a status list signed by ${signer.entity} has no attestation counterpart`);
  return {
    ...action,
    query: queryOf(w.category, credential.format),
    credential,
    ...(action.statusList && signer ? { statusList: { ...action.statusList, signer: { ...signer, entity: credential.issuer } } } : {}),
  };
};

const stepOf = (step: StepDefinition, w: CategoryWording): StepDefinition => ({
  ...step,
  text: reword(step.text, w),
  ...(step.run ? { run: actionOf(step.run, w) } : {}),
  expect: rewordExpectation(step.expect, w),
});

/**
 * `_010`: the `RP_PP` test case presents a PID of `PP-A`, whose revocation anchor is separate, and one of `PP-B`, whose
 * status list is signed with the credential's own key. The entity of every attestation category signs its status lists
 * under its issuance anchor, so both steps present the category's credential: a status list signed by the status list
 * signer under that anchor, and one signed with the key and certificate of the credential.
 */
function signerUnderAnchor(definition: TestCaseDefinition, w: CategoryWording): Partial<TestCaseDefinition> | undefined {
  if (!/^RP_PP_SM_Revocation_010[ab]$/.test(definition.id)) return undefined;
  const [first, second] = definition.steps;
  if (!first?.run || first.run.kind !== 'presentation' || !second?.run || second.run.kind !== 'presentation') throw new Error(`${definition.id}: unexpected steps`);
  const ownKey = actionOf({ ...second.run, credential: { ...second.run.credential, issuer: 'PP-A' }, statusList: second.run.statusList && { ...second.run.statusList, signer: { entity: 'PP-A', key: 'issuance' } } }, w);
  const presents = `Perform a presentation for ${w.query} in which the Conformance Wallet presents ${w.credential} in a valid Authorization Response, while the Test Status Provider serves a valid Status List Token for it that holds the value 0x00 at the credential's index and is signed`;
  return {
    steps: [
      { ...stepOf(first, w), text: `${presents} by a certificate under ${w.anchor}.` },
      { text: `${presents} with the same key and certificate as that credential.`, run: ownKey, expect: rewordExpectation(second.expect, w) },
    ],
    comments: [
      `${w.entity} signs its credentials and its status lists under the same anchor, so in the second step the credential's own certificate is under ${w.anchor} ([Token Status List] section 11.3).`,
      ...(definition.comments ?? []).filter((c) => !c.includes('`PP-B`')),
    ],
  };
}

/**
 * `_031`: the `RP_PP` test case presents a PID of `PP-B`, which has one CA for its credentials and its status lists, so
 * its MSO may leave out the CA of the list. The entity of every attestation category is such a Provider itself.
 */
function namedStatusCa(definition: TestCaseDefinition, w: CategoryWording): Partial<TestCaseDefinition> | undefined {
  if (definition.id !== 'RP_PP_SM_Revocation_031') return undefined;
  return {
    steps: definition.steps.map((s) => {
      if (s.run?.kind !== 'presentation') throw new Error(`${definition.id}: unexpected steps`);
      return stepOf({ ...s, text: s.text.replace(' issued by `PP-B`', ''), run: { ...s.run, credential: { ...s.run.credential, issuer: 'PP-A' } } }, w);
    }),
    comments: [
      ...(definition.comments ?? []).filter((c) => !c.includes('`PP-B`')).map((c) => reword(c, w)),
      `${w.entity} signs its credentials and its status lists under the same anchor, so its credentials may leave the element out (EAA-6.2.10.1-06.2); this one carries it.`,
    ],
  };
}

/** The variant of an `RP_PP` definition for category `variant`. */
export function attestationVariant(definition: TestCaseDefinition, variant: AttestationVariant): TestCaseDefinition {
  const w = CATEGORIES[variant];
  const letter = /_\d{3}([ab])(_UF)?$/.exec(definition.id)?.[1] ?? formats.mdoc.letter;
  const profile = definition.profile.map((c) => (c.item === ics.checksPidRevocation.item ? ics.checksAttestationRevocation : c));
  if (!definition.profile.some((c) => c.item === ics.checksPidRevocation.item)) throw new Error(`${definition.id} does not depend on RP.R.1`);
  const controls = definition.control === undefined ? [] : Array.isArray(definition.control) ? definition.control : [definition.control];
  // The control is the positive control of the format, or a positive `RP_PP` test case, whose counterpart for the
  // category then gates the variant (`RP_PP_SM_Revocation_032` for the identifier list).
  // A test case that expects `NOSTAT` for a Status List Token is gated by the positive test case of the token for the
  // category (`RP_PP_SM_Revocation_001`: accepted, and the list retrieved), not by the baseline of the category. For a
  // PID `NOSTAT` is a rejection, which the baseline tells from an acceptance. For an attestation it follows RP.R.2: a
  // Relying Party that declares "accept and flag" and never retrieves or validates a Status List Token flags every
  // attestation as status unknown, passes the baseline, and would pass every such test case.
  const tokenControl = /_\d{3}[ab](_UF)?$/.test(definition.id) && definition.steps.some((s) => s.expect.codes?.includes('NOSTAT'))
    ? attestationTestCaseId(`RP_PP_SM_Revocation_001${letter}`, variant)
    : undefined;
  const controlFor = (control: string) => {
    if (control === `RP_WS_IA_MainInteraction_001${letter}`) return tokenControl ?? controlOf(w, letter);
    if (/^RP_PP_.*_\d{3}[a-z]?$/.test(control)) return attestationTestCaseId(control, variant);
    throw new Error(`${definition.id}: unexpected positive control ${control}`);
  };
  const mapped = controls.map(controlFor);
  const special = signerUnderAnchor(definition, w) ?? namedStatusCa(definition, w);
  return defineTestCase({
    ...definition,
    id: attestationTestCaseId(definition.id, variant),
    objective: reword(definition.objective, w),
    references: definition.references.flatMap((r) => rewordReference(r, w) ?? []),
    profile: [profile[0], w.profile, ...profile.slice(1)],
    preconditions: definition.preconditions.map((p) => reword(p, w)).map((p) => (tokenControl ? p.replaceAll(`\`${controlOf(w, letter)}\``, `\`${tokenControl}\``) : p)),
    ...(mapped.length ? { control: mapped.length === 1 ? mapped[0] : mapped } : {}),
    steps: special?.steps ?? definition.steps.map((s) => stepOf(s, w)),
    ...(definition.comments ? { comments: special?.comments ?? definition.comments.map((c) => reword(c, w)) } : {}),
  });
}

/** The `Q`, `PB` and `E` variants of every `RP_PP` definition that has an `RP_AP` counterpart, by number and format. */
export function attestationVariants(definitions: TestCaseDefinition[]): TestCaseDefinition[] {
  return definitions
    .filter((d) => d.id.startsWith('RP_PP_') && !NOT_APPLICABLE.has(d.id))
    .flatMap((d) => ATTESTATION_VARIANTS.map((variant) => attestationVariant(d, variant)));
}

/**
 * The `RP_WS` test cases at credential level that every attestation category also gets (coverage audit of 2026-12-17,
 * catalogue section 8.8): the issuer signature, the validity period of the signing certificate, the validity period of
 * the credential and the device binding, each in both formats. The root of trust, the issuer certificate profile and
 * the verification path differ by category, so a check that holds for a PID is not shown to hold for a QEAA, a PuB-EAA
 * or a non-qualified EAA. The stimuli are those whose wording names no property of a PID; where it names `PP-A` or
 * its anchor `CA-PP-A`, the variant names the entity of the category and its anchor (`CA-QP-A`, `CA-PB-A`, `CA-EP-A`).
 *
 * The first eight are those of the audit of 2026-12-17. The others (catalogue section 8.11) are the security negatives
 * whose outcome depends on what differs by category, the resolution of the signing key and of the trust anchor: an
 * unsecured or symmetrically protected credential, a missing, untrusted or self-signed chain, a signing certificate
 * that is not yet valid or just outside the clock tolerance, a certificate the anchor did not sign, a signature by a
 * key the chain does not certify, an empty signature, a validity period that has not started or lies just outside
 * the tolerance, and a presentation without a valid proof of possession or with the nonce of another request. The
 * stimuli that change a Disclosure or an IssuerSignedItem (`_008_UF`, `_021_UF`) name an attribute of the PID and are
 * not among them.
 */
export const CREDENTIAL_LEVEL = [
  'RP_WS_SM_IssuerIntegrity_001_UF',
  'RP_WS_SM_IssuerIntegrity_020_UF',
  'RP_WS_SM_IssuerIntegrity_030a_UF',
  'RP_WS_SM_IssuerIntegrity_030b_UF',
  'RP_WS_SM_Validity_001_UF',
  'RP_WS_SM_Validity_010_UF',
  'RP_WS_SM_DeviceBinding_002_UF',
  'RP_WS_SM_DeviceBinding_009_UF',
  // Follow-up of the coverage audit (catalogue section 8.11).
  'RP_WS_SM_IssuerIntegrity_002_UF',
  'RP_WS_SM_IssuerIntegrity_004_UF',
  'RP_WS_SM_IssuerIntegrity_005_UF',
  'RP_WS_SM_IssuerIntegrity_006_UF',
  'RP_WS_SM_IssuerIntegrity_026_UF',
  'RP_WS_SM_IssuerIntegrity_031a_UF',
  'RP_WS_SM_IssuerIntegrity_031b_UF',
  'RP_WS_SM_IssuerIntegrity_043a_UF',
  'RP_WS_SM_IssuerIntegrity_043b_UF',
  'RP_WS_SM_IssuerIntegrity_050_UF',
  'RP_WS_SM_IssuerIntegrity_051_UF',
  'RP_WS_SM_IssuerIntegrity_056_UF',
  'RP_WS_SM_IssuerIntegrity_057_UF',
  'RP_WS_SM_IssuerIntegrity_060_UF',
  'RP_WS_SM_IssuerIntegrity_061_UF',
  'RP_WS_SM_IssuerIntegrity_065a_UF',
  'RP_WS_SM_IssuerIntegrity_065b_UF',
  'RP_WS_SM_IssuerIntegrity_066_UF',
  'RP_WS_SM_Validity_003_UF',
  'RP_WS_SM_Validity_011_UF',
  'RP_WS_SM_Validity_021_UF',
  'RP_WS_SM_Validity_023_UF',
  'RP_WS_SM_Validity_029_UF',
  'RP_WS_SM_Validity_031_UF',
  'RP_WS_SM_DeviceBinding_001_UF',
  'RP_WS_SM_DeviceBinding_003_UF',
  'RP_WS_SM_DeviceBinding_010_UF',
  'RP_WS_SM_SessionBinding_001_UF',
  // Review of the follow-up (catalogue section 8.12): the algorithm and the key of the issuer signature, in both
  // formats. `_058_UF` is taken with its first step only (`CREDENTIAL_LEVEL_PARTS`).
  'RP_WS_SM_IssuerIntegrity_003_UF',
  'RP_WS_SM_IssuerIntegrity_036a_UF',
  'RP_WS_SM_IssuerIntegrity_036b_UF',
  'RP_WS_SM_IssuerIntegrity_058_UF',
  'RP_WS_SM_IssuerIntegrity_059_UF',
];

/**
 * The `RP_WS` test cases of which only a part is derived: the steps with a verdict, without the informational ones,
 * which are recorded once for the PID. `objective` cuts the objective down to those steps, and a comment that
 * `dropComment` matches is about the steps left out.
 */
const CREDENTIAL_LEVEL_PARTS: Record<string, { steps: number[]; objective: (objective: string) => string; dropComment: RegExp }> = {
  RP_WS_SM_IssuerIntegrity_058_UF: {
    steps: [0],
    objective: (objective) => objective.replace(/, and record whether .*$/, '.'),
    dropComment: /^Steps 2 and 3 /,
  },
};

/** `PP-A` and its anchor `CA-PP-A`, as the wording of a fault or a comment names them. */
const PP_A = /`(CA-)?PP-A`/g;

/** The ID of the `RP_AP` test case for category `variant` with the area and number of the `RP_WS` test case `wsId`. */
export const credentialLevelTestCaseId = (wsId: string, variant: AttestationVariant) => {
  const match = /^RP_WS_(.*_\d{3}[a-z]?)(_UF)?$/.exec(wsId);
  if (!match) throw new Error(`${wsId} is not an RP_WS test case ID`);
  return `RP_AP_${match[1]}${variant}${match[2] ?? ''}`;
};

/** The variant of an `RP_WS` test case at credential level for category `variant`. */
export function credentialLevelVariant(definition: TestCaseDefinition, variant: AttestationVariant): TestCaseDefinition {
  const w = CATEGORIES[variant];
  const control = Array.isArray(definition.control) ? undefined : definition.control;
  const letter = /^RP_WS_IA_MainInteraction_001([ab])$/.exec(control ?? '')?.[1];
  if (!letter) throw new Error(`${definition.id} is not gated by the positive control of a credential format`);
  if (definition.profile.length !== 1) throw new Error(`${definition.id} depends on more than the credential format`);
  const objective = (CREDENTIAL_LEVEL_PARTS[definition.id]?.objective(definition.objective) ?? definition.objective)
    .replace('a credential in', `${w.article} ${w.name} in`)
    .replace('a presentation in', `a presentation of ${w.article} ${w.name} in`);
  if (objective === definition.objective) throw new Error(`${definition.id}: the objective names no credential to replace`);
  // The entity of the category in place of `PP-A`, and its anchor in place of `CA-PP-A`: the faults are built for the
  // issuer of the credential, whichever it is (packages/forge/src/signers.ts).
  const entity = w.entity.replaceAll('`', '');
  const named = (text: string) => reword(text, w).replace(PP_A, (_m, ca: string | undefined) => `\`${ca ?? ''}${entity}\``);
  const part = CREDENTIAL_LEVEL_PARTS[definition.id];
  if (part && (part.objective(definition.objective) === definition.objective || !definition.comments?.some((c) => part.dropComment.test(c)))) {
    throw new Error(`${definition.id}: the part to derive no longer matches its objective or comments`);
  }
  const steps = definition.steps
    .filter((_s, index) => !part || part.steps.includes(index))
    .map((s) => stepOf(s, w))
    .map((s) => ({ ...s, text: named(s.text) }));
  if (steps.some((s) => s.expect.codes?.includes('INFO'))) throw new Error(`${definition.id}: an informational step is not derived per category`);
  return defineTestCase({
    ...definition,
    id: credentialLevelTestCaseId(definition.id, variant),
    objective,
    profile: [definition.profile[0], w.profile],
    preconditions: definition.preconditions.map((p) => reword(p, w)),
    control: controlOf(w, letter),
    steps,
    comments: [
      `This test case applies \`${definition.id}\` to ${w.article} ${w.name}: the same stimulus and expected result, for ${w.credential} issued by ${w.entity}, which the Relying Party validates against the root of trust of that category. It is gated by the positive baseline of the category, \`${controlOf(w, letter)}\`.`,
      ...(definition.comments ?? [])
        .filter((c) => !c.startsWith('The OIDF verifier test module') && !part?.dropComment.test(c))
        .map(named),
    ],
  });
}

/** The `Q`, `PB` and `E` variants of the credential-level `RP_WS` test cases (`CREDENTIAL_LEVEL`). */
export function credentialLevelVariants(definitions: TestCaseDefinition[]): TestCaseDefinition[] {
  return CREDENTIAL_LEVEL.flatMap((id) => {
    const definition = definitions.find((d) => d.id === id);
    if (!definition) throw new Error(`no test case ${id} to derive the attestation variants from`);
    return ATTESTATION_VARIANTS.map((variant) => credentialLevelVariant(definition, variant));
  });
}
