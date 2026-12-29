// Types of the issuer suite (issuer harness design section 6): the variants, the step actions and the expected
// results of a test case whose system under test is a PID Provider or an Attestation Provider. Types only; the runner,
// the evaluators and the issuer faults come later.
import type { CredentialFormat, ExpectationOf, StepDefinitionOf, TestCaseDefinitionOf } from '../definition';
import type { FaultId } from '../faults';
import type { IssuerFaultId } from './faults';
import type { CredentialRequestFaultId } from './credential-request-faults';
import type { GrantFaultId } from './grant-faults';
import type { IssuerIcsCondition, IssuerPolicyItem, IssuerProfile } from './ics';
import type { SessionFaultId } from './session-faults';

/** Variant codes of the issuer catalogue section 2.3: the credential format. */
export type FormatVariant = 'SD' | 'MD';
/** Variant codes of the issuer catalogue section 2.3: the grant, pre-authorized code or authorization code with PAR and PKCE. */
export type GrantVariant = 'PA' | 'AC';
/** Variant codes of the issuer catalogue section 2.3: the category of the SUT; default `PID` in `PP_*`. */
export type CategoryVariant = 'PID' | 'Q' | 'PB' | 'E';
export type IssuerVariant = FormatVariant | GrantVariant | CategoryVariant;

/** The credential format of each format variant. */
export const FORMAT_VARIANTS: Record<FormatVariant, CredentialFormat> = { SD: 'dc+sd-jwt', MD: 'mso_mdoc' };

/** The OpenID4VCI grant type of each grant variant. */
export type IssuanceGrant = 'pre-authorized_code' | 'authorization_code';
export const GRANT_VARIANTS: Record<GrantVariant, IssuanceGrant> = { PA: 'pre-authorized_code', AC: 'authorization_code' };

/** Test classes of the issuer catalogue section 2.1. */
export type IssuerTestClass = 'PP_WS' | 'PP_RP' | 'PP_Inf' | 'AP_WS' | 'AP_RP' | 'AP_Inf' | 'PP_TB';

/** The default Wallet Units of the issuer catalogue section 3.4. */
export type WalletUnit =
  | 'CW-1'
  | 'CW-2'
  | 'CW-B'
  // Issue 26 (PP_Inf_SM_TrustMechanisms): a Wallet Unit of `WP-C`, listed from a later version of `TL-WP`, and one of
  // the withdrawn `WP-W`.
  | 'CW-C'
  | 'CW-W'
  // A Wallet Unit of `WP-I`, whose WIA and KA signers are issued by an intermediate CA under the anchor on `TL-WP`.
  | 'CW-I';
/** The test subjects of the issuer catalogue section 3.4. */
export type TestSubject = 'SUBJ-1' | 'SUBJ-2';

/** Fetch the Credential Issuer metadata (as JSON and as signed JWT) and the Authorization Server metadata (`SCN-M`). */
export interface MetadataAction {
  kind: 'metadata';
}

/**
 * Run `SCN-I`: the adapter creates an offer, the Conformance Wallet runs the grant with every message valid except
 * at most one fault.
 */
export interface IssuanceAction {
  kind: 'issuance';
  /** Default `CW-1`. */
  walletUnit?: WalletUnit;
  /** Default `SUBJ-1`. */
  subject?: TestSubject;
  /** The credential configurations of the offer. */
  configurations: string[];
  grant: IssuanceGrant;
  /** Offer by reference (`credential_offer_uri`) instead of by value. */
  offerByReference?: boolean;
  /** Number of proofs; default 1. */
  batchSize?: number;
  /** Named faults (at most one); empty for a valid issuance. */
  faults: (FaultId | IssuerFaultId | SessionFaultId | CredentialRequestFaultId | GrantFaultId)[];
  /** Stop after the token response, without a credential request. */
  stopAfterToken?: boolean;
  /** Authorization code flow: stop after the authorization response, before the token request (its code is left for a `token-reuse` step). */
  stopAfterAuthorization?: boolean;
  /** Expect and follow a deferred credential response. */
  deferred?: boolean;
  /** Encrypt the credential request and ask for an encrypted response. */
  encryption?: boolean;
  /** Request by `credential_identifier` instead of `credential_configuration_id`. */
  credentialIdentifier?: boolean;
  // Security mechanisms (issue 19: PP_WS_SM_ClientAttestation, _KeyAttestation, _ProofOfPossession).
  /** Proof type of the credential request; default `jwt` (the KA in the proof's `key_attestation` header). */
  proofType?: 'jwt' | 'attestation';
  /** The KA carries the `c_nonce` (OpenID4VCI Appendix D.1; required for the `attestation` proof type). */
  keyAttestationNonce?: boolean;
  /** After the faulty credential request, fetch a fresh `c_nonce` and send the request again without the fault. */
  retryWithFreshNonce?: boolean;
  /** The User opts out of the portrait (PID_03); the step applies only where the ICS declares the opt-out (ICS-17). */
  portraitOptOut?: boolean;
  /**
   * Issue 27: `never` sends the credential request without key proof and KA, `always` with them although the
   * configuration offers no proof type (not device-bound, `AP_WS_SM_KeyAttestation_102`). By default the Conformance
   * Wallet sends a proof where the configuration lists proof types.
   */
  proof?: 'always' | 'never';
  /**
   * Authorization code flow: how the pushed authorization request names what is requested. `scope` sends the `scope`
   * value the Credential Issuer metadata gives for the configuration and no `authorization_details`, as HAIP 1.0 section
   * 4.3 has it for a wallet, and does not apply without one (`PP_WS_IA_AuthorizationCode_010`). By default the wallet
   * does the same, and falls back to `authorization_details` where the metadata has no `scope` or the ICS declares that
   * the Provider serves no such request; a step with `credentialIdentifier` always asks by `authorization_details`.
   */
  authorizationBy?: 'authorization_details' | 'scope';
  /**
   * Authorization code flow: the pushed authorization request also carries `dpop_jkt`, the JWK SHA-256 Thumbprint of the
   * key of its DPoP proof (RFC 9449 section 10.1: both mechanisms at the same time, naming the same key). The positive
   * control of `dpop.par-jkt-mismatch` (`PP_WS_SM_TokenBinding_015_UF`).
   */
  dpopJkt?: boolean;
}

/** An artifact of an earlier step that a `token-reuse` step sends again. */
export type ReusedArtifact =
  | 'authorization-code'
  | 'pre-authorized-code'
  | 'par-request-uri'
  | 'refresh-token'
  | 'transaction-id'
  | 'dpop-proof'
  | 'proof'
  // A second, valid credential request with the access token of the earlier step (a fresh `c_nonce`, key proof and DPoP
  // proof): the control that isolates the replay of a DPoP proof (`PP_WS_SM_TokenBinding_005_UF`).
  | 'access-token'
  // The refresh token of step `ofStep`, after the refresh of step `controlStep` redeemed it and received another one
  // (`PP_WS_IA_Reissuance_007_UF`); NOT APPLICABLE where that refresh did not rotate the refresh token.
  | 'refresh-token-rotated';

/** Repeat a request of an earlier step with one of its artifacts. */
export interface TokenReuseAction {
  kind: 'token-reuse';
  artifact: ReusedArtifact;
  /** The step (1-based) whose artifact is reused. */
  ofStep: number;
  /** The Wallet Unit that sends it; default the one of that step (`CW-2` for a code redeemed by another client). */
  walletUnit?: WalletUnit;
  /** Issue 25: the named fault (at most one) of the repeated request, for example `dpop.missing`. */
  faults?: SessionFaultId[];
  /**
   * The step (1-based) that is this step's isolating control: the same request without the reused artifact. Where that
   * step issued no credential, a rejection of this step would not show the check it is about, and the step is NOT
   * APPLICABLE (`PP_WS_SM_TokenBinding_005_UF`: a Provider that serves one credential request per access token).
   */
  controlStep?: number;
}

/**
 * Issue 25: send the notification request (OpenID4VCI 1.0 section 11) for the credential an earlier issuance step
 * received, with its `notification_id` and the access token of that step.
 */
export interface NotificationAction {
  kind: 'notification';
  /** The issuance step (1-based) whose credential the notification is about. */
  ofStep: number;
  event: 'credential_accepted' | 'credential_failure' | 'credential_deleted';
  /** Named fault (at most one) of the notification request. */
  faults: SessionFaultId[];
}

/** The Test Wallet Provider revokes a Wallet Instance or a WSCD, or changes one of its status lists `SL-WP-*`. */
export interface WalletEventAction {
  kind: 'wallet-event';
  /**
   * `suspend-instance` and `suspend-wscd` set the entry to 0x02 (SUSPENDED, Token Status List section 7.1) in a version
   * of the list with two bits per entry.
   */
  event: 'revoke-instance' | 'revoke-wscd' | 'status-list' | 'suspend-instance' | 'suspend-wscd';
  /** Default `CW-1`. */
  walletUnit?: WalletUnit;
  /** For `status-list`: the list, for example `SL-WP-WIA`, and the faults (at most one) of the version it serves. */
  statusList?: {
    id: string;
    faults: FaultId[];
    /** The attestation whose status reference points to the changed list: the WIA (default) or the KA. */
    of?: 'wia' | 'ka';
    /** Answer the list's URL with this HTTP status and no token instead (the list cannot be obtained). */
    httpStatus?: number;
  };
}

/** An adapter hook for a back-office event: `setStatus` for what an earlier step issued, or `changeSubject`. */
export type IssuerEventAction =
  | { kind: 'issuer-event'; event: 'set-status'; status: 'revoked' | 'suspended' | 'valid'; ofStep: number }
  | { kind: 'issuer-event'; event: 'change-subject'; from: TestSubject; to: TestSubject }
  // Issue 27 (AP_WS_SM_Revocation_102): the Provider changes the embedded disclosure policy of the configuration the
  // credential of an earlier step was issued under (EDP_11).
  | { kind: 'issuer-event'; event: 'change-disclosure-policy'; ofStep: number };

/** Publish a version of `TL-WP`, as the RP harness's trust-list step does for `TL-PID`. */
export interface IssuerTrustListAction {
  kind: 'trust-list';
  list: 'TL-WP';
  remove?: string[];
  add?: string[];
  /** Named trust-list faults (at most one); empty or left out for a valid version. */
  faults?: FaultId[];
  // Issue 26 (PP_Inf_SM_TrustMechanisms):
  /** Entities whose issuance services the version leaves out: their status becomes withdrawn (as `WP-W` on `TL-WP`). */
  withdraw?: string[];
  /** Entities whose withdrawn issuance services the version carries again (`WP-W` granted, `_005_UF`). */
  restoreIssuance?: string[];
}

/**
 * Issue 26: inspect what earlier steps captured (`OBS-CRED` of their credentials, the metadata of their issuance, and the
 * requests the Provider sent to the harness services, `OBS-NET`) with the named checks of a `CONF` expectation.
 */
export interface InspectAction {
  kind: 'inspect';
  /** The steps (1-based) whose credentials and exchanges are inspected. */
  ofSteps: number[];
}

/** Poll `OBS-SL` for the credentials of earlier steps until `t` or until the expectation is settled. */
export interface ObserveStatusAction {
  kind: 'observe-status';
  /** The steps (1-based) whose credentials are observed. */
  ofSteps: number[];
  /** ISO 8601 duration, or the ICS value it comes from (`T_rev`, `T_chain`). */
  t: string;
}

/** Present a credential of an earlier step to the reference RP (`PP_RP_SM_Revocation_008`). */
export interface PresentAction {
  kind: 'present';
  ofStep: number;
}

export type IssuerStepAction =
  | MetadataAction
  | IssuanceAction
  | TokenReuseAction
  | WalletEventAction
  | IssuerEventAction
  | IssuerTrustListAction
  | ObserveStatusAction
  | PresentAction
  | NotificationAction
  // Issue 26
  | InspectAction;

/**
 * Expected result codes of the issuer catalogue section 2.5, checked as the issuer harness design section 6.3
 * describes. `REJ:<code>` names the OAuth or OpenID4VCI `error`; `REVOKED(t)` the time limit, an ISO 8601 duration or
 * the ICS value (`REVOKED(T_rev)`).
 */
export type IssuerExpectationCode =
  | 'ISS'
  | 'REJ'
  | `REJ:${string}`
  | 'CONF'
  | `REVOKED(${string})`
  | 'UNCHANGED'
  | 'NOFETCH'
  | 'POLICY'
  | 'INFO'
  // A `present` step (`PP_RP_SM_Revocation_008`): the reference Relying Party accepts the presentation.
  | 'ACC';

export interface IssuerExpectation extends ExpectationOf<IssuerExpectationCode> {
  /** For `POLICY`: the ICS item that decides the outcome. */
  policy?: IssuerPolicyItem;
  /** For `CONF` and `ISS`: the named checks of the reference validator, for example the data model checks. */
  checks?: string[];
  /** For `NOFETCH`: the URL, or the list (`TL-WP`, `SL-WP-*`), the SUT must not request. */
  noFetch?: string;
  /** The step passes when any one of `codes` passes (catalogue "REJ or CONF", "REJ or INFO"); default all of them. */
  oneOf?: boolean;
  /**
   * For `REJ`: an HTTP 4xx without an OAuth or OpenID4VCI error object also passes, for a request the server refuses
   * before OAuth processing, such as HTTP 413 for an oversized body (`PP_WS_SH_Encoding_002_UF`).
   */
  errorObjectOptional?: true;
  /**
   * For `POLICY` (ICS-18): with the declared policy `accept` the outcome of the step is recorded (`INFO`), not required
   * to be an issuance. Set where the WIA or KA of the step lacks the status claim itself (TS3 section 2.4.2 has the
   * Wallet Provider include it in every WIA and KA): the policy is about a status that cannot be obtained, and no
   * requirement has an Attestation Provider issue for an attestation without the claim, so one that accepts an
   * unreachable list and still refuses this attestation is not at fault.
   */
  acceptRecorded?: true;
}

export type IssuerStepDefinition = StepDefinitionOf<IssuerStepAction, IssuerExpectation>;

/** An executable issuer test definition: every field of an FCAF test case and the executable steps. */
export interface IssuerTestCaseDefinition extends TestCaseDefinitionOf<IssuerStepDefinition> {
  /** `<Class>_<Layer>_<Area>_<nnn>[<variant letter>][_UF]`, for example `PP_WS_SM_KeyAttestation_004_UF`. */
  id: string;
  profile: IssuerIcsCondition[];
  /**
   * The variant this definition runs in, one code per dimension it depends on (format, grant, category), for example
   * `['SD', 'PA']`. A test case has one definition per variant, expanded by a function (issuer harness design section
   * 6.1); the report keys its results by ID and variant (`variantOf`), and a `_UF` test case is gated on its control in
   * the same variant. Left out for a test case that depends on no variant.
   */
  variants?: IssuerVariant[];
}

/** The parts of an issuer test case ID (issuer catalogue section 2.2). */
export interface IssuerTestCaseId {
  sutClass: IssuerTestClass;
  layer: string;
  area: string;
  number: number;
  variant: string;
  unhappyFlow: boolean;
}

const ISSUER_TEST_CASE_ID = /^((?:PP|AP)_(?:WS|RP|Inf))_([A-Z]{2})_([A-Za-z]+)_(\d{3})([a-z]?)(_UF)?$/;

/** Parses an issuer test case ID, `<Class>_<Layer>_<Area>_<nnn>[<variant letter>][_UF]`. */
export function parseIssuerTestCaseId(id: string): IssuerTestCaseId {
  const match = ISSUER_TEST_CASE_ID.exec(id);
  if (!match) throw new Error(`${id} is not an issuer test case ID`);
  return {
    sutClass: match[1] as IssuerTestClass,
    layer: match[2],
    area: match[3],
    number: Number(match[4]),
    variant: match[5],
    unhappyFlow: Boolean(match[6]),
  };
}

/** The Provider profile each variant code needs (issuer catalogue sections 2.3 and 4). */
export const VARIANT_PROFILES: Record<IssuerVariant, IssuerProfile> = {
  SD: 'P-SD',
  MD: 'P-MD',
  PA: 'P-PA',
  AC: 'P-AC',
  PID: 'P-PID',
  Q: 'P-Q',
  PB: 'P-PB',
  E: 'P-E',
};

/**
 * The variant of an expanded definition as the report and the known findings name it, for example `SD+PA`: its
 * variant codes in the order format, grant, category.
 */
export function variantOf(definition: { variants?: IssuerVariant[] }): string {
  const order: IssuerVariant[] = ['SD', 'MD', 'PA', 'AC', 'PID', 'Q', 'PB', 'E'];
  const variants = [...(definition.variants ?? [])].sort((a, b) => order.indexOf(a) - order.indexOf(b));
  return variants.length ? variants.join('+') : 'default';
}

// The positive control is `*_WS_IA_MainInteraction_*` or, for a negative that switches on a second feature (encryption,
// batch issuance, the `attestation` proof type), the positive test case of that feature: "The positive control `<ID>`".
const ISSUER_CONTROL_MENTION = /positive control `((?:PP|AP)_(?:WS|RP|Inf)_[A-Z]{2}_[A-Za-z]+_\d{3}[a-z]?)`/g;

/**
 * Checks an issuer definition as `defineTestCase` checks an RP one: a valid ID, at least one step, at most one fault
 * per issuance step, each variant code's profile in the profile applicability, and `control` exactly the positive
 * controls the preconditions name.
 */
export function defineIssuerTestCase(definition: IssuerTestCaseDefinition): IssuerTestCaseDefinition {
  parseIssuerTestCaseId(definition.id);
  if (definition.steps.length === 0) throw new Error(`${definition.id}: a test case needs at least one step`);
  for (const step of definition.steps) {
    if (step.run?.kind === 'issuance' && step.run.faults.length > 1) throw new Error(`${definition.id}: a step applies one fault, not ${step.run.faults.join(', ')}`);
  }
  for (const variant of definition.variants ?? []) {
    if (!definition.profile.some((condition) => condition.equals === VARIANT_PROFILES[variant])) {
      throw new Error(`${definition.id}: variant ${variant} needs the profile ${VARIANT_PROFILES[variant]} in its profile applicability`);
    }
  }
  const named = new Set(definition.preconditions.flatMap((p) => [...p.matchAll(ISSUER_CONTROL_MENTION)].map((m) => m[1])));
  const gated = new Set(definition.control ? (Array.isArray(definition.control) ? definition.control : [definition.control]) : []);
  if (named.size !== gated.size || [...named].some((id) => !gated.has(id))) {
    throw new Error(`${definition.id}: control (${[...gated].join(', ') || 'none'}) differs from the controls the preconditions name (${[...named].join(', ') || 'none'})`);
  }
  return definition;
}
