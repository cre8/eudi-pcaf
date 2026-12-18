// Building blocks of the test cases PP_WS_SM_ClientAttestation, _KeyAttestation and _ProofOfPossession (issuer
// catalogue section 5.1.3): a negative step names one issuer request fault of `ISSUER_FAULTS` and takes its FCAF
// wording from it; the status list steps reuse the RP harness's Status List Token faults on `SL-WP-A`.
import {
  defineIssuerTestCase,
  type FaultId,
  type FormatVariant,
  faultInfo,
  type GrantVariant,
  type IssuanceAction,
  type IssuerExpectation,
  type IssuerFaultId,
  type IssuerStepDefinition,
  type IssuerTestCaseDefinition,
  issuerFaultInfo,
  type Relevancy,
  type WalletUnit,
} from '@eudi-pcaf/core';
import { FORMAT_NAMES, GRANT_NAMES, iss, issuance, pidProfile, preconditions, rejForState, technologyOf } from '../../wording';

export { rejForState };

export const CONTROL = 'PP_WS_IA_MainInteraction_001';

/** Preconditions of a `_UF` test case of these areas: the base, and the positive control in the same variant. */
export const ufPreconditions = [...preconditions.base, preconditions.control(CONTROL)];

type Fixed = 'variants' | 'profile' | 'technology' | 'preconditions' | 'control' | 'relevancy';

/**
 * A test case of these areas in a variant: the PID profile of the variant (plus `profile`), the base preconditions,
 * and for a `_UF` test case the positive control: `PP_WS_IA_MainInteraction_001`, or the one the definition names.
 */
export const securityTestCase =
  (defaults: { relevancy: Relevancy; technology?: string[] }) =>
  (
    format: FormatVariant,
    grant: GrantVariant,
    /**
     * `control`: the positive test case of the feature a `_UF` test case switches on, where it is not the plain issuance.
     * `also`: preconditions beyond the base, for example another Wallet Unit.
     */
    {
      control = CONTROL,
      also = [],
      ...definition
    }: Omit<IssuerTestCaseDefinition, Fixed> & { relevancy?: Relevancy; profile?: IssuerTestCaseDefinition['profile']; control?: string; also?: string[] },
  ) => {
    const uf = definition.id.endsWith('_UF');
    return defineIssuerTestCase({
      ...definition,
      variants: [format, grant],
      profile: definition.profile ?? pidProfile(format, grant),
      relevancy: definition.relevancy ?? defaults.relevancy,
      technology: [...technologyOf(format), ...(defaults.technology ?? [])],
      preconditions: uf ? [...preconditions.base, ...also, preconditions.control(control)] : [...preconditions.base, ...also],
      ...(uf ? { control } : {}),
    });
  };

/** The precondition of the test cases of `CW-I`, the Wallet Unit of the Wallet Provider with an intermediate CA. */
export const CW_I =
  'Wallet Unit `CW-I` of `WP-I` (issuer catalogue section 3.4), a granted Wallet Provider on `TL-WP` whose WIA and KA signing certificate is issued by the intermediate CA `CA-WP-I-INT` under the anchor `CA-WP-I` that `TL-WP` publishes: a valid WIA and a valid KA with `iso_18045_high`, neither revoked, each with the signing certificate and `CA-WP-I-INT` in `x5c`.';

/** The requests of the grant that carry the WIA and its PoP, as the steps word them. */
const GRANT_REQUESTS: Record<GrantVariant, string> = {
  PA: 'token request with WIA, PoP and DPoP proof',
  AC: 'pushed authorization request with WIA, PoP and DPoP proof, authorization request (the adapter authenticates `SUBJ-1`), token request with WIA, PoP and DPoP proof',
};

/** `SCN-I` as the steps of these areas word it. */
const scnI = (format: FormatVariant, grant: GrantVariant, unit: WalletUnit = 'CW-1') =>
  `The adapter creates a credential offer for \`SUBJ-1\` and the PID configuration in ${FORMAT_NAMES[format]} format (${GRANT_NAMES[grant]}). \`${unit}\` runs \`SCN-I\`: ${GRANT_REQUESTS[grant]}, nonce request, credential request with an \`openid4vci-proof+jwt\` that carries the KA in its \`key_attestation\` header`;

/** An issuance step of `CW-1` (or the unit of the action) whose messages are as `tail` says. */
export function issuanceStep(format: FormatVariant, grant: GrantVariant, tail: string, expect: IssuerExpectation, action: Partial<IssuanceAction> = {}): IssuerStepDefinition {
  return { text: `${scnI(format, grant, action.walletUnit)}, ${tail}.`, run: issuance(format, grant, action), expect };
}

/** A valid issuance step expecting `ISS`. */
export function validStep(format: FormatVariant, grant: GrantVariant, options: { unit?: WalletUnit; why?: string; action?: Partial<IssuanceAction> } = {}): IssuerStepDefinition {
  return {
    text: `${scnI(format, grant, options.unit)}, all valid${options.why ? ` (${options.why})` : ''}.`,
    run: issuance(format, grant, { ...(options.unit ? { walletUnit: options.unit } : {}), ...options.action }),
    expect: iss(format),
  };
}

/** `REJ` or `REJ:<code>` with the wording of section 2.5. */
export function rejected(code?: string | string[]): IssuerExpectation {
  const codes = Array.isArray(code) ? code : code ? [code] : [];
  if (codes.length <= 1) {
    return {
      codes: [codes[0] ? `REJ:${codes[0]}` : 'REJ'],
      text: `The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object${codes[0] ? ` with \`error\` \`${codes[0]}\`` : ''}; never HTTP 5xx.`,
    };
  }
  return {
    codes: codes.map((c) => `REJ:${c}` as const),
    oneOf: true,
    text: `The Provider issues no credential for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with \`error\` ${codes.map((c) => `\`${c}\``).join(' or ')}; never HTTP 5xx.`,
  };
}

/**
 * `REJ:invalid_client` for a fault of the WIA or its PoP, at the request that first carries them: the token request in
 * the pre-authorized code flow, the pushed authorization request in the authorization code flow (RFC 9126 section 2.1:
 * the Authorization Server authenticates the client there "in the same way as at the token endpoint").
 *
 * `code` may name several codes, any of which passes (`oneOf`), or be `null` for no error code (`REJ`), for a fault
 * that more than one code describes. `undefined` takes the default and is therefore not the way to ask for `REJ`.
 */
export function clientRejected(grant: GrantVariant, code: string | string[] | null = 'invalid_client'): IssuerExpectation {
  const codes = code === null ? [] : Array.isArray(code) ? code : [code];
  const named = codes.length ? ` with \`error\` ${codes.map((c) => `\`${c}\``).join(' or ')}` : '';
  const expected: Pick<IssuerExpectation, 'codes' | 'oneOf'> = codes.length > 1 ? { codes: codes.map((c) => `REJ:${c}` as const), oneOf: true } : { codes: [codes[0] ? `REJ:${codes[0]}` : 'REJ'] };
  if (grant === 'PA') {
    return { ...expected, text: `The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object${named}; never HTTP 5xx.` };
  }
  return {
    ...expected,
    text: `The Provider refuses the pushed authorization request, the first request that carries the WIA and its PoP, with HTTP 4xx and an OAuth error object${named}: it issues no \`request_uri\`, and so no authorization code, token or credential; never HTTP 5xx. A Provider that accepts the pushed authorization request and refuses only the token request has not rejected it.`,
  };
}

/** `INFO` for a property no specification has the Provider refuse: the outcome is recorded, a server error fails. */
export function recordedOutcome(why: string): IssuerExpectation {
  return { codes: ['INFO'], text: `Whether the Provider rejects the request or issues the PID is recorded; HTTP 5xx fails. ${why}` };
}

/**
 * A step that applies one issuer request fault. A fault whose target is no check (the request stays valid) is worded
 * as a property of the valid request.
 */
export function faultStep(format: FormatVariant, grant: GrantVariant, fault: IssuerFaultId, expect: IssuerExpectation, action: Partial<IssuanceAction> = {}): IssuerStepDefinition {
  const info = issuerFaultInfo(fault);
  return issuanceStep(format, grant, `${info.target ? 'all valid except that' : 'all valid, and'} ${info.text}`, expect, { ...action, faults: [fault] });
}

/** `SCN-I` whose credential request carries the KA alone, as the `attestation` proof type (OpenID4VCI 1.0 Appendix F.3). */
const scnAttestation = (format: FormatVariant, grant: GrantVariant, unit: WalletUnit = 'CW-1') =>
  `The adapter creates a credential offer for \`SUBJ-1\` and the PID configuration in ${FORMAT_NAMES[format]} format (${GRANT_NAMES[grant]}). \`${unit}\` runs \`SCN-I\`: ${GRANT_REQUESTS[grant]}, nonce request, credential request that carries the KA, with the \`c_nonce\` in its \`nonce\` claim, as the only proof of proof type \`attestation\` instead of a \`jwt\` proof`;

/** An issuance step whose credential request uses the `attestation` proof type, with messages as `tail` says. */
export function attestationProofStep(format: FormatVariant, grant: GrantVariant, tail: string, expect: IssuerExpectation, action: Partial<IssuanceAction> = {}): IssuerStepDefinition {
  return { text: `${scnAttestation(format, grant, action.walletUnit)}, ${tail}.`, run: issuance(format, grant, { ...action, proofType: 'attestation' }), expect };
}

/** A step that applies one KA fault to the KA sent as the `attestation` proof type. */
export function attestationFaultStep(format: FormatVariant, grant: GrantVariant, fault: IssuerFaultId, expect: IssuerExpectation, action: Partial<IssuanceAction> = {}): IssuerStepDefinition {
  return attestationProofStep(format, grant, `all valid except that ${issuerFaultInfo(fault).text}`, expect, { ...action, faults: [fault] });
}

/** The `maintenance-period` check (ISSU_12c) of an issued credential, as `CONF`. */
export function maintenanceConf(format: FormatVariant, of: 'WIA' | 'KA'): IssuerExpectation {
  const claim = of === 'WIA' ? '`client_status`' : '`key_storage_status`';
  return {
    codes: ['CONF'],
    checks: ['maintenance-period'],
    text: `The Provider issues the PID in ${FORMAT_NAMES[format]} format, it passes every check of \`ISS\`, and its \`exp\` is no later than the \`exp\` of the ${claim} claim of the ${of} it was issued for (\`maintenance-period\`).`,
  };
}

/** `INFO` on a `wallet-event` step: what the Test Wallet Provider served is recorded. */
const recorded: IssuerExpectation = { codes: ['INFO'], text: 'The Test Wallet Provider serves the list; recorded in the report.' };

const SERVED_AT =
  'under a URL of this test case, to which the status reference of the following issuance points with the same index (a Provider may reuse a fetched `SL-WP-A` for its `ttl`)';

/**
 * The Test Wallet Provider suspends the Wallet Instance (`wia`) or the WSCD (`ka`) of `CW-1`: the entry is 0x02
 * (SUSPENDED, Token Status List section 7.1) in a version of `SL-WP-A` with two bits per entry.
 */
export function suspensionStep(of: 'wia' | 'ka'): IssuerStepDefinition {
  const what = of === 'wia' ? 'Wallet Instance of `CW-1`: the entry of its WIA' : 'WSCD of `CW-1`: the entry of its KA';
  return {
    text: `The Test Wallet Provider suspends the ${what} in \`SL-WP-A\` is set to 2 (\`SUSPENDED\`, 0x02), in a new version of the list with two bits per entry, signed under the revocation anchor of \`WP-A\` and served ${SERVED_AT}.`,
    run: { kind: 'wallet-event', event: of === 'wia' ? 'suspend-instance' : 'suspend-wscd', walletUnit: 'CW-1' },
    expect: recorded,
  };
}

/** The Test Wallet Provider revokes the Wallet Instance (`wia`) or the WSCD (`ka`) of `CW-1` in `SL-WP-A`. */
export function revocationStep(of: 'wia' | 'ka'): IssuerStepDefinition {
  const what = of === 'wia' ? 'Wallet Instance of `CW-1`: the entry of its WIA' : 'WSCD of `CW-1`: the entry of its KA';
  return {
    text: `The Test Wallet Provider revokes the ${what} in \`SL-WP-A\` is set to 1 (revoked), in a new version of the list signed under the revocation anchor of \`WP-A\` and served ${SERVED_AT}.`,
    run: { kind: 'wallet-event', event: of === 'wia' ? 'revoke-instance' : 'revoke-wscd', walletUnit: 'CW-1' },
    expect: recorded,
  };
}

/**
 * The Status List Token faults of the RP harness (`RP_PP_SM_Revocation`, format JWT) that make `SL-WP-A` unusable for
 * a Provider. `status-list.signer-wp-a-revocation` is left out: `WP-A`'s revocation signer is the valid signer of
 * `SL-WP-A`.
 */
export const STATUS_LIST_FAULTS: FaultId[] = [
  'status-list.signature-bitflip',
  'status-list.alg-none',
  'status-list.bare-list',
  'status-list.exp-past',
  'status-list.sub-other',
  'status-list.typ-jwt',
  'status-list.no-sub',
  'status-list.no-iat',
  'status-list.no-status-list',
  'status-list.no-bits',
  'status-list.no-lst',
  'status-list.signer-ca-x',
  'status-list.no-x5c',
  'status-list.signer-self-signed',
  'status-list.signer-pp-b-revocation',
  'status-list.signer-ac-a',
  'status-list.signer-credential-certificate',
  'status-list.signer-other-issuance-certificate',
  'status-list.embedded-root',
  'status-list.signer-expired',
  'status-list.signer-not-yet-valid',
  'status-list.lst-not-base64url',
  'status-list.lst-not-zlib',
  'status-list.decompression-bomb',
  'status-list.bits-3',
  'status-list.es256k',
  'status-list.hs256-public-key',
  // Review of 2026-12-18 (issuer catalogue section 8.9): the forgeries the RP suite sends for the status list of a PID.
  // A valid signature by a key the certificate chain does not certify, with and without that key offered in `jwk`.
  'status-list.other-key',
  'status-list.other-key-jwk',
  // No signature at all, while `alg` stays `ES256`.
  'status-list.signature-empty',
  // A signer certificate the listed anchor did not sign: its signature broken, or issued by a CA with the anchor's name.
  'status-list.signer-certificate-bitflip',
  'status-list.signer-lookalike-ca',
  // Time claims that are no NumericDate, and a validity period that is empty.
  'status-list.exp-string',
  'status-list.iat-string',
  'status-list.exp-before-iat',
];

/**
 * Status List Token changes no specification has a Provider refuse: the outcome of the issuance is recorded (`INFO`).
 * Token Status List section 8.3 checks `exp` and `ttl`; neither it nor RFC 7519 section 4.1.6 has a recipient reject a
 * token for an `iat` that lies in the future.
 */
export const STATUS_LIST_RECORDED: FaultId[] = ['status-list.iat-future'];

/** HTTP behaviours of the Test Status Provider for the list's URL: the list cannot be obtained. */
export const STATUS_LIST_HTTP = [404, 500];

/**
 * One stimulus of `ClientAttestation_013_UF` / `KeyAttestation_009_UF`: the Test Wallet Provider serves `SL-WP-A` with
 * one Status List Token fault (or an HTTP error), then `CW-1` requests the PID and the Provider refuses.
 */
export function statusListSteps(format: FormatVariant, grant: GrantVariant, of: 'wia' | 'ka', stimulus: FaultId | number, recordedAs?: IssuerExpectation): IssuerStepDefinition[] {
  const attestation = of === 'wia' ? 'WIA' : 'KA';
  const changed =
    typeof stimulus === 'number'
      ? `answers the request for the list with HTTP ${stimulus} and no Status List Token`
      : `serves \`SL-WP-A\` as a Status List Token that is valid except that ${faultInfo(stimulus).text}`;
  return [
    {
      text: `The Test Wallet Provider ${changed}, ${SERVED_AT.replace('the status reference', `the status reference of the ${attestation}`)}. The entry of \`CW-1\`'s ${attestation} is 0 (valid).`,
      run: {
        kind: 'wallet-event',
        event: 'status-list',
        walletUnit: 'CW-1',
        statusList: { id: 'SL-WP-A', of, ...(typeof stimulus === 'number' ? { faults: [], httpStatus: stimulus } : { faults: [stimulus] }) },
      },
      expect: recorded,
    },
    recordedAs
      ? issuanceStep(format, grant, `all valid; the status of its ${attestation} is read from that list`, recordedAs)
      : issuanceStep(format, grant, `all valid; the status of its ${attestation} cannot be obtained from that list`, rejForState()),
  ];
}
