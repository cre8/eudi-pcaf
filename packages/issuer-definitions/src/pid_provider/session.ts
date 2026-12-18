// Building blocks of the issue 25 definitions (DPoP, batch, re-issuance, deferred, notification, encoding, encryption):
// the step texts of a fault, the `CONF`, `NOFETCH` and `UNCHANGED` expectations, and the variant they run in. Kept apart
// from ../wording.ts so each area's helpers stay in its own file.
import {
  type FormatVariant,
  type GrantVariant,
  type IssuanceAction,
  type IssuerExpectation,
  type IssuerFaultId,
  type IssuerStepDefinition,
  ISSUER_FAULTS,
  issuerProfiles,
  type IssuerProfile,
  DPOP_INTEGRITY_IDS,
  SESSION_FAULTS,
  type SessionFaultId,
} from '@eudi-pcaf/core';
import { issuance, pidProfile, preconditions, rej } from '../wording';

/**
 * The variant the issue 25 test cases are defined in: SD-JWT VC in the pre-authorized code flow, the variant of the
 * positive control `PP_WS_IA_MainInteraction_001` so far. The other variants follow with mdoc and the authorization
 * code flow.
 */
export const FORMAT: FormatVariant = 'SD';
export const GRANT: GrantVariant = 'PA';
export const MAIN = 'PP_WS_IA_MainInteraction_001';

/** The profile applicability: the PID Provider in the variant, plus the profiles the area needs (`P-BATCH`, `P-REISS`, ...). */
export const profileOf = (format: FormatVariant, grant: GrantVariant, ...extra: IssuerProfile[]) => [...pidProfile(format, grant), ...extra.map((p) => issuerProfiles[p])];

/** The preconditions of a `_UF` test case: the base and its positive control. */
export const ufPreconditions = (...extra: string[]) => [...preconditions.base, ...extra, preconditions.control(MAIN)];

/**
 * The preconditions of a `_UF` test case whose stimulus switches on a second feature (response encryption, a batch):
 * its positive control is the positive test case of that feature in the same variant, not the plain issuance. A broken
 * or absent feature then leaves the negative INCONCLUSIVE instead of letting it pass as "rejected".
 */
export const ufPreconditionsOf = (control: string, ...extra: string[]) => [...preconditions.base, ...extra, preconditions.control(control)];

const faultText = (fault: SessionFaultId | IssuerFaultId) => (fault in SESSION_FAULTS ? SESSION_FAULTS[fault as SessionFaultId].text : ISSUER_FAULTS[fault as IssuerFaultId].text);

/** "`CW-1` runs `SCN-I` as in the positive control, except that ..."; `control` names a control other than the plain issuance. */
export function faultStep(
  format: FormatVariant,
  grant: GrantVariant,
  fault: SessionFaultId | IssuerFaultId,
  expect: IssuerExpectation,
  options: Partial<Omit<IssuanceAction, 'kind' | 'grant' | 'faults'>> = {},
  control: string = MAIN,
): IssuerStepDefinition {
  return {
    text: `\`CW-1\` runs \`SCN-I\` for \`SUBJ-1\` as in the positive control \`${control}\`, except that ${faultText(fault)} (fault \`${fault}\`).`,
    run: issuance(format, grant, { ...options, faults: [fault] }),
    expect,
  };
}

/** `CONF` with named checks of the session module (packages/controller/src/issuer/session.ts). */
export const conf = (checks: string[], text: string): IssuerExpectation => ({ codes: ['CONF'], checks, text });

/** `NOFETCH` of the URLs a fault points to the Test Status Provider. */
export const noFetch: IssuerExpectation = {
  codes: ['NOFETCH'],
  noFetch: 'the URL of the Test Status Provider the fault names',
  text: 'The Test Status Provider logs no request for the URL the fault points to during the step.',
};

/** `REJ` with alternatives: any of the named error codes passes. */
export const rejAny = (...codes: string[]): IssuerExpectation => ({
  codes: [`REJ:${codes.join('|')}`],
  text: `The Provider issues no credential and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with \`error\` ${codes.map((c) => `\`${c}\``).join(' or ')}; never HTTP 5xx.`,
});

/**
 * `INFO`: the outcome is recorded and the step passes unless the Provider answers with HTTP 5xx. `why` says which rule
 * the stimulus breaks and why no specification has the Provider refuse it (issuer catalogue section 8.3).
 */
export const recorded = (why: string): IssuerExpectation => ({
  codes: ['INFO'],
  text: `Whether the Provider refuses the request (HTTP 4xx with an error object, the code recorded) or accepts it is recorded; HTTP 5xx fails. ${why}`,
});

/**
 * `REJ` for a request to a resource that presents no access token: HTTP 4xx, and no error object is required, since RFC
 * 6750 section 3.1 has the resource server give no error code where the request carries no authentication information.
 */
export const rejUnauthenticated = (): IssuerExpectation => ({
  codes: ['REJ'],
  errorObjectOptional: true,
  text: 'The Provider issues no credential and answers with HTTP 4xx (HTTP 401 with a `WWW-Authenticate` header, RFC 6750 section 3). An error object is not required: RFC 6750 section 3.1 says that the resource server "SHOULD NOT include an error code or other error information" where the request lacks any authentication information. Never HTTP 5xx.',
});

/** Joins two expectations into one step expectation. */
export const both = (a: IssuerExpectation, b: IssuerExpectation): IssuerExpectation => ({
  ...a,
  ...b,
  codes: [...a.codes, ...b.codes],
  ...(a.checks || b.checks ? { checks: [...(a.checks ?? []), ...(b.checks ?? [])] } : {}),
  text: `${a.text} ${b.text}`,
});

// Issuer catalogue section 8.8: the faults of the DPoP proof itself at the requests other than the credential request
// (`PP_WS_SM_TokenBinding_014_UF`, `_015_UF`, `PP_WS_IA_Reissuance_010_UF`, `PP_WS_IA_Deferred_006_UF`,
// `PP_WS_IA_Notification_006_UF`).

/** RFC 9449 section 4.3, the items the integrity faults break, as the test cases quote them. */
export const INTEGRITY =
  'RFC 9449 section 4.3: "To validate a DPoP proof, the receiving server MUST ensure" that "All required claims per Section 4.2 are contained in the JWT" (item 3: `jti`, `htm`, `htu`, `iat`), that the `typ` header "has the value dpop+jwt" (item 4), that `alg` "indicates a registered asymmetric digital signature algorithm", "is not none" (item 5), that "the JWT signature verifies with the public key contained in the jwk JOSE Header Parameter" (item 6), that the `jwk` header "does not contain a private key" (item 7), and that the creation time "is within an acceptable window" (item 11).';

/** Why the two steps that move `iat` out of the window do not apply to a Provider with a DPoP server nonce. */
export const TIMED_BY_IAT =
  'The two steps that move `iat` out of the acceptance window (one hour beyond `T_skew` in the future, one hour beyond `T_proof` and `T_skew` in the past; issuer catalogue section 3.5) are NOT APPLICABLE where the Provider declares a DPoP server nonce (ICS-13.dpop_nonce Yes): item 11 has the creation time "determined by either the iat claim or a server managed timestamp via the nonce claim", so such a Provider need not look at `iat`. Without a server nonce `iat` is the only creation time there is, and section 11.1 applies: "servers MUST only accept DPoP proofs for a limited time after their creation". The step without `iat` applies to every Provider: `iat` is a required claim of section 4.2.';

/** What every step of an integrity test case keeps valid. */
export const ISOLATED =
  'In every faulty step the proof carries the `htm` and `htu` of the request (at a resource also the `ath` of the access token) and a fresh `jti`, and where it is signed, the DPoP key of the session signs it; in the step with the private key the public members of `jwk` are those of that key. So the one changed property is the only reason to refuse the request.';

/**
 * The expected result of an integrity fault at the token endpoint (first grant and refresh): `REJ:invalid_dpop_proof`,
 * the code RFC 9449 section 5 names. The unsecured proof (`alg` `none`, empty signature) also passes with
 * `invalid_request`: a server that reads the `DPoP` header as a signed compact JWS finds no signature part and refuses
 * the value before it reads `alg`, and RFC 6749 section 5.2 has `invalid_request` for a request that is "otherwise
 * malformed". Section 5 of RFC 9449 states its code without a MUST (issuer catalogue sections 8.2 and 8.10).
 */
export const rejInvalidDpopProof = (fault: SessionFaultId): IssuerExpectation =>
  fault.endsWith('-alg-none')
    ? {
        codes: ['REJ:invalid_dpop_proof|invalid_request'],
        text: 'The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_dpop_proof` or `invalid_request`; never HTTP 5xx.',
      }
    : rej('invalid_dpop_proof');

/** Why the step with the unsecured proof accepts two error codes. */
export const UNSECURED_CODE =
  'The step with `alg` `none` accepts `invalid_request` as well as `invalid_dpop_proof`. An unsecured JWT has an empty signature part (RFC 7518 section 3.6), so a Provider that reads the `DPoP` header as a signed JWT in compact serialization refuses the value as malformed before it reads `alg`; RFC 6749 section 5.2 has `invalid_request` for a request that is "otherwise malformed". RFC 9449 section 5 names `invalid_dpop_proof` for an invalid proof and has no MUST for the code; the access token is refused either way, which is what item 5 of section 4.3 requires. The report records the code.';

export const integrityFaults = <R extends 'token' | 'par' | 'refresh' | 'deferred' | 'notification'>(request: R) => DPOP_INTEGRITY_IDS.map((integrity) => `dpop.${request}-${integrity}` as const);
