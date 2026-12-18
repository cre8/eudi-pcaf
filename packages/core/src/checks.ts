// The named checks of the reference validator (harness design section 7). Every fault names the one check it must fail.
import type { IssuerArtifactCheck } from './issuer/artifact-checks';
import type { IssuerAttestationCheck, IssuerRequestCheck } from './issuer/checks';
// Issue 26: issuer integrity, unlinkability and trust infrastructure checks.
import type { IssuerInspectionCheck } from './issuer/integrity-checks';
import type { AuthorizationResponseCheck, GrantCheck } from './issuer/grant-faults';
import type { SessionCheck } from './issuer/session-faults';

/**
 * Checks of a credential presentation, in the order the reference validator performs them. For an SD-JWT VC with
 * KB-JWT all of them; for an mdoc (`MDOC_CREDENTIAL_CHECKS`) `disclosures` is the check of the presented
 * `IssuerSignedItem`s against the value digests of the MSO, `key-binding` the check of the DeviceAuth over the
 * SessionTranscript, and `kb-freshness` does not apply, since device authentication carries no time.
 */
export const CREDENTIAL_CHECKS = [
  'format',
  'issuer-trust',
  'trusted-authorities',
  'issuer-signature',
  'disclosures',
  'validity',
  'key-binding',
  'kb-freshness',
  'status-reference',
  // The disclosed claims satisfy the credential query (every requested claim disclosed, every `values` constraint met,
  // OpenID4VP sections 6.3, 6.4 and 8.6), and the PID attributes have the data types of the PID rulebook.
  'claims',
] as const;

/** The credential checks of an mdoc presentation (ISO/IEC 18013-5 section 9.3.1, OpenID4VP Appendix B.2). */
export const MDOC_CREDENTIAL_CHECKS = CREDENTIAL_CHECKS.filter((check) => check !== 'kb-freshness');

/**
 * Checks of the Status List Token a credential references (Token Status List sections 4, 5.1 and 8). They run only after
 * every credential check passed, because no status list procedure may run for an invalid credential (section 8.3).
 */
export const STATUS_LIST_CHECKS = [
  'status-list-fetch',
  'status-list-format',
  'status-list-type',
  'status-list-trust',
  'status-list-signature',
  'status-list-claims',
  'status-list-subject',
  'status-list-validity',
  'status-list-decoding',
  'status-index',
  'status',
] as const;

/**
 * Checks of the identifier list an mdoc references (ISO/IEC 18013-5 second edition section 12.3.6.4): the same
 * procedure as for a Status List Token in CWT format, and `identifier-status`, absence of the MSO's identifier.
 */
export const IDENTIFIER_LIST_CHECKS = [
  'identifier-list-fetch',
  'identifier-list-format',
  'identifier-list-type',
  'identifier-list-trust',
  'identifier-list-signature',
  'identifier-list-claims',
  'identifier-list-subject',
  'identifier-list-validity',
  'identifier-status',
] as const;

/** Checks of an Authorization Response in response mode `direct_post.jwt` (OpenID4VP section 8.3, HAIP section 5). */
export const RESPONSE_CHECKS = [
  'response-encrypted',
  'response-format',
  'response-alg',
  'response-enc',
  'response-epk',
  'response-decryption',
  'response-payload',
] as const;

/**
 * Checks of a new version of a trust list (ETSI TS 119 602 for a LoTE, ETSI TS 119 612 for a Trusted List), before the
 * Relying Party uses it: the seal or signature verifies, its signer is the configured scheme operator (or the LOTL
 * pointer's certificate), the list type is the configured one, `NextUpdate` has not passed by more than the grace period
 * `G`, and its sequence number is not lower than that of the version in use.
 */
export const TRUST_LIST_CHECKS = ['trust-list-signer', 'trust-list-signature', 'trust-list-type', 'trust-list-freshness', 'trust-list-sequence'] as const;

/**
 * Checks of the request a Relying Party sends (catalogue scenario SCN-Q, `RP_WS_MS_*` and `RP_WS_SM_RpIntegrity`), one
 * per property, evaluated over every request a step captures; `nonce`, `state` and `ephemeral-key` also compare the
 * requests with each other.
 */
export const REQUEST_CHECKS = [
  'signed-request',
  'request-by-reference',
  'request-object',
  'nonce',
  'state',
  'dc-api-request',
  'expected-origins',
  'encryption-key',
  'enc-values',
  'ephemeral-key',
  'vp-formats',
  'dcql',
  'holder-binding',
  'trusted-authorities',
  'request-signature',
  'client-id',
  'access-certificate-chain',
  'access-certificate',
  'registration-certificate',
  'registered-attributes',
  'invocation-scheme',
  'request-uri-content-type',
  'request-uri-refetch',
  'wallet-nonce',
  // Coverage audit of 2026-12-18 (catalogue section 8.10): parameters that must not be in a request object, the
  // `client_metadata` object, the `verifier_info` entries, `transaction_data`, and a request object encrypted to a key
  // of the wallet metadata (OpenID4VP 1.0 section 5.10).
  'request-parameters',
  'client-metadata',
  'verifier-info',
  'transaction-data',
  'request-object-encryption',
] as const;

/**
 * Checks of what a Provider issued beyond the credential checks of a presentation (issuer catalogue sections 3.6 and
 * 5.1.3 to 5.1.4, `OBS-CRED`): the validity period (`SM_Validity`), the Type Metadata of `vct`, and the PID Rulebook
 * checks of the data model (`DM_*`), one per rule. `pid-formats` compares the SD-JWT VC and the mdoc of one issuance.
 */
export const ISSUER_OUTPUT_CHECKS = [
  'validity-period',
  'validity-declared',
  'type-metadata',
  'pid-type',
  'pid-attributes',
  'pid-unique',
  'pid-values',
  'pid-dates',
  'pid-extension',
  'pid-formats',
  'pid-portrait',
  // Issue 27 (AP_WS_DM_Rulebook, AP_WS_SM_Revocation_103): the rulebook of FCAF `default_credential_A`.
  'attestation-type',
  'attestation-attributes',
  'attestation-values',
  'attestation-disclosure',
  'revocation-method',
  'qualified-service',
  // Issuer catalogue section 8.7: the validity period against the signer certificate, the `iss` claim, the PID portrait
  // as an image, and the Type Metadata a Provider publishes (document, `extends` chain, claims, rendering resources).
  'validity-signer',
  'issuer-identifier',
  'pid-picture',
  'type-metadata-document',
  'type-metadata-extends',
  'type-metadata-claims',
  'type-metadata-rendering',
] as const;

/** Issue 27: the output checks of an attestation (`default_credential_A`), not of a PID. */
export const ATTESTATION_OUTPUT_CHECKS: readonly (typeof ISSUER_OUTPUT_CHECKS)[number][] = [
  'attestation-type',
  'attestation-attributes',
  'attestation-values',
  'attestation-disclosure',
  'revocation-method',
  'qualified-service',
];

export type CredentialCheck = (typeof CREDENTIAL_CHECKS)[number];
export type StatusListCheck = (typeof STATUS_LIST_CHECKS)[number];
export type IdentifierListCheck = (typeof IDENTIFIER_LIST_CHECKS)[number];
export type ResponseCheck = (typeof RESPONSE_CHECKS)[number];
export type TrustListCheck = (typeof TRUST_LIST_CHECKS)[number];
export type RequestCheck = (typeof REQUEST_CHECKS)[number];
export type IssuerOutputCheck = (typeof ISSUER_OUTPUT_CHECKS)[number];
export type CheckId =
  | CredentialCheck
  | StatusListCheck
  | IdentifierListCheck
  | ResponseCheck
  | TrustListCheck
  | RequestCheck
  | IssuerRequestCheck
  | IssuerArtifactCheck
  | IssuerAttestationCheck
  | VpTokenCheck
  | IssuerOutputCheck
  | GrantCheck
  | AuthorizationResponseCheck
  | SessionCheck
  // Issue 26
  | IssuerInspectionCheck;

/** `pass`; `fail`; `skip` when a check could not be evaluated because a check it depends on did not pass, or does not apply. */
export type CheckStatus = 'pass' | 'fail' | 'skip';

export interface CheckResult {
  check: CheckId;
  status: CheckStatus;
  detail?: string;
}

/**
 * Checks of the `vp_token` as a whole against the DCQL query of the request (`RP_WS_UC_Presentation`): `vp-token` before
 * the presentations are validated (OpenID4VP 1.0 section 8.1, 8.6 steps 1 and 3, section 6.4; HAIP 1.0 section 5.3.1:
 * keys are credential query ids, one presentation per query unless `multiple`, every required credential query or
 * credential set satisfied, one document per DeviceResponse), `combined-binding` after them (ARF section 6.6.3.10:
 * the identifying attributes of the presented credentials match, for attribute-based binding).
 */
export const VP_TOKEN_CHECKS = ['vp-token', 'combined-binding'] as const;

export type VpTokenCheck = (typeof VP_TOKEN_CHECKS)[number];
