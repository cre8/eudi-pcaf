// Which request of `SCN-I` carries a named fault, and so where its rejection must be evidenced (issuer harness design
// section 6.3, `REJ`). A rejection at an earlier request says nothing about the fault, which was never sent; a rejection
// only at a later request means the Provider accepted the faulty one. A fault carried no later than the token request
// must leave the step without an access token ("no token for the request", issuer catalogue section 2.5).
import { CREDENTIAL_REQUEST_FAULTS } from './credential-request-faults';
import type { IssuanceGrant, ReusedArtifact } from './definition';
import { ISSUER_FAULTS, type IssuerFaultId, type IssuerFaultInfo } from './faults';
import { GRANT_FAULTS, type GrantFaultId } from './grant-faults';
import { SESSION_FAULTS, type SessionFaultId } from './session-faults';

/** The requests of `SCN-I` in the order the Conformance Wallet sends them, as the evidence names them. */
export const ISSUANCE_REQUESTS = ['offer', 'metadata', 'metadata-jwt', 'challenge', 'par', 'authorization', 'token', 'refresh', 'nonce', 'credential', 'deferred', 'notification'] as const;

export type IssuanceRequest = (typeof ISSUANCE_REQUESTS)[number];

/** The requests of a grant, up to the one that issues the access token: a fault carried here must leave no token. */
const GRANT_REQUESTS: IssuanceRequest[] = ['par', 'authorization', 'token', 'refresh'];

/** A request of the grant: the step it is rejected at issues no access token. */
export const isGrantRequest = (request: string): boolean => GRANT_REQUESTS.includes(request as IssuanceRequest);

/** The position of a request in `SCN-I`; -1 for a name the evidence does not use. */
export const issuanceRequestIndex = (request: string): number => ISSUANCE_REQUESTS.indexOf(request as IssuanceRequest);

/**
 * The requests at which the rejection of a named fault is evidence of the check it targets, in the grant of the step;
 * undefined for an identifier that is no fault of the issuer suite (a step without a fault is judged on the request the
 * flow ended at, whichever it is).
 *
 * - The WIA and its PoP authenticate the client. In the pre-authorized code flow they travel at the token request. In
 *   the authorization code flow the pushed authorization request carries them first, and the Authorization Server
 *   authenticates the client there "in the same way as at the token endpoint" (RFC 9126 section 2.1; HAIP 1.0 section
 *   4.3; draft-ietf-oauth-attestation-based-client-auth-12 sections 7.1 and 7.2: "the receiving server MUST ensure the
 *   following conditions and rules are met", for any request that carries the attestation; draft 07 had a section on
 *   the PAR endpoint, 6.4, which draft 08 dropped). The rejection is therefore judged at the pushed
 *   authorization request: a Provider that accepts it and refuses only the token request has accepted the fault once.
 * - The status of a WIA (`wia-status`, or a fault that leaves the Provider without a status reference, `beforeIssuing`)
 *   is to be checked "before issuing" (ISSU_21), which no specification ties to one endpoint: every request of the
 *   issuance from the first that carries the WIA up to the credential request counts. Those are the pushed authorization
 *   request, the authorization request that follows it (the Authorization Server may refuse the client there, with an
 *   error redirect, once it has read the status), the token request, the nonce request and the credential request.
 * - The KA and the key proof travel in the credential request.
 * - A fault of the pushed authorization request or of the authorization request must end the grant: no code, or no
 *   token for the code (RFC 9126 section 2.1 has the request validated when it is pushed; a Provider that refuses it at
 *   the authorization or token endpoint still issues no token).
 * - `token-request.pre-authorized-code-other-offer` redeems a valid code of another offer; the fault is the
 *   configuration its credential request then asks for.
 */
export function faultRequests(fault: string, grant: IssuanceGrant): IssuanceRequest[] | undefined {
  // A session fault names its request. For a DPoP proof at the pushed authorization request that is the pushed request
  // itself: the Authorization Server "MUST check the provided DPoP proof JWT" there (RFC 9449 section 10.1).
  if (fault in SESSION_FAULTS) return [SESSION_FAULTS[fault as SessionFaultId].request];
  if (fault in CREDENTIAL_REQUEST_FAULTS) return ['credential'];
  if (fault in GRANT_FAULTS) {
    if (fault === 'token-request.pre-authorized-code-other-offer') return ['credential'];
    // A fault of the authorization request itself: the pushed authorization request before it is valid.
    if (
      fault === 'authorization.no-par' ||
      fault === 'authorization.request-uri-expired' ||
      fault === 'authorization.request-uri-forged' ||
      fault === 'authorization.client-id-other' ||
      fault === 'authorization.client-id-missing'
    ) {
      return ['authorization', 'token'];
    }
    return GRANT_FAULTS[fault as GrantFaultId].point === 'authorization' ? ['par', 'authorization', 'token'] : ['token'];
  }
  if (fault in ISSUER_FAULTS) {
    const info: IssuerFaultInfo = ISSUER_FAULTS[fault as IssuerFaultId];
    if (info.point === 'ka' || info.point === 'proof') return ['credential'];
    const pushed = grant === 'authorization_code';
    if (info.target === 'wia-status' || info.beforeIssuing) return [...(pushed ? (['par', 'authorization'] as const) : []), 'token', 'nonce', 'credential'];
    return pushed ? ['par'] : ['token'];
  }
  return undefined;
}

/** The request a `token-reuse` step repeats with the artifact of an earlier step. */
export const REUSED_ARTIFACT_REQUESTS: Record<ReusedArtifact, IssuanceRequest> = {
  'authorization-code': 'token',
  'pre-authorized-code': 'token',
  'par-request-uri': 'authorization',
  'refresh-token': 'refresh',
  'transaction-id': 'deferred',
  'dpop-proof': 'credential',
  'access-token': 'credential',
  'refresh-token-rotated': 'refresh',
  proof: 'credential',
};
