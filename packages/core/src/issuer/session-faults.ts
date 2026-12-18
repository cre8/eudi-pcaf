// The named faults of issue 25 (issuer harness design section 6.2): the point `dpop` (DPoP proofs and the access token
// they bind, `PP_WS_SM_TokenBinding`, and the refresh grant of `PP_WS_IA_Reissuance`), the batch faults of the point
// `proof` (`PP_WS_IA_Batch`), the point `encoding` (`PP_WS_SH_Encoding`), and the encryption, deferred and
// notification faults of the point `credential-request` (`PP_WS_SH_Encryption`, `PP_WS_IA_Deferred`,
// `PP_WS_IA_Notification`). Each one is applied after a valid build of the request and must fail exactly its `target`
// check of the reference validator (`validateSessionRequest`, packages/validator/src/issuer-session.ts) and no other
// (section 7, level 1). The implementations are in packages/issuer-wallet/src/session-faults.ts.
//
// Kept apart from `ISSUER_FAULTS` (./faults.ts) and the faults of the other issuer areas, so each area's catalogue
// stays a file of its own.
import type { IssuerRequestCheck } from './checks';

/**
 * The checks of the reference validator over what the Conformance Wallet sends after the token response, in the order
 * it evaluates them:
 *
 * - `access-token`: a request to a resource of the Credential Issuer presents, in its `Authorization` header, an access
 *   token the Authorization Server issued (RFC 6750 section 3; OpenID4VCI 1.0 sections 8.3.1.1, 9.3 and 11.3). Whether
 *   it is presented as DPoP-bound, and with the key it is bound to, is `dpop-binding`. A token in the query of the
 *   request URL is not presented: FAPI 2.0 Security Profile section 5.3.4, "shall not accept access tokens in the query
 *   parameters stated in Section 2.3 of [RFC6750]".
 * - `dpop-proof`: a `DPoP` header with one well-formed DPoP proof (RFC 9449 section 4.2): `typ` `dpop+jwt`, an
 *   asymmetric `alg`, a public `jwk`, a valid signature, `htm` and `htu` of the request, `iat` within the window, a
 *   `jti` not used before, `ath` of the access token it presents, and the server's `nonce` where the server sent one.
 * - `dpop-binding`: the access token is presented with the scheme `DPoP`, and the proof's key is the key the token is
 *   bound to (RFC 9449 sections 6 and 7.1); for the token request of the authorization code flow, the key of the DPoP
 *   proof of its pushed authorization request (section 10.1); for a pushed authorization request that carries both a
 *   DPoP proof and `dpop_jkt`, the thumbprint the parameter names is that of the key of the proof (section 10.1).
 * - `refresh-token`: the refresh request carries a refresh token the Authorization Server issued to this client, which
 *   it has not replaced by a later one and which has not expired (RFC 6749 sections 5.2 and 6).
 * - `proof-batch`: the proofs of the credential request are at most `batch_size` and each is signed by a key of its own
 *   (OpenID4VCI 1.0 section 8.2; ISSU_35).
 * - `request-encoding`: the request body is what its `Content-Type` says, parses, stays within 1 MB and nests JSON at
 *   most 32 levels deep.
 * - `request-encryption`: a credential request that is a JWE decrypts with a key the Credential Issuer advertises; one
 *   in the clear carries no `credential_response_encryption` and goes to a Credential Issuer that does not require
 *   encrypted requests (OpenID4VCI 1.0 sections 8.2 and 10).
 * - `response-encryption`: `credential_response_encryption` names an `enc` (and `alg` of its `jwk`) the Credential
 *   Issuer advertises, and its `jwk` is a public key on its curve (OpenID4VCI 1.0 section 8.2).
 * - `notification-request`: a `notification_id` the credential response issued and one of the three events
 *   (OpenID4VCI 1.0 section 11.1).
 * - `deferred-request`: a `transaction_id` the credential response to this access token issued and not yet redeemed
 *   (section 9.1).
 * - `access-token-validity`: the access token is presented before its `expires_in` has passed (RFC 6750 section 3.1).
 */
export const SESSION_CHECKS = [
  'access-token',
  'dpop-proof',
  'dpop-binding',
  'refresh-token',
  'proof-batch',
  'request-encoding',
  'request-encryption',
  'response-encryption',
  'notification-request',
  'deferred-request',
  'access-token-validity',
] as const;

export type SessionCheck = (typeof SESSION_CHECKS)[number];

/** Where a session fault is applied. */
export type SessionFaultPoint = 'dpop' | 'proof' | 'encoding' | 'credential-request' | 'token-request';

/** The request of the step the fault changes. */
export type SessionFaultTarget = 'credential' | 'token' | 'refresh' | 'notification' | 'deferred' | 'par';

export interface SessionFaultInfo {
  point: SessionFaultPoint;
  /** The request the fault changes. */
  request: SessionFaultTarget;
  /** The check it must fail; a check of `ISSUER_REQUEST_CHECKS` where the fault breaks a proof. */
  target: SessionCheck | IssuerRequestCheck;
  /** The difference from the valid request, as the FCAF scenario words it (after "except that"). */
  text: string;
  /** The catalogue objectives (`issuer-test-catalogue.md` section 5.1) whose stimulus the fault is. */
  testCases: string[];
  /** The fault applies only where the Provider sends `DPoP-Nonce` (ICS-13.dpop_nonce). */
  requiresDpopNonce?: true;
  /**
   * The client waits after the token response before it sends the faulty request: `expires_in`, plus the `T_skew` the
   * Provider declares (ICS-14), plus these seconds. A lifetime the Provider enforces cannot be moved by the suite the way
   * a time value it writes can (catalogue section 3.5, "declared value plus one hour"), so the step waits it out; past
   * the declared tolerance by a minute, the token has expired under any tolerance the Provider declares.
   */
  waitsAfterExpiry?: number;
  /** The fault needs the session of an earlier step of the test case (another Wallet Unit's access token). */
  needsOtherSession?: true;
  // Catalogue section 8.6 (tokens, DPoP and grants):
  /**
   * The fault presents the access token of the session of another Wallet Unit, which an earlier step of the test case
   * obtained, at the request it targets (`access-token.foreign`, `notification.id-foreign`).
   */
  foreignAccessToken?: true;
  /**
   * The fault sends again the DPoP proof of an earlier request of the same kind of the test case (same endpoint, same
   * method), unchanged.
   */
  replaysDpopProof?: true;
  /** The fault applies in this grant only (the pushed authorization request exists in the authorization code flow only). */
  grant?: 'authorization_code';
  /**
   * The client waits before the request the fault targets until a lifetime has passed, plus the `T_skew` the Provider
   * declares (ICS-14), plus one minute: the `c_nonce` (ICS-14.c_nonce; the nonce is fetched first, the token request
   * follows the wait), or the refresh token (ICS-14.refresh_token). A step that would wait longer than the run allows,
   * or whose lifetime the ICS does not declare, is NOT APPLICABLE.
   */
  waitsOut?: 'c_nonce' | 'refresh-token';
  /**
   * The fault applies only where the Credential Issuer metadata says that credential requests must be encrypted
   * (`credential_request_encryption.encryption_required` true).
   */
  requiresEncryptionRequired?: true;
  /**
   * No specification has the Provider refuse the request (`INFO` in the catalogue); the reference validator, which is
   * as strict as a hardened Provider, still fails `target`.
   */
  recorded?: true;
  /**
   * The fault moves the `iat` of a DPoP proof out of the acceptance window and applies only where the Provider uses no
   * DPoP server nonce (ICS-13.dpop_nonce other than Yes). RFC 9449 section 4.3, item 11, has the creation time of a
   * proof "determined by either the iat claim or a server managed timestamp via the nonce claim", so a Provider that
   * times proofs by its nonce need not look at `iat`; without a nonce, `iat` is the only creation time there is
   * (section 11.1: "servers MUST only accept DPoP proofs for a limited time after their creation"). A step with such a
   * fault is NOT APPLICABLE for a Provider that declares a DPoP server nonce (issuer catalogue section 8.8).
   */
  timedByIat?: true;
}

const TB = 'PP_WS_SM_TokenBinding';
const BATCH = 'PP_WS_IA_Batch';
const ENC = 'PP_WS_SH_Encoding';
const CRYPT = 'PP_WS_SH_Encryption';
const DEF = 'PP_WS_IA_Deferred';
const NOT = 'PP_WS_IA_Notification';

const REI = 'PP_WS_IA_Reissuance';
const POP = 'PP_WS_SM_ProofOfPossession';

const dpop = (target: SessionCheck, text: string, ...testCases: string[]): SessionFaultInfo => ({ point: 'dpop', request: 'credential', target, text, testCases });

/** How the texts name the request of each target. */
const REQUEST_NAMES: Record<SessionFaultTarget, string> = {
  credential: 'credential request',
  token: 'token request',
  refresh: 'refresh request (the token request with `grant_type` `refresh_token`)',
  notification: 'notification request',
  deferred: 'deferred credential request',
  par: 'pushed authorization request',
};

/**
 * The binding faults of a DPoP proof (RFC 9449 section 4.3, items 8, 9 and 12, and section 7.1), which `dpop.*` applies
 * to the credential request: the same change at another request of the session.
 */
const DPOP_BINDINGS = {
  missing: { target: 'dpop-proof', text: (request: string) => `its ${request} carries no \`DPoP\` header` },
  'other-key': {
    target: 'dpop-binding',
    text: (request: string) => `the DPoP proof of its ${request} is signed with a newly generated P-256 key, carried in its \`jwk\` header, instead of the key the access token is bound to`,
  },
  'htm-wrong': { target: 'dpop-proof', text: (request: string) => `the \`htm\` claim of the DPoP proof of its ${request} is \`GET\`` },
  'htu-wrong': { target: 'dpop-proof', text: (request: string) => `the \`htu\` claim of the DPoP proof of its ${request} is the URL of the request with the path segment \`/other\` appended` },
  'ath-missing': { target: 'dpop-proof', text: (request: string) => `the DPoP proof of its ${request} carries no \`ath\` claim` },
  'ath-wrong': { target: 'dpop-proof', text: (request: string) => `the \`ath\` claim of the DPoP proof of its ${request} is the hash of another value than the access token` },
} as const satisfies Record<string, { target: SessionCheck; text: (request: string) => string }>;

export type DpopBinding = keyof typeof DPOP_BINDINGS;

/** The faults `dpop.<request>-<binding>` of one request other than the credential request. */
function dpopAt<R extends Exclude<SessionFaultTarget, 'credential'>, B extends DpopBinding>(request: R, bindings: readonly B[], testCase: string, extra: Partial<SessionFaultInfo> = {}) {
  return Object.fromEntries(
    bindings.map((binding) => [
      `dpop.${request}-${binding}`,
      { point: 'dpop', request, target: DPOP_BINDINGS[binding].target, text: DPOP_BINDINGS[binding].text(REQUEST_NAMES[request]), testCases: [testCase], ...extra } satisfies SessionFaultInfo,
    ]),
  ) as { [K in `dpop.${R}-${B}`]: SessionFaultInfo };
}

/** The request and the binding of a fault `dpop.<request>-<binding>`; undefined for any other fault. */
export function dpopBindingOf(fault: string): { request: SessionFaultTarget; binding: DpopBinding } | undefined {
  const match = /^dpop\.(token|refresh|notification|deferred|par)-(.+)$/.exec(fault);
  return match && match[2] in DPOP_BINDINGS ? { request: match[1] as SessionFaultTarget, binding: match[2] as DpopBinding } : undefined;
}

/**
 * The faults of the DPoP proof itself (RFC 9449 section 4.3, items 2 to 7 and 11), which `dpop.signature-bitflip` to
 * `dpop.jti-missing` and `dpop.iat-stale` apply to the credential request: the same change at another request of the
 * session (issuer catalogue section 8.8). Each fails `dpop-proof` and nothing else: the claims `htm`, `htu` and, at a
 * resource, `ath` are those of the valid request, and where the proof is signed, the DPoP key of the session signs it.
 */
const DPOP_INTEGRITIES = {
  'signature-bitflip': (request: string) => `one bit of the signature value of the DPoP proof of its ${request} is flipped`,
  'alg-none': (request: string) => `the DPoP proof of its ${request} is an unsecured JWT with \`alg\` \`none\` and an empty signature`,
  hs256: (request: string) => `the DPoP proof of its ${request} is protected with \`HS256\`, keyed with the PEM encoding of the public key in its \`jwk\` header`,
  'typ-jwt': (request: string) => `the \`typ\` header of the DPoP proof of its ${request} is \`JWT\``,
  'jwk-private': (request: string) => `the \`jwk\` header of the DPoP proof of its ${request} also carries the private key member \`d\` of the DPoP key`,
  'jwk-missing': (request: string) => `the DPoP proof of its ${request} carries no \`jwk\` header`,
  'iat-future': (request: string) => `the \`iat\` claim of the DPoP proof of its ${request} is the current time plus \`T_skew\` plus one hour`,
  'iat-stale': (request: string) => `the \`iat\` claim of the DPoP proof of its ${request} is the current time minus \`T_proof\` minus \`T_skew\` minus one hour`,
  'iat-missing': (request: string) => `the DPoP proof of its ${request} carries no \`iat\` claim`,
  'jti-missing': (request: string) => `the DPoP proof of its ${request} carries no \`jti\` claim`,
} as const satisfies Record<string, (request: string) => string>;

export type DpopIntegrity = keyof typeof DPOP_INTEGRITIES;

/** The integrity faults in the order the test cases send them. */
export const DPOP_INTEGRITY_IDS = Object.keys(DPOP_INTEGRITIES) as DpopIntegrity[];

/** The faults `dpop.<request>-<integrity>` of one request other than the credential request. */
function dpopIntegrityAt<R extends Exclude<SessionFaultTarget, 'credential'>>(request: R, testCase: string, extra: Partial<SessionFaultInfo> = {}) {
  return Object.fromEntries(
    DPOP_INTEGRITY_IDS.map((integrity) => [
      `dpop.${request}-${integrity}`,
      {
        point: 'dpop',
        request,
        target: 'dpop-proof',
        text: DPOP_INTEGRITIES[integrity](REQUEST_NAMES[request]),
        testCases: [testCase],
        ...(integrity === 'iat-future' || integrity === 'iat-stale' ? { timedByIat: true as const } : {}),
        ...extra,
      } satisfies SessionFaultInfo,
    ]),
  ) as { [K in `dpop.${R}-${DpopIntegrity}`]: SessionFaultInfo };
}

/** The request and the change of a fault `dpop.<request>-<integrity>`; undefined for any other fault. */
export function dpopIntegrityOf(fault: string): { request: SessionFaultTarget; integrity: DpopIntegrity } | undefined {
  const match = /^dpop\.(token|refresh|notification|deferred|par)-(.+)$/.exec(fault);
  return match && match[2] in DPOP_INTEGRITIES ? { request: match[1] as SessionFaultTarget, integrity: match[2] as DpopIntegrity } : undefined;
}

/** A fault of the access token a request to a resource presents (RFC 6750 section 3; OpenID4VCI 1.0 section 8.3.1.1). */
const ACCESS_TOKENS = {
  missing: (request: string) => `its ${request} carries no \`Authorization\` header, and so no access token; its DPoP proof is the valid one for the access token of the session`,
  random: (request: string) =>
    `its ${request} presents, with the scheme \`DPoP\`, a random value of 32 octets (base64url) the Authorization Server never issued, instead of its access token; the \`ath\` of its DPoP proof is the hash of the value it presents`,
  tampered: (request: string) =>
    `the access token its ${request} presents is the one the token response issued with one character in its middle replaced by another one; the \`ath\` of its DPoP proof is the hash of the value it presents`,
} as const;

export type AccessTokenChange = keyof typeof ACCESS_TOKENS;

function accessTokenAt<R extends 'deferred' | 'notification'>(request: R, testCase: string) {
  return Object.fromEntries(
    (Object.keys(ACCESS_TOKENS) as AccessTokenChange[]).map((change) => [
      `access-token.${request}-${change}`,
      { point: 'credential-request', request, target: 'access-token', text: ACCESS_TOKENS[change](REQUEST_NAMES[request]), testCases: [testCase] } satisfies SessionFaultInfo,
    ]),
  ) as { [K in `access-token.${R}-${AccessTokenChange}`]: SessionFaultInfo };
}

/** The request and the change of an access token fault (`access-token.random`, `access-token.deferred-missing`, ...). */
export function accessTokenChangeOf(fault: string): { request: SessionFaultTarget; change: AccessTokenChange } | undefined {
  const match = /^access-token\.(?:(deferred|notification)-)?(missing|random|tampered)$/.exec(fault);
  return match ? { request: (match[1] ?? 'credential') as SessionFaultTarget, change: match[2] as AccessTokenChange } : undefined;
}

const expired = (request: 'deferred' | 'notification', testCase: string): SessionFaultInfo => ({
  point: 'credential-request',
  request,
  target: 'access-token-validity',
  text: `its ${REQUEST_NAMES[request]} is sent once the \`expires_in\` of the access token, plus the \`T_skew\` the Provider declares, plus one minute has passed`,
  testCases: [testCase],
  waitsAfterExpiry: 60,
});

export const SESSION_FAULTS = {
  // DPoP at the credential endpoint, the resource the access token is for (RFC 9449 section 7).
  'dpop.missing': dpop('dpop-proof', 'its credential request presents the access token with the scheme `DPoP` but carries no `DPoP` header', `${TB}_002_UF`),
  'dpop.bearer': dpop('dpop-binding', 'its credential request presents the DPoP-bound access token with the scheme `Bearer` (`Authorization: Bearer …`), with its valid DPoP proof', `${TB}_002_UF`),
  'dpop.other-key': dpop(
    'dpop-binding',
    'the DPoP proof of its credential request is signed with a newly generated P-256 key, carried in its `jwk` header, instead of the key the access token is bound to',
    `${TB}_003_UF`,
  ),
  'dpop.htm-wrong': dpop('dpop-proof', 'the `htm` claim of the DPoP proof of its credential request is `GET`', `${TB}_004_UF`),
  'dpop.htu-wrong': dpop('dpop-proof', 'the `htu` claim of the DPoP proof of its credential request is the credential endpoint URL with the path segment `/other` appended', `${TB}_004_UF`),
  'dpop.ath-missing': dpop('dpop-proof', 'the DPoP proof of its credential request carries no `ath` claim', `${TB}_004_UF`),
  'dpop.ath-wrong': dpop('dpop-proof', 'the `ath` claim of the DPoP proof of its credential request is the hash of another value than the access token', `${TB}_004_UF`),
  'dpop.iat-stale': dpop('dpop-proof', 'the `iat` claim of the DPoP proof of its credential request is the current time minus `T_proof` minus `T_skew` minus one hour', `${TB}_004_UF`),
  'dpop.nonce-omitted': {
    point: 'dpop',
    request: 'token',
    target: 'dpop-proof',
    text: 'the DPoP proof of its token request carries no `nonce` claim, and the Conformance Wallet does not retry with the `DPoP-Nonce` before the first answer',
    testCases: [`${TB}_006_UF`],
    requiresDpopNonce: true,
  },
  'access-token.expired': {
    point: 'credential-request',
    request: 'credential',
    target: 'access-token-validity',
    text: 'its credential request is sent once the `expires_in` of the access token, plus the `T_skew` the Provider declares, plus one minute has passed',
    testCases: [`${TB}_007_UF`],
    waitsAfterExpiry: 60,
  },

  // Batch issuance: the proofs of one credential request (OpenID4VCI 1.0 section 8.2).
  'batch.over-size': {
    point: 'proof',
    request: 'credential',
    target: 'proof-batch',
    text: 'its credential request carries `batch_size` + 1 key proofs, each signed by another key of one KA that attests `batch_size` + 1 keys',
    testCases: [`${BATCH}_003_UF`],
  },
  'batch.one-bad-proof': {
    point: 'proof',
    request: 'credential',
    target: 'proof-signature',
    text: 'one bit of the signature value of the second of its `batch_size` key proofs is flipped',
    testCases: [`${BATCH}_004_UF`],
  },
  'batch.same-key-twice': {
    point: 'proof',
    request: 'credential',
    target: 'proof-batch',
    text: 'the first two of its `batch_size` key proofs are signed by the same attested key',
    testCases: [`${BATCH}_005_UF`],
  },

  // Encoding at the token and credential endpoints (RFC 8725; OWASP API4).
  'encoding.truncated-json': {
    point: 'encoding',
    request: 'credential',
    target: 'request-encoding',
    text: 'the body of its credential request is its JSON truncated after half of its characters',
    testCases: [`${ENC}_001_UF`, `${ENC}_006_UF`],
  },
  'encoding.text-plain': {
    point: 'encoding',
    request: 'credential',
    target: 'request-encoding',
    text: 'its credential request is sent with `Content-Type: text/plain`',
    testCases: [`${ENC}_001_UF`],
  },
  'encoding.token-text-plain': {
    point: 'encoding',
    request: 'token',
    target: 'request-encoding',
    text: 'its token request is sent with `Content-Type: text/plain`',
    testCases: [`${ENC}_001_UF`],
  },
  'encoding.two-part-jwt': {
    point: 'encoding',
    request: 'token',
    target: 'wia-format',
    text: 'the WIA in the `OAuth-Client-Attestation` header of its token request is a JWT of two parts, header and payload, without the signature part and its separator',
    testCases: [`${ENC}_001_UF`],
  },
  'encoding.dpop-two-part-jwt': {
    point: 'encoding',
    request: 'token',
    target: 'dpop-proof',
    text: 'the DPoP proof of its token request is a JWT of two parts, header and payload, without the signature part and its separator',
    testCases: [`${ENC}_001_UF`],
  },
  'encoding.oversized': {
    point: 'encoding',
    request: 'credential',
    target: 'request-encoding',
    text: 'its credential request additionally carries a member `padding` whose value is a string of 10 MiB',
    testCases: [`${ENC}_002_UF`],
  },
  'encoding.deep-nesting': {
    point: 'encoding',
    request: 'credential',
    target: 'request-encoding',
    text: 'its credential request additionally carries a member `nested` whose value is an array nested 10 000 levels deep',
    testCases: [`${ENC}_002_UF`],
  },

  // Credential response encryption (OpenID4VCI 1.0 sections 8.2, 10).
  'encryption.alg-unsupported': {
    point: 'credential-request',
    request: 'credential',
    target: 'response-encryption',
    text: 'the `jwk` of its `credential_response_encryption` is an RSA key with `alg` `RSA-OAEP-256`, which the Credential Issuer does not advertise',
    testCases: [`${CRYPT}_002_UF`],
  },
  'encryption.enc-unsupported': {
    point: 'credential-request',
    request: 'credential',
    target: 'response-encryption',
    text: 'the `enc` of its `credential_response_encryption` is `A128CBC-HS256`, which the Credential Issuer does not advertise',
    testCases: [`${CRYPT}_002_UF`],
  },
  'encryption.off-curve-jwk': {
    point: 'credential-request',
    request: 'credential',
    target: 'response-encryption',
    text: 'the `jwk` of its `credential_response_encryption` holds coordinates that are not a point on P-256',
    testCases: [`${CRYPT}_003_UF`],
  },

  // Notification endpoint (OpenID4VCI 1.0 section 11).
  'notification.id-unknown': {
    point: 'credential-request',
    request: 'notification',
    target: 'notification-request',
    text: 'the `notification_id` of its notification request is a random value the credential response did not issue',
    testCases: [`${NOT}_002_UF`],
  },
  'notification.event-unknown': {
    point: 'credential-request',
    request: 'notification',
    target: 'notification-request',
    text: 'the `event` of its notification request is `foo`',
    testCases: [`${NOT}_002_UF`],
  },

  // Deferred credential endpoint (OpenID4VCI 1.0 section 9).
  'deferred.transaction-id-unknown': {
    point: 'credential-request',
    request: 'deferred',
    target: 'deferred-request',
    text: 'the `transaction_id` of its deferred credential request is a random value the credential response did not issue',
    testCases: [`${DEF}_002_UF`],
  },
  'deferred.access-token-foreign': {
    point: 'credential-request',
    request: 'deferred',
    target: 'deferred-request',
    text: 'its deferred credential request presents, with a DPoP proof of its key, the access token of the session of another Wallet Unit, not the one the `transaction_id` was issued to',
    testCases: [`${DEF}_003_UF`],
    needsOtherSession: true,
  },

  // Catalogue section 8.6 (tokens, DPoP and grants after the coverage audit).

  // The access token itself, at the credential endpoint (RFC 6750 section 3; OpenID4VCI 1.0 section 8.3.1.1).
  'access-token.missing': { point: 'credential-request', request: 'credential', target: 'access-token', text: ACCESS_TOKENS.missing(REQUEST_NAMES.credential), testCases: [`${TB}_008_UF`, `${ENC}_006_UF`] },
  'access-token.random': { point: 'credential-request', request: 'credential', target: 'access-token', text: ACCESS_TOKENS.random(REQUEST_NAMES.credential), testCases: [`${TB}_008_UF`] },
  'access-token.tampered': { point: 'credential-request', request: 'credential', target: 'access-token', text: ACCESS_TOKENS.tampered(REQUEST_NAMES.credential), testCases: [`${TB}_008_UF`] },
  'access-token.foreign': {
    point: 'credential-request',
    request: 'credential',
    target: 'dpop-binding',
    text: 'its credential request presents the access token the Authorization Server issued to the session of another Wallet Unit, with a DPoP proof of its own DPoP key whose `ath` is the hash of that token',
    testCases: [`${TB}_008_UF`],
    foreignAccessToken: true,
  },
  // The same at the deferred credential endpoint and the notification endpoint (OpenID4VCI 1.0 sections 9.3 and 11.3).
  ...accessTokenAt('deferred', `${DEF}_004_UF`),
  'access-token.deferred-expired': expired('deferred', `${DEF}_004_UF`),
  ...accessTokenAt('notification', `${NOT}_004_UF`),
  'access-token.notification-expired': expired('notification', `${NOT}_004_UF`),
  'notification.id-foreign': {
    point: 'credential-request',
    request: 'notification',
    target: 'notification-request',
    text: 'its notification request is sent by another Wallet Unit, with the access token and the DPoP key of that unit\'s own session, and carries the `notification_id` the credential response of the first session issued',
    testCases: [`${NOT}_004_UF`],
    needsOtherSession: true,
    recorded: true,
  },

  // The DPoP proof itself, at the credential endpoint (RFC 9449 section 4.3, items 2 to 7 and 11).
  'dpop.signature-bitflip': dpop('dpop-proof', 'one bit of the signature value of the DPoP proof of its credential request is flipped', `${TB}_009_UF`),
  'dpop.alg-none': dpop('dpop-proof', 'the DPoP proof of its credential request is an unsecured JWT with `alg` `none` and an empty signature', `${TB}_009_UF`),
  'dpop.hs256': dpop('dpop-proof', 'the DPoP proof of its credential request is protected with `HS256`, keyed with the PEM encoding of the public key in its `jwk` header', `${TB}_009_UF`),
  'dpop.typ-jwt': dpop('dpop-proof', 'the `typ` header of the DPoP proof of its credential request is `JWT`', `${TB}_009_UF`),
  'dpop.jwk-private': dpop('dpop-proof', 'the `jwk` header of the DPoP proof of its credential request also carries the private key member `d` of the DPoP key', `${TB}_009_UF`),
  'dpop.jwk-missing': dpop('dpop-proof', 'the DPoP proof of its credential request carries no `jwk` header', `${TB}_009_UF`),
  'dpop.iat-future': dpop('dpop-proof', 'the `iat` claim of the DPoP proof of its credential request is the current time plus `T_skew` plus one hour', `${TB}_010_UF`),
  'dpop.iat-missing': dpop('dpop-proof', 'the DPoP proof of its credential request carries no `iat` claim', `${TB}_010_UF`),
  'dpop.jti-missing': dpop('dpop-proof', 'the DPoP proof of its credential request carries no `jti` claim', `${TB}_010_UF`),

  // The DPoP proof at the token endpoint (RFC 9449 section 5), where no access token and no bound key exist yet.
  ...dpopAt('token', ['missing'] as const, `${TB}_011_UF`),
  // Also the stimulus of the error response judged in `PP_WS_SH_Encoding_006_UF` (catalogue section 8.7).
  ...dpopAt('token', ['htm-wrong'] as const, `${TB}_011_UF`, { testCases: [`${TB}_011_UF`, `${ENC}_006_UF`] }),
  ...dpopAt('token', ['htu-wrong'] as const, `${TB}_011_UF`),
  'dpop.token-jti-replayed': {
    point: 'dpop',
    request: 'token',
    target: 'dpop-proof',
    text: 'the DPoP proof of its token request is the DPoP proof of the token request of the earlier step, unchanged (same `jti`, `htm` and `htu`)',
    testCases: [`${TB}_011_UF`],
    replaysDpopProof: true,
    recorded: true,
  },
  // At the pushed authorization request endpoint, and the key it binds the authorization code to (RFC 9449 section 10.1).
  ...dpopAt('par', ['htm-wrong', 'htu-wrong'] as const, `${TB}_012_UF`, { grant: 'authorization_code' }),
  'dpop.token-other-key': {
    point: 'dpop',
    request: 'token',
    target: 'dpop-binding',
    text: 'the DPoP proof of its token request is signed with a newly generated P-256 key, carried in its `jwk` header, instead of the key of the DPoP proof of its pushed authorization request',
    testCases: [`${TB}_012_UF`],
    grant: 'authorization_code',
  },
  // At the refresh request (RFC 9449 section 5), the deferred credential endpoint and the notification endpoint (section 7.1).
  ...dpopAt('refresh', ['missing', 'htm-wrong', 'htu-wrong'] as const, `${REI}_009_UF`),
  'dpop.refresh-jti-replayed': {
    point: 'dpop',
    request: 'refresh',
    target: 'dpop-proof',
    text: 'the DPoP proof of its refresh request is the DPoP proof of the refresh request of the earlier step, unchanged (same `jti`, `htm` and `htu`)',
    testCases: [`${REI}_009_UF`],
    replaysDpopProof: true,
    recorded: true,
  },
  ...dpopAt('deferred', ['missing', 'other-key', 'htm-wrong', 'htu-wrong', 'ath-missing', 'ath-wrong'] as const, `${DEF}_005_UF`),
  ...dpopAt('notification', ['missing', 'other-key', 'htm-wrong', 'htu-wrong', 'ath-missing', 'ath-wrong'] as const, `${NOT}_005_UF`),
  'dpop.notification-jti-replayed': {
    point: 'dpop',
    request: 'notification',
    target: 'dpop-proof',
    text: 'the DPoP proof of its notification request is the DPoP proof of the notification request of the earlier step, unchanged (same `jti`, `htm`, `htu` and `ath`)',
    testCases: [`${NOT}_005_UF`],
    replaysDpopProof: true,
    recorded: true,
  },

  // The refresh grant (RFC 6749 sections 5.2 and 6): the refresh token, and the client authentication of the request.
  'refresh.token-unknown': {
    point: 'token-request',
    request: 'refresh',
    target: 'refresh-token',
    text: 'the `refresh_token` of its refresh request is a random value of 32 octets (base64url) the Authorization Server never issued',
    testCases: [`${REI}_006_UF`],
  },
  'refresh.token-expired': {
    point: 'token-request',
    request: 'refresh',
    target: 'refresh-token',
    text: 'its refresh request is sent once the lifetime of a refresh token the Provider declares (ICS-14.refresh_token), plus the `T_skew` it declares, plus one minute has passed',
    testCases: [`${REI}_006_UF`],
    waitsOut: 'refresh-token',
  },
  'refresh.client-attestation-missing': {
    point: 'token-request',
    request: 'refresh',
    target: 'wia-format',
    text: 'its refresh request carries neither an `OAuth-Client-Attestation` nor an `OAuth-Client-Attestation-PoP` header',
    testCases: [`${REI}_008_UF`],
  },
  'refresh.wia-pop-missing': {
    point: 'token-request',
    request: 'refresh',
    target: 'wia-pop',
    text: 'its refresh request carries the WIA but no `OAuth-Client-Attestation-PoP` header',
    testCases: [`${REI}_008_UF`],
  },

  // Credential request encryption (OpenID4VCI 1.0 sections 8.2 and 10).
  'encryption.request-jwe-corrupted': {
    point: 'credential-request',
    request: 'credential',
    target: 'request-encryption',
    text: 'one bit of the authentication tag of the JWE that carries its credential request is flipped, so the JWE does not decrypt',
    testCases: [`${CRYPT}_004_UF`],
  },
  'encryption.request-in-clear': {
    point: 'credential-request',
    request: 'credential',
    target: 'request-encryption',
    text: 'its credential request is sent in the clear (`application/json`), although it carries `credential_response_encryption`',
    testCases: [`${CRYPT}_004_UF`],
    recorded: true,
  },
  'encryption.request-not-encrypted': {
    point: 'credential-request',
    request: 'credential',
    target: 'request-encryption',
    text: 'its credential request is sent in the clear (`application/json`), without `credential_response_encryption`, to a Credential Issuer whose metadata says that credential requests must be encrypted (`credential_request_encryption.encryption_required` true)',
    testCases: [`${CRYPT}_004_UF`],
    requiresEncryptionRequired: true,
    recorded: true,
  },

  // The lifetime of a `c_nonce` (OpenID4VCI 1.0 section 13.8).
  'proof.nonce-expired': {
    point: 'proof',
    request: 'credential',
    target: 'proof-nonce',
    text: 'the `nonce` of its key proof is a `c_nonce` it fetched from the Nonce Endpoint before its token request and uses once the lifetime of a `c_nonce` the Provider declares (ICS-14.c_nonce), plus the `T_skew` it declares, plus one minute has passed',
    testCases: [`${POP}_015_UF`],
    waitsOut: 'c_nonce',
    recorded: true,
  },

  // Catalogue section 8.8 (the open items of the coverage audit).

  // The DPoP proof itself at every request other than the credential request (RFC 9449 section 4.3, items 2 to 7 and
  // 11; sections 5, 7.1 and 10.1).
  ...dpopIntegrityAt('token', `${TB}_014_UF`),
  ...dpopIntegrityAt('par', `${TB}_015_UF`, { grant: 'authorization_code' }),
  ...dpopIntegrityAt('refresh', `${REI}_010_UF`),
  ...dpopIntegrityAt('deferred', `${DEF}_006_UF`),
  ...dpopIntegrityAt('notification', `${NOT}_006_UF`),
  // RFC 9449 section 10.1: `dpop_jkt` and a DPoP proof at the pushed authorization request must name the same key.
  'dpop.par-jkt-mismatch': {
    point: 'dpop',
    request: 'par',
    target: 'dpop-binding',
    text: 'its pushed authorization request carries, besides its valid DPoP proof, the parameter `dpop_jkt` with the JWK SHA-256 Thumbprint of a newly generated P-256 key, not of the key of the proof',
    testCases: [`${TB}_015_UF`],
    grant: 'authorization_code',
  },
  // FAPI 2.0 Security Profile section 5.3.4: no access token from the query of the request URL (RFC 6750 section 2.3).
  'access-token.in-query': {
    point: 'credential-request',
    request: 'credential',
    target: 'access-token',
    text: 'its credential request carries no `Authorization` header and presents its access token in the query of the request URL instead (`access_token`, RFC 6750 section 2.3); its DPoP proof is the valid one for that access token',
    testCases: [`${TB}_008_UF`],
  },
} as const satisfies Record<string, SessionFaultInfo>;

/** `IssuanceAction.batchSize` for "as many proofs as the `batch_size` the ICS declares" (ICS-08.batch_size). */
export const ICS_BATCH_SIZE = 0;

export type SessionFaultId = keyof typeof SESSION_FAULTS;

export const SESSION_FAULT_IDS = Object.keys(SESSION_FAULTS) as SessionFaultId[];

export function isSessionFault(id: string): id is SessionFaultId {
  return id in SESSION_FAULTS;
}

export function sessionFaultInfo(id: SessionFaultId): SessionFaultInfo {
  const info = SESSION_FAULTS[id] as SessionFaultInfo | undefined;
  if (!info) throw new Error(`unknown session fault ${id}`);
  return info;
}
