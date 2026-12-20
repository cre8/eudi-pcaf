// A Relying Party's request as the reference Relying Party builds it, captured as the Conformance Wallet sees it, valid
// or with one request fault. Only the self-validation of the request-side checks uses it: the harness checks the
// requests the Relying Party under test sends, and never sends one itself.
import { createHash, randomBytes } from 'node:crypto';
import type { CapturedRequest, DcqlQuery, FaultId, Flow } from '@eudi-pcaf/core';
import { faultInfo } from '@eudi-pcaf/core';
import { CompactEncrypt, exportJWK, generateKeyPair } from 'jose';
import { base64url, signCompactJws } from './crypto';
import { flipBit, flipBitInSegment, resignJws } from './jose';
import { PID_NAMESPACE } from './mdoc';
import { type CertifiedKey, createRelyingPartyAccessCertificate, type TestPki } from './pki';
import { encodeTransactionData } from './queries';

/**
 * The `scope` value of `request.scope-with-dcql`: the self-validation declares it to the validator as an alias of a
 * DCQL query (OpenID4VP 1.0 section 5.5). No specification defines the value; the Conformance Wallet knows no alias.
 */
export const DCQL_SCOPE_ALIAS = 'eu.europa.ec.eudi.pid.1';

export interface RequestBuildOptions {
  pki: TestPki;
  flow: Flow;
  query: DcqlQuery;
  /** The registration certificate in `verifier_info`. */
  registrationCertificate: string;
  /** The Relying Party's base URL and, via the DC API, the Origin of its page. */
  baseUrl: string;
  /** Default: a new random value of 32 bytes. */
  nonce?: string;
  /** The public encryption key in `client_metadata`; default a new key. */
  encryptionJwk?: JsonWebKey & { kid?: string };
  fault?: FaultId;
  /**
   * Via redirects, how the Conformance Wallet retrieved the request object: also a second GET, a POST with
   * `wallet_nonce`, or a POST whose `wallet_metadata` also carried an encryption key (`post-encrypted`), which the
   * Relying Party answers with an encrypted request object, or a POST with a parameter it does not know (`post-unknown`).
   */
  requestUri?: 'twice' | 'post' | 'post-encrypted' | 'post-unknown';
  /** Via the DC API: a multi-signed request (OpenID4VP 1.0 Appendix A.3.2.2) with two signatures, instead of a signed one. */
  multiSigned?: boolean;
  /** The transaction data objects of the request's `transaction_data`; default none. */
  transactionData?: Record<string, unknown>[];
  /** The first credential query sets `require_cryptographic_holder_binding` to false (valid for a credential that is no PID). */
  unbound?: boolean;
  /** The entry of `verifier_info` carries `credential_ids` with the ids of the credential queries. */
  verifierInfoCredentialIds?: boolean;
}

/** Whether a request fault needs a multi-signed request, transaction data, or an encrypted request object to change. */
export const requestFaultNeeds = (fault: FaultId | undefined) => ({
  multiSigned: Boolean(fault?.startsWith('request.multisigned-')),
  transactionData: Boolean(fault?.startsWith('request.transaction-data-')),
  encrypted: Boolean(fault?.startsWith('request.request-object-')),
  post: fault === 'request.wallet-nonce-missing' || fault === 'request.wallet-nonce-other',
  unbound: fault === 'request.state-missing-unbound',
});

export interface BuiltRequest {
  captured: CapturedRequest;
  nonce: string;
  encryptionJwk: JsonWebKey & { kid?: string };
}

/** `x509_hash` Client Identifier of a base64 DER certificate (OpenID4VP 1.0 section 5.9.3). */
export const x509Hash = (certificateDer: Uint8Array) => `x509_hash:${base64url.encode(createHash('sha256').update(certificateDer).digest())}`;

const derOf = (key: CertifiedKey) => Buffer.from(key.certificate.der).toString('base64');

/** Builds a request in the form of the reference Relying Party, with `options.fault` applied. */
export async function buildRequest(options: RequestBuildOptions): Promise<BuiltRequest> {
  const { fault, flow, pki } = options;
  if (fault) {
    const info = faultInfo(fault);
    if (info.point !== 'request') throw new Error(`fault ${fault} does not apply to a request`);
    if (info.flow && info.flow !== flow) throw new Error(`fault ${fault} applies to the ${info.flow} flow`);
  }
  const needs = requestFaultNeeds(fault);
  const multiSigned = options.multiSigned ?? needs.multiSigned;
  const retrieval = needs.encrypted ? 'post-encrypted' : needs.post ? 'post' : options.requestUri;
  // A POST with a parameter the Relying Party does not know (`post-unknown`) is answered like any other POST.
  const posted = retrieval === 'post' || retrieval === 'post-encrypted' || retrieval === 'post-unknown';
  if (multiSigned && flow !== 'dc-api') throw new Error('a multi-signed request belongs to the DC API flow');
  const signer = fault === 'request.access-certificate-plain' ? pki.entities['AC-A'].signers.issuance : await accessCertificateOf(fault, pki, new URL(options.baseUrl).host);
  const x5c = [derOf(signer), ...(fault === 'request.x5c-anchor' ? [derOf(pki.entities['AC-A'].anchors.issuance)] : [])];
  const clientId = fault === 'request.client-id-other' ? x509Hash(randomBytes(64)) : x509Hash(signer.certificate.der);
  const nonce = fault === 'request.nonce-short' ? 'abc123' : (options.nonce ?? base64url.encode(randomBytes(32)));
  const encryptionJwk = options.encryptionJwk ?? (await newEncryptionKey());
  const query = structuredClone(options.query) as unknown as { credentials: Record<string, unknown>[] };
  const [first] = query.credentials;
  if (options.unbound ?? needs.unbound) first.require_cryptographic_holder_binding = false;
  const claims = () => (first.claims ?? []) as { id?: unknown; path: unknown; values?: unknown }[];
  const withClaimSets = () => {
    for (const [index, claim] of claims().entries()) claim.id = `c${index}`;
    first.claim_sets = [claims().map((claim) => claim.id)];
  };
  const dcql = query as unknown as Record<string, unknown>;
  switch (fault) {
    // The syntax of the DCQL query: each changes one member of the valid query.
    case 'request.dcql-credential-sets-empty':
      dcql.credential_sets = [];
      break;
    case 'request.dcql-options-empty':
      dcql.credential_sets = [{ options: [] }];
      break;
    case 'request.dcql-option-empty':
      dcql.credential_sets = [{ options: [[first.id], []] }];
      break;
    case 'request.dcql-options-unknown-id':
      dcql.credential_sets = [{ options: [[first.id], ['other']] }];
      break;
    case 'request.dcql-required-string':
      dcql.credential_sets = [{ options: [[first.id]], required: 'true' }];
      break;
    case 'request.dcql-multiple-string':
      first.multiple = 'false';
      break;
    case 'request.dcql-holder-binding-string':
      first.require_cryptographic_holder_binding = 'true';
      break;
    case 'request.dcql-meta-missing':
      delete first.meta;
      break;
    case 'request.dcql-vct-values-empty':
      first.meta = first.format === 'mso_mdoc' ? {} : { vct_values: [] };
      break;
    case 'request.dcql-vct-values-number':
      if (first.format !== 'dc+sd-jwt') throw new Error(`${fault} needs a credential query in SD-JWT VC format`);
      first.meta = { vct_values: [...((first.meta as { vct_values: unknown[] }).vct_values ?? []), 1] };
      break;
    case 'request.dcql-trusted-authorities-empty':
      first.trusted_authorities = [];
      break;
    case 'request.dcql-trusted-authorities-values-empty':
      first.trusted_authorities = [{ type: 'aki', values: [] }];
      break;
    case 'request.dcql-claims-empty':
      first.claims = [];
      break;
    case 'request.dcql-claim-duplicate':
      first.claims = [...claims(), structuredClone(claims()[0])];
      break;
    case 'request.dcql-path-negative':
      first.claims = [...claims(), { path: ['nationalities', -1] }];
      break;
    case 'request.dcql-path-empty':
      claims()[0].path = [];
      break;
    case 'request.dcql-values-empty':
      claims()[0].values = [];
      break;
    case 'request.dcql-values-object':
      claims()[0].values = [{ value: 'Mustermann' }];
      break;
    case 'request.dcql-claim-id-invalid':
      claims()[0].id = 'a b';
      break;
    case 'request.dcql-claim-id-duplicate':
      claims()[0].id = 'c0';
      claims()[1].id = 'c0';
      break;
    case 'request.dcql-claim-sets-without-id':
      withClaimSets();
      (first.claim_sets as unknown[][])[0].shift();
      delete claims()[0].id;
      break;
    case 'request.dcql-claim-sets-unknown-id':
      withClaimSets();
      (first.claim_sets as unknown[][]).push(['other']);
      break;
    case 'request.dcql-claim-sets-empty':
      withClaimSets();
      first.claim_sets = [];
      break;
    case 'request.unregistered-credential':
      query.credentials.push({ id: 'unregistered', format: 'dc+sd-jwt', meta: { vct_values: ['urn:rp-conformance:unregistered:1'] }, claims: [{ path: ['given_name'] }] });
      break;
    case 'request.dcql-duplicate-id':
      query.credentials.push(structuredClone(first));
      break;
    case 'request.holder-binding-false':
      first.require_cryptographic_holder_binding = false;
      break;
    case 'request.trusted-authorities-other': {
      const ski = pki.entities['CA-X'].anchors.issuance.certificate.subjectKeyIdentifier as string;
      for (const credential of query.credentials) credential.trusted_authorities = [{ type: 'aki', values: [Buffer.from(ski, 'hex').toString('base64url')] }];
      break;
    }
    case 'request.unregistered-claim': {
      const claims = (first.claims ?? []) as { path: (string | number | null)[] }[];
      // An attribute of the PID Rulebook that no default query requests, so the registration certificate does not list it.
      claims.push({ path: first.format === 'mso_mdoc' ? [PID_NAMESPACE, 'trust_anchor'] : ['trust_anchor'] });
      first.claims = claims;
      break;
    }
  }
  const dcApi = flow === 'dc-api';
  const origin = new URL(options.baseUrl).origin;
  const id = base64url.encode(randomBytes(8));
  const ids = query.credentials.map((credential) => credential.id);
  const registration: Record<string, unknown> = {
    format: 'registration_cert',
    data: await registrationCertificateOf(fault, options.registrationCertificate, pki),
    ...(options.verifierInfoCredentialIds ? { credential_ids: ids } : {}),
    ...(fault === 'request.verifier-info-credential-ids-empty' ? { credential_ids: [] } : {}),
    ...(fault === 'request.verifier-info-credential-ids-unknown' ? { credential_ids: [...ids, 'other'] } : {}),
  };
  const verifierInfo = fault === 'request.registration-certificate-missing' ? undefined : fault === 'request.verifier-info-object' ? registration : [registration];
  const transactionData = transactionDataOf(options.transactionData ?? (needs.transactionData ? [{ type: 'urn:rp-conformance:transaction-data:confirmation:1', credential_ids: [first.id], transaction_data_hashes_alg: ['sha-256'], text: 'Confirm the order 4711' }] : undefined), fault);
  const metadata: Record<string, unknown> = {
    jwks: { keys: [fault === 'request.enc-key-private' ? { ...encryptionJwk, d: base64url.encode(randomBytes(32)) } : encryptionJwk] },
    encrypted_response_enc_values_supported: fault === 'request.enc-values-one' ? ['A128GCM'] : ['A128GCM', 'A256GCM'],
    vp_formats_supported: {
      'dc+sd-jwt': {
        'sd-jwt_alg_values': fault === 'request.vp-formats-es256k' ? ['ES256', 'ES256K'] : ['ES256'],
        'kb-jwt_alg_values': ['ES256'],
      },
      mso_mdoc: { issuerauth_alg_values: fault === 'request.vp-formats-es256k' ? [-7, -47] : [-7], deviceauth_alg_values: [-7] },
    },
  };
  if (fault === 'request.vp-formats-missing') delete metadata.vp_formats_supported;
  if (fault === 'request.vp-formats-format-missing') delete (metadata.vp_formats_supported as Record<string, unknown>)[String(first.format)];
  const stateless = fault === 'request.state-missing-unbound';
  const payload: Record<string, unknown> = {
    response_type: fault === 'request.response-type-code' || fault === 'request.dc-api-response-type-code' ? 'code' : 'vp_token',
    client_id: clientId,
    ...(dcApi
      ? {
          response_mode: fault === 'request.dc-api-response-mode-unencrypted' ? 'dc_api' : 'dc_api.jwt',
          expected_origins:
            fault === 'request.expected-origins-other' ? [origin, 'https://other.example'] : fault === 'request.expected-origins-without-own' ? ['https://other.example'] : [origin],
        }
      : {
          response_mode: fault === 'request.response-mode-direct-post' ? 'direct_post' : 'direct_post.jwt',
          response_uri: `${fault === 'request.response-uri-http' ? options.baseUrl.replace(/^https:/, 'http:') : options.baseUrl}/oid4vp/${id}/response`,
          ...(stateless ? {} : { state: fault === 'request.state-short' ? '1' : base64url.encode(randomBytes(16)) }),
          ...(fault === 'request.redirect-uri-present' ? { redirect_uri: `${options.baseUrl}/oid4vp/${id}/callback` } : {}),
        }),
    nonce,
    ...(posted && fault !== 'request.wallet-nonce-missing' ? { wallet_nonce: fault === 'request.wallet-nonce-other' ? 'another-wallet-nonce' : WALLET_NONCE } : {}),
    dcql_query: query,
    ...(fault === 'request.client-metadata-top-level' ? metadata : { client_metadata: fault === 'request.client-metadata-string' ? JSON.stringify(metadata) : metadata }),
    ...(verifierInfo ? { verifier_info: verifierInfo } : {}),
    ...(transactionData ? { transaction_data: transactionData } : {}),
    ...(fault === 'request.scope-with-dcql' ? { scope: DCQL_SCOPE_ALIAS } : {}),
    ...(fault === 'request.nested-request-uri' ? { request_uri: `${options.baseUrl}/oid4vp/${id}/request` } : {}),
    ...(fault === 'request.nested-request' ? { request: 'eyJhbGciOiJub25lIn0.e30.' } : {}),
    aud: fault === 'request.aud-other' ? 'https://wallet.example' : 'https://self-issued.me/v2',
    iat: Math.floor(Date.now() / 1000),
  };
  const header = { alg: 'ES256', ...(fault === 'request.typ-missing' ? {} : { typ: fault === 'request.typ-jwt' ? 'JWT' : 'oauth-authz-req+jwt' }), x5c };
  const unsigned = fault === 'request.unsigned';
  const jws = unsigned
    ? `${base64url.encode(JSON.stringify({ alg: 'none', typ: 'oauth-authz-req+jwt' }))}.${base64url.encode(JSON.stringify(payload))}.`
    : fault === 'request.signature-bitflip'
      ? flipBitInSegment(await signCompactJws(header, payload, signer.key.privateKey), 2)
      : await signCompactJws(header, payload, signer.key.privateKey);
  if (dcApi && multiSigned) {
    // OpenID4VP 1.0 Appendix A.3.2.2: one payload, and one signature for each Client Identifier with `client_id` and
    // `verifier_info` in its protected header. The second signature is by another certificate of `AC-A`.
    const { client_id: _clientId, verifier_info: _verifierInfo, ...shared } = payload;
    const body = {
      ...shared,
      ...(fault === 'request.multisigned-client-id-in-payload' ? { client_id: clientId } : {}),
      ...(fault === 'request.multisigned-verifier-info-in-payload' ? { verifier_info: verifierInfo } : {}),
    };
    const second = pki.entities['AC-A'].signers.issuance;
    const signatures: { protected: string; signature: string }[] = [];
    let encodedPayload = '';
    for (const [index, key] of [signer, second].entries()) {
      const protectedHeader = {
        alg: 'ES256',
        typ: 'oauth-authz-req+jwt',
        x5c: [derOf(key)],
        ...(index === 1 && fault === 'request.multisigned-client-id-missing' ? {} : { client_id: x509Hash(key.certificate.der) }),
        ...(index === 0 && verifierInfo ? { verifier_info: verifierInfo } : {}),
        ...(index === 0 && fault === 'request.multisigned-nonce-in-header' ? { nonce } : {}),
      };
      const [h, p, signature] = (await signCompactJws(protectedHeader, body, key.key.privateKey)).split('.');
      encodedPayload = p as string;
      signatures.push({ protected: h as string, signature: index === 1 && fault === 'request.multisigned-second-signature-bitflip' ? flipBit(signature as string) : (signature as string) });
    }
    return { captured: { flow, protocol: 'openid4vp-v1-multisigned', data: { request: { payload: encodedPayload, signatures } }, origin }, nonce, encryptionJwk };
  }
  if (dcApi) {
    const captured: CapturedRequest = unsigned
      ? { flow, protocol: 'openid4vp-v1-unsigned', data: payload, origin }
      : { flow, protocol: 'openid4vp-v1-signed', data: { request: jws }, origin };
    return { captured, nonce, encryptionJwk };
  }
  const invocation = new URL(fault === 'request.invocation-scheme-other' ? 'mdoc-openid4vp://' : 'openid4vp://');
  invocation.searchParams.set('client_id', fault === 'request.client-id-mismatch' ? x509Hash(randomBytes(64)) : clientId);
  // RFC 9101 section 5.2: the `request_uri` is an `https` URI; the fault keeps the host and the path.
  const requestUri = `${options.baseUrl}/oid4vp/${id}/request`;
  invocation.searchParams.set('request_uri', fault === 'request.request-uri-http' ? requestUri.replace(/^https:/, 'http:') : requestUri);
  // The reference Relying Party offers request_uri_method post (ICS RP.P.8) and answers GET as well.
  invocation.searchParams.set('request_uri_method', fault === 'request.request-uri-method-other' ? 'POST' : 'post');
  if (fault === 'request.unsigned-parameter') invocation.searchParams.set('nonce', nonce);
  const contentType = fault === 'request.request-uri-content-type-jwt' ? 'application/jwt' : 'application/oauth-authz-req+jwt';
  // A POST whose wallet metadata carried an encryption key: the signed request object in a JWE to that key.
  const encryption = retrieval === 'post-encrypted' ? await encryptRequestObject(jws, payload, fault) : undefined;
  const answer = { status: 200, contentType, body: encryption?.body ?? jws };
  return {
    captured: {
      flow,
      invocationUri: invocation.href,
      requestUri: answer,
      ...(retrieval === 'twice' ? { refetch: fault === 'request.refetch-refused' ? { status: 404, contentType: 'application/json', body: '{"error":"not_found"}' } : answer } : {}),
      ...(posted ? { walletNonce: WALLET_NONCE } : {}),
      ...(encryption ? { requestObjectEncryption: encryption.offered } : {}),
    },
    nonce,
    encryptionJwk,
  };
}

const DAY_MS = 24 * 3600 * 1000;

/**
 * The access certificate that signs the request: the Relying Party's own, or for a fault one with the same subject,
 * policy and contact that has expired, is not yet valid, or is issued by `CA-X`, which is not on `TL-AC`.
 */
async function accessCertificateOf(fault: FaultId | undefined, pki: TestPki, host: string): Promise<CertifiedKey> {
  const now = new Date();
  switch (fault) {
    case 'request.access-certificate-expired':
      return createRelyingPartyAccessCertificate(pki.entities['AC-A'], now, host, { notBefore: new Date(now.getTime() - 365 * DAY_MS), notAfter: new Date(now.getTime() - DAY_MS) });
    case 'request.access-certificate-not-yet-valid':
      return createRelyingPartyAccessCertificate(pki.entities['AC-A'], now, host, { notBefore: new Date(now.getTime() + DAY_MS), notAfter: new Date(now.getTime() + 365 * DAY_MS) });
    case 'request.access-certificate-ca-x':
      return createRelyingPartyAccessCertificate(pki.entities['CA-X'], now, host);
    default:
      return pki.relyingPartyAccess;
  }
}

/**
 * The registration certificate of `verifier_info`: the valid one, or for a fault that one with a flipped bit in its
 * signature, with an `exp` one day in the past (signed again by `RC-A`), or signed by `CA-X`, which is not on `TL-RC`,
 * with the certificate of `CA-X` in its `x5c`.
 */
async function registrationCertificateOf(fault: FaultId | undefined, valid: string, pki: TestPki): Promise<string> {
  switch (fault) {
    case 'request.registration-certificate-signature-bitflip':
      return flipBitInSegment(valid, 2);
    case 'request.registration-certificate-expired':
      return resignJws(valid, ({ payload }) => void (payload.exp = Math.floor(Date.now() / 1000) - 24 * 3600), pki.entities['RC-A'].signers.issuance.key.privateKey);
    case 'request.registration-certificate-ca-x': {
      const other = pki.entities['CA-X'].signers.issuance;
      return resignJws(valid, ({ header }) => void (header.x5c = other.chain.map((certificate) => Buffer.from(certificate.der).toString('base64'))), other.key.privateKey);
    }
    default:
      return valid;
  }
}

/** The `wallet_nonce` of the self-validation's POST to `request_uri`. */
const WALLET_NONCE = 'wallet-nonce-of-the-self-validation';

/** The algorithms the Conformance Wallet names in its `wallet_metadata` for an encrypted request object. */
export const REQUEST_OBJECT_ENCRYPTION = { algValues: ['ECDH-ES'], encValues: ['A128GCM', 'A256GCM'] };

/** The strings of `transaction_data` for the given objects, with a transaction data fault applied to the first. */
function transactionDataOf(objects: Record<string, unknown>[] | undefined, fault: FaultId | undefined): unknown[] | undefined {
  if (fault === 'request.transaction-data-missing') return undefined;
  if (!objects) return undefined;
  if (fault === 'request.transaction-data-empty') return [];
  const [first, ...rest] = structuredClone(objects) as [Record<string, unknown>, ...Record<string, unknown>[]];
  const others = rest.map(encodeTransactionData);
  switch (fault) {
    case 'request.transaction-data-object':
      return [first, ...others];
    case 'request.transaction-data-not-json':
      return [base64url.encode('not JSON'), ...others];
    case 'request.transaction-data-no-type':
      delete first.type;
      break;
    case 'request.transaction-data-no-credential-ids':
      delete first.credential_ids;
      break;
    case 'request.transaction-data-credential-ids-unknown':
      first.credential_ids = ['other'];
      break;
    case 'request.transaction-data-hashes-alg-empty':
      first.transaction_data_hashes_alg = [];
      break;
  }
  return [encodeTransactionData(first), ...others];
}

/**
 * The request object as a Relying Party returns it to a POST whose `wallet_metadata` carried an encryption key
 * (OpenID4VP 1.0 section 5.10, RFC 9101 section 4): the signed request object in a JWE with `ECDH-ES` and `A128GCM` to
 * that key, `cty` `JWT`; with the key the wallet offered, as the reference validator needs it to decrypt.
 */
async function encryptRequestObject(jws: string, payload: Record<string, unknown>, fault: FaultId | undefined) {
  const wallet = await generateKeyPair('ECDH-ES', { crv: 'P-256', extractable: true });
  const offered = { privateJwk: { ...(await exportJWK(wallet.privateKey)) } as Record<string, unknown>, ...REQUEST_OBJECT_ENCRYPTION };
  if (fault === 'request.request-object-not-encrypted') return { body: jws, offered };
  const recipient = fault === 'request.request-object-jwe-other-key' ? (await generateKeyPair('ECDH-ES', { crv: 'P-256' })).publicKey : wallet.publicKey;
  const plaintext = fault === 'request.request-object-jwe-unsigned' ? JSON.stringify(payload) : jws;
  const body = await new CompactEncrypt(new TextEncoder().encode(plaintext))
    .setProtectedHeader({
      alg: fault === 'request.request-object-jwe-alg-other' ? 'ECDH-ES+A128KW' : 'ECDH-ES',
      enc: fault === 'request.request-object-jwe-enc-other' ? 'A192GCM' : 'A128GCM',
      ...(fault === 'request.request-object-jwe-cty-missing' ? {} : { cty: 'JWT' }),
    })
    .encrypt(recipient);
  return { body, offered };
}

async function newEncryptionKey(): Promise<JsonWebKey & { kid: string }> {
  const pair = (await globalThis.crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits'])) as CryptoKeyPair;
  const { kty, crv, x, y } = await globalThis.crypto.subtle.exportKey('jwk', pair.publicKey);
  return { kty, crv, x, y, kid: `enc-${base64url.encode(randomBytes(8))}`, use: 'enc', alg: 'ECDH-ES' };
}

/**
 * The key identifiers (base64url) a `trusted_authorities` entry of type `aki` may name for a PID: those of the
 * PID/Issuance anchors of the entities on `TL-PID`.
 */
export function requestAnchorKeyIds(pki: TestPki): string[] {
  return Object.values(pki.entities)
    .filter((entity) => entity.spec.list === 'TL-PID')
    .map((entity) => entity.anchors.issuance.certificate.subjectKeyIdentifier)
    .filter((ski): ski is string => Boolean(ski))
    .map((ski) => Buffer.from(ski, 'hex').toString('base64url'));
}
