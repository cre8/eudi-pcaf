// The presentation the Conformance Wallet builds for a request (harness design section 4.3): an SD-JWT VC with a KB-JWT
// (RFC 9901 section 4.3), or an mdoc DeviceResponse with a device signature over the SessionTranscript of OpenID4VP
// Appendix B.2.6, valid or with one presentation fault. The Conformance Wallet and the self-validation build it with the
// same function, so the self-validated presentations are the ones the Relying Party receives.
import { createHash, createHmac, generateKeyPairSync, type KeyObject, randomBytes, sign as nodeSign } from 'node:crypto';
import { type FaultId, faultInfo } from '@eudi-pcaf/core';
import { type CborMap, COSE_ALG, coseValue, decodeCbor, encodeCbor, readCose } from './cbor';
import { base64url, type EcKeyPair, generateEcKeyPair, publicJwkToPem, sha256, signEs256 } from './crypto';
import { justOutside, keyReferenceUriOf, otherKeyOffer, withinSkew } from './faults';
import { flipBitInBytes, OTHER_DOCTYPE, withNilSignature } from './faults-cose';
import { decodeJws, flipBitInSegment, resignJws } from './jose';
import { encodeDeviceResponse, jwkThumbprint, type Oid4vpHandover, PID_NAMESPACE, presentMdoc } from './mdoc';
import { presentSdJwtVc } from './pid';
import { isRobustDeviceResponseFault, isRobustSdJwtPresentationFault, robustDeviceResponse, robustSdJwtPresentation } from './robustness';

/** A credential the Conformance Wallet holds: an SD-JWT VC (compact, without KB-JWT) or an mdoc's `IssuerSigned` (CBOR). */
export type HeldCredential = ({ format: 'dc+sd-jwt'; value: string } | { format: 'mso_mdoc'; value: Uint8Array; docType?: string }) & {
  /** The `id` of the credential query the credential answers, in a combined presentation (UC_Presentation). */
  query?: string;
};

/** A key pair on secp256k1, as Node.js key objects: WebCrypto has no secp256k1. */
export interface Secp256k1KeyPair {
  publicJwk: JsonWebKey;
  privateKey: KeyObject;
}

/** A Conformance Wallet key on secp256k1, for the device authentication faults with `ES256K`. */
export function generateSecp256k1KeyPair(): Secp256k1KeyPair {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'secp256k1' });
  const { kty, crv, x, y } = publicKey.export({ format: 'jwk' });
  return { publicJwk: { kty, crv, x, y }, privateKey };
}

/** Signs with ES256K and returns the IEEE P1363 signature. */
const signEs256k = (key: Secp256k1KeyPair, data: Uint8Array | string) =>
  new Uint8Array(nodeSign('sha256', typeof data === 'string' ? Buffer.from(data) : data, { key: key.privateKey, dsaEncoding: 'ieee-p1363' }));

/** What a presentation is bound to: the request's `nonce`, its audience and, for an mdoc, its SessionTranscript. */
export interface PresentationBinding {
  /** KB-JWT `aud`: the Client Identifier (redirects), or `origin:<origin>` (DC API, OpenID4VP Appendix A.4). */
  audience: string;
  /** The `client_id` of the request, when it has one. */
  clientId?: string;
  nonce: string;
  handover: Oid4vpHandover;
  /** Thumbprint of the request's encryption key, for the SessionTranscript of an encrypted response. */
  jwkThumbprint: Uint8Array | null;
  /**
   * The strings of the request's `transaction_data` that name the credential query this presentation answers (OpenID4VP
   * 1.0 section 5.1): the KB-JWT then carries their hashes (Appendix B.3.3.1). SD-JWT VC only.
   */
  transactionData?: string[];
}

/** The hash algorithms the Conformance Wallet computes `transaction_data_hashes` with, in its order of preference. */
const TRANSACTION_DATA_HASHES: Record<string, string> = { 'sha-256': 'sha256', 'sha-384': 'sha384', 'sha-512': 'sha512' };
const transactionDataHash = (entry: string | Uint8Array, algorithm = 'sha-256') => base64url.encode(createHash(TRANSACTION_DATA_HASHES[algorithm] as string).update(entry).digest());

/**
 * The transaction data claims of a KB-JWT (OpenID4VP 1.0 Appendix B.3.3.1): the hash of each `transaction_data` string,
 * with the first algorithm of the request's `transaction_data_hashes_alg` the wallet computes, or SHA-256 when the
 * request names none; `transaction_data_hashes_alg` only when the request named it.
 */
export function transactionDataClaims(transactionData: string[]): Record<string, unknown> {
  const requested = transactionData.map((entry) => base64url.decodeJson<{ transaction_data_hashes_alg?: string[] }>(entry).transaction_data_hashes_alg);
  const named = requested.filter((algorithms): algorithms is string[] => Array.isArray(algorithms));
  const algorithm = named.length ? Object.keys(TRANSACTION_DATA_HASHES).find((name) => named.every((algorithms) => algorithms.includes(name))) : 'sha-256';
  if (!algorithm) throw new Error(`the Conformance Wallet computes none of the hash algorithms the transaction_data names (${named.flat().join(', ')})`);
  return {
    transaction_data_hashes: transactionData.map((entry) => transactionDataHash(entry, algorithm)),
    ...(named.length ? { transaction_data_hashes_alg: algorithm } : {}),
  };
}

/** What the request asks for: the claims of an SD-JWT VC to disclose, the elements of an mdoc by namespace. */
export interface RequestedClaims {
  disclose: string[];
  elements: Record<string, string[]>;
  /** The requested claim paths, so a structured claim requested by members discloses only those (SD-JWT VC). */
  paths?: (string | number | null)[][];
}

/**
 * What the Conformance Wallet discloses for a presentation variant of the data model test cases: the requested claims
 * without `family_name` (IdentifyingData_003), or with attributes the request does not ask for (CredentialMetadata_001).
 */
function disclosureVariant(fault: 'presentation.family-name-withheld' | 'presentation.unrequested-disclosed', requested: RequestedClaims): RequestedClaims {
  if (fault === 'presentation.family-name-withheld') {
    return {
      disclose: requested.disclose.filter((name) => name !== 'family_name'),
      elements: Object.fromEntries(Object.entries(requested.elements).map(([namespace, names]) => [namespace, names.filter((name) => name !== 'family_name')])),
      ...(requested.paths ? { paths: requested.paths.filter((path) => path[0] !== 'family_name') } : {}),
    };
  }
  return {
    disclose: [...requested.disclose, 'place_of_birth', 'nationalities'],
    elements: { ...requested.elements, [PID_NAMESPACE]: [...(requested.elements[PID_NAMESPACE] ?? []), 'place_of_birth', 'nationality'] },
    ...(requested.paths ? { paths: [...requested.paths, ['place_of_birth'], ['nationalities']] } : {}),
  };
}

export interface PresentationKeys {
  /** The P-256 key the credential is bound to. */
  holder: EcKeyPair;
  /** The secp256k1 key a credential is bound to for an `ES256K` fault. */
  secp256k1?: Secp256k1KeyPair;
}

export interface PresentationOptions {
  /** A fault at the point `presentation`; `presentation.replay` is applied by the caller, which holds the earlier presentation. */
  fault?: FaultId;
  /** `T_skew`, seconds. */
  skewSeconds: number;
  /** `T_kb`, seconds. */
  kbMaxAgeSeconds: number;
  now?: Date;
}

const HOUR = 3600;
const OTHER_ORIGIN = 'https://other.example';

/** The `x509_hash` Client Identifier of a Relying Party that is not the one of the request. */
const otherClientId = () => `x509_hash:${base64url.encode(sha256(randomBytes(32)))}`;

/**
 * Builds the `vp_token` entry for a request: the SD-JWT VC with the requested disclosures and a KB-JWT, or the
 * DeviceResponse (base64url) with the requested elements; then applies `options.fault`.
 */
export async function buildPresentation(
  held: HeldCredential,
  requested: RequestedClaims,
  binding: PresentationBinding,
  keys: PresentationKeys,
  options: PresentationOptions,
): Promise<string> {
  const { fault } = options;
  if (fault) {
    const info = faultInfo(fault);
    if (info.point !== 'presentation') throw new Error(`fault ${fault} does not apply to the presentation`);
    if (fault === 'presentation.replay') throw new Error('presentation.replay sends the presentation of an earlier step');
    if (info.format && info.format !== held.format) throw new Error(`fault ${fault} applies to ${info.format}, not ${held.format}`);
    if (info.flow && info.flow !== binding.handover.flow) throw new Error(`fault ${fault} applies to the ${info.flow} flow`);
    if (fault === 'presentation.family-name-withheld' || fault === 'presentation.unrequested-disclosed') {
      return buildPresentation(held, disclosureVariant(fault, requested), binding, keys, { ...options, fault: undefined });
    }
  }
  return held.format === 'mso_mdoc'
    ? presentMdocWithFault(held.value, requested, binding, keys, fault, held.docType)
    : presentSdJwtVcWithFault(held.value, requested, binding, keys, options);
}

async function presentSdJwtVcWithFault(
  credential: string,
  requested: RequestedClaims,
  binding: PresentationBinding,
  keys: PresentationKeys,
  options: PresentationOptions,
): Promise<string> {
  const now = options.now ?? new Date();
  const plain = await presentSdJwtVc(credential, {
    holderPrivateKey: keys.holder.privateKey,
    disclose: requested.disclose,
    paths: requested.paths,
    audience: binding.audience,
    nonce: binding.nonce,
    now,
  });
  const { fault } = options;
  const transactionData = binding.transactionData?.length ? binding.transactionData : undefined;
  if (fault?.startsWith('presentation.kb-transaction-data-') && !transactionData) throw new Error(`the request carries no transaction_data for the credential, which ${fault} changes the hashes of`);
  // The KB-JWT of a request with transaction data carries the hashes of that data.
  const withClaims = async (presentation: string, claims: Record<string, unknown>) => {
    const at = presentation.lastIndexOf('~') + 1;
    return presentation.slice(0, at) + (await resignJws(presentation.slice(at), ({ payload }) => void Object.assign(payload, claims), keys.holder.privateKey));
  };
  const valid = transactionData ? await withClaims(plain, transactionDataClaims(transactionData)) : plain;
  if (!fault) return valid;
  if (isRobustSdJwtPresentationFault(fault)) return robustSdJwtPresentation(valid, fault, keys.holder.privateKey);
  const cut = valid.lastIndexOf('~') + 1;
  const sdJwt = valid.slice(0, cut);
  const kbJwt = valid.slice(cut);
  const nowSeconds = Math.floor(now.getTime() / 1000);
  const resign = async (change: Parameters<typeof resignJws>[1], key = keys.holder.privateKey) => sdJwt + (await resignJws(kbJwt, change, key));
  /** The KB-JWT's signing input with header members replaced, for an unsigned, HMAC or ES256K KB-JWT. */
  const unsigned = (header: Record<string, unknown>) => {
    const decoded = decodeJws(kbJwt);
    return `${base64url.encode(JSON.stringify({ ...decoded.header, ...header }))}.${base64url.encode(JSON.stringify(decoded.payload))}`;
  };
  switch (fault) {
    // The transaction data binding (OpenID4VP 1.0 Appendix B.3.3.1): the hashes are missing, empty, or not those of the
    // request's transaction data under an algorithm the request names.
    case 'presentation.kb-transaction-data-hashes-missing':
      return resign(({ payload }) => void delete payload.transaction_data_hashes);
    case 'presentation.kb-transaction-data-hashes-empty':
      return resign(({ payload }) => void (payload.transaction_data_hashes = []));
    case 'presentation.kb-transaction-data-hash-other':
      return resign(({ payload }) => {
        const algorithm = (payload.transaction_data_hashes_alg as string | undefined) ?? 'sha-256';
        const other = (entry: string) => base64url.encode(JSON.stringify({ ...base64url.decodeJson(entry), rp_conformance: 'other' }));
        payload.transaction_data_hashes = (transactionData as string[]).map((entry) => transactionDataHash(other(entry), algorithm));
      });
    case 'presentation.kb-transaction-data-hash-decoded':
      return resign(({ payload }) => {
        const algorithm = (payload.transaction_data_hashes_alg as string | undefined) ?? 'sha-256';
        payload.transaction_data_hashes = (transactionData as string[]).map((entry) => transactionDataHash(base64url.decode(entry), algorithm));
      });
    case 'presentation.kb-transaction-data-hash-alg-other': {
      // An algorithm the request does not allow: one its `transaction_data_hashes_alg` does not list, or, when it
      // names none, another than SHA-256. SHA-384 unless the request lists it.
      const allowed = new Set((transactionData as string[]).flatMap((entry) => base64url.decodeJson<{ transaction_data_hashes_alg?: string[] }>(entry).transaction_data_hashes_alg ?? ['sha-256']));
      const other = ['sha-384', 'sha-512', 'sha-256'].find((name) => !allowed.has(name));
      if (!other) throw new Error(`the transaction_data of the request lists every hash algorithm the Conformance Wallet computes, so ${fault} has none to use`);
      return resign(({ payload }) => {
        payload.transaction_data_hashes = (transactionData as string[]).map((entry) => transactionDataHash(entry, other));
        payload.transaction_data_hashes_alg = other;
      });
    }
    case 'presentation.kb-transaction-data-hashes-alg-missing':
      if (hasNoHashAlgorithm(valid)) throw new Error(`the transaction_data of the request names no transaction_data_hashes_alg, so the KB-JWT carries none that ${fault} could leave out`);
      return resign(({ payload }) => void delete payload.transaction_data_hashes_alg);
    case 'presentation.kb-nonce-other':
      return resign(({ payload }) => void (payload.nonce = base64url.encode(randomBytes(16))));
    case 'presentation.kb-aud-other-client':
      return resign(({ payload }) => void (payload.aud = otherClientId()));
    case 'presentation.kb-aud-no-prefix': {
      if (!binding.audience.startsWith('x509_hash:')) throw new Error(`the Client Identifier ${binding.audience} has no x509_hash: prefix to remove`);
      return resign(({ payload }) => void (payload.aud = binding.audience.slice('x509_hash:'.length)));
    }
    case 'presentation.kb-aud-missing':
      return resign(({ payload }) => void delete payload.aud);
    case 'presentation.kb-aud-array':
      return resign(({ payload }) => void (payload.aud = [binding.audience]));
    case 'presentation.kb-nonce-missing':
      return resign(({ payload }) => void delete payload.nonce);
    case 'presentation.kb-crit-unknown':
      return resign(({ header }) => {
        header.rp_conformance_ext = 1;
        header.crit = ['rp_conformance_ext'];
      });
    case 'presentation.kb-exp-string':
      return resign(({ payload }) => void (payload.exp = String(nowSeconds + 3600)));
    case 'presentation.kb-aud-client-id': {
      if (!binding.clientId) throw new Error('the request has no client_id');
      return resign(({ payload }) => void (payload.aud = binding.clientId));
    }
    case 'presentation.kb-aud-other-origin':
      return resign(({ payload }) => void (payload.aud = `origin:${OTHER_ORIGIN}`));
    case 'presentation.kb-iat-past':
      return resign(({ payload }) => void (payload.iat = nowSeconds - options.kbMaxAgeSeconds - HOUR));
    case 'presentation.kb-iat-future':
      return resign(({ payload }) => void (payload.iat = nowSeconds + options.skewSeconds + HOUR));
    // Time values of the KB-JWT inside and just outside the windows the Relying Party declares, of another type, and
    // the `exp` and `nbf` a KB-JWT may carry (catalogue section 8.7).
    case 'presentation.kb-iat-within-kb':
      return resign(({ payload }) => void (payload.iat = nowSeconds - Math.floor(options.kbMaxAgeSeconds / 2)));
    case 'presentation.kb-iat-within-skew':
      return resign(({ payload }) => void (payload.iat = nowSeconds + withinSkew(options.skewSeconds)));
    case 'presentation.kb-iat-just-past':
      return resign(({ payload }) => void (payload.iat = nowSeconds - options.kbMaxAgeSeconds - justOutside(options.skewSeconds)));
    case 'presentation.kb-iat-just-future':
      return resign(({ payload }) => void (payload.iat = nowSeconds + justOutside(options.skewSeconds)));
    case 'presentation.kb-iat-string':
      return resign(({ payload }) => void (payload.iat = String(payload.iat)));
    case 'presentation.kb-nbf-string':
      return resign(({ payload }) => void (payload.nbf = String(payload.iat)));
    case 'presentation.kb-exp-past':
      // `iat` stays the time of the presentation. Moving it before `exp` would make the KB-JWT `T_skew` plus the
      // boundary margin old: older than a short `T_kb` allows (always, for the largest `T_skew` and `T_kb` the ICS
      // admits), and issued before the request whose nonce it carries, so its age would be a second reason to refuse it.
      return resign(({ payload }) => void (payload.exp = nowSeconds - justOutside(options.skewSeconds)));
    case 'presentation.kb-nbf-future':
      return resign(({ payload }) => void (payload.nbf = nowSeconds + justOutside(options.skewSeconds)));
    case 'presentation.kb-signature-bitflip':
      return sdJwt + flipBitInSegment(kbJwt, 2);
    case 'presentation.kb-other-key':
      return resign(() => undefined, (await generateEcKeyPair()).privateKey);
    case 'presentation.no-kb-jwt':
      return sdJwt;
    case 'presentation.kb-typ-missing':
      return resign(({ header }) => void delete header.typ);
    case 'presentation.kb-typ-jwt':
      return resign(({ header }) => void (header.typ = 'JWT'));
    case 'presentation.kb-sd-hash-other': {
      const parts = sdJwt.split('~');
      if (parts.length < 3) throw new Error('the presentation has no disclosure to leave out');
      const shorter = [...parts.slice(0, -2), ''].join('~');
      return resign(({ payload }) => void (payload.sd_hash = base64url.encode(sha256(shorter))));
    }
    case 'presentation.kb-other-key-jwk':
    case 'presentation.kb-other-key-kid':
    case 'presentation.kb-other-key-jku':
    case 'presentation.kb-other-key-x5u': {
      // A valid ES256 signature by a key other than `cnf.jwk`, which the header of the KB-JWT offers or points to.
      const other = await generateEcKeyPair();
      const offer = otherKeyOffer(fault, other.publicJwk, () => keyReferenceUriOf(sdJwt));
      return resign(({ header }) => void Object.assign(header, offer), other.privateKey);
    }
    case 'presentation.kb-signature-empty':
      return `${sdJwt}${kbJwt.split('.').slice(0, 2).join('.')}.`;
    case 'presentation.kb-signature-padded':
      return `${sdJwt}${kbJwt}==`;
    case 'presentation.kb-two-segments':
      return `${sdJwt}${kbJwt.split('.').slice(0, 2).join('.')}`;
    case 'presentation.kb-four-segments':
      return `${sdJwt}${kbJwt}.AAAA`;
    case 'presentation.kb-alg-missing':
      return resign(({ header }) => void delete header.alg);
    case 'presentation.kb-iat-missing':
      return resign(({ payload }) => void delete payload.iat);
    case 'presentation.kb-sd-hash-missing':
      return resign(({ payload }) => void delete payload.sd_hash);
    case 'presentation.kb-sd-hash-sha384':
      // RFC 9901 section 4.3.1: the hash algorithm is that of `_sd_alg`, which is `sha-256` in the credential.
      return resign(({ payload }) => void (payload.sd_hash = base64url.encode(createHash('sha384').update(sdJwt).digest())));
    case 'presentation.kb-alg-none':
      return `${sdJwt}${unsigned({ alg: 'none' })}.`;
    case 'presentation.kb-hs256-public-key': {
      const cnf = decodeJws(sdJwt.split('~')[0] ?? '').payload.cnf as { jwk?: JsonWebKey } | undefined;
      if (!cnf?.jwk) throw new Error('the credential has no cnf.jwk');
      const input = unsigned({ alg: 'HS256' });
      return `${sdJwt}${input}.${base64url.encode(createHmac('sha256', publicJwkToPem(cnf.jwk)).update(input).digest())}`;
    }
    case 'presentation.kb-es256k': {
      if (!keys.secp256k1) throw new Error('presentation.kb-es256k needs the secp256k1 key the credential is bound to');
      const input = unsigned({ alg: 'ES256K' });
      return `${sdJwt}${input}.${base64url.encode(signEs256k(keys.secp256k1, input))}`;
    }
    default:
      throw new Error(`fault ${fault} is not implemented for SD-JWT VC`);
  }
}

async function presentMdocWithFault(
  issuerSigned: Uint8Array,
  requested: RequestedClaims,
  binding: PresentationBinding,
  keys: PresentationKeys,
  fault?: FaultId,
  docType?: string,
): Promise<string> {
  if (isRobustDeviceResponseFault(fault)) {
    const valid = await presentMdocWithFault(issuerSigned, requested, binding, keys, undefined, docType);
    if (fault === 'presentation.device-response-not-base64url') {
      // The valid DeviceResponse, with two characters outside the base64url alphabet in the middle of its encoding.
      const at = Math.floor(valid.length / 2);
      return `${valid.slice(0, at)}*!${valid.slice(at)}`;
    }
    return encodeDeviceResponse(robustDeviceResponse(base64url.decode(valid), fault as FaultId));
  }
  let handover = binding.handover;
  let { nonce, jwkThumbprint: thumbprint } = binding;
  let holderPrivateKey = keys.holder.privateKey;
  let deviceNameSpaces: Map<string, Map<string, unknown>> | undefined;
  let deviceSigner: Parameters<typeof presentMdoc>[1]['deviceSigner'];
  let deviceAuthentication: Parameters<typeof presentMdoc>[1]['deviceAuthentication'];
  const redirect = () => {
    if (handover.flow !== 'redirect') throw new Error(`fault ${fault} applies to the redirect flow`);
    return handover;
  };
  switch (fault) {
    case undefined:
    case 'presentation.device-signature-bitflip':
    case 'presentation.device-signature-empty':
    case 'presentation.device-signature-nil':
    case 'presentation.no-device-auth':
    case 'presentation.device-signature-missing':
      break;
    case 'presentation.device-signature-esp256': {
      // RFC 9864 section 2.1: ESP256 (-9) is ECDSA on P-256 with SHA-256, the signature ES256 makes with the device key.
      const key = holderPrivateKey;
      deviceSigner = { alg: COSE_ALG.ESP256, sign: (data) => signEs256(key, data) };
      break;
    }
    case 'presentation.transcript-nonce':
      nonce = base64url.encode(randomBytes(16));
      break;
    case 'presentation.transcript-client-id':
      handover = { ...redirect(), clientId: otherClientId() };
      break;
    case 'presentation.transcript-client-id-no-prefix': {
      const { clientId } = redirect();
      if (!clientId.startsWith('x509_hash:')) throw new Error(`the Client Identifier ${clientId} has no x509_hash: prefix to remove`);
      handover = { ...redirect(), clientId: clientId.slice('x509_hash:'.length) };
      break;
    }
    case 'presentation.transcript-response-uri': {
      const uri = new URL(redirect().responseUri);
      uri.pathname = uri.pathname.replace(/\/?$/, '/other');
      handover = { ...redirect(), responseUri: uri.href };
      break;
    }
    case 'presentation.transcript-jwk-thumbprint':
      thumbprint = await jwkThumbprint((await generateEcKeyPair()).publicJwk);
      break;
    case 'presentation.transcript-jwk-thumbprint-null':
      thumbprint = null;
      break;
    case 'presentation.transcript-origin':
      if (handover.flow !== 'dc-api') throw new Error(`fault ${fault} applies to the dc-api flow`);
      handover = { flow: 'dc-api', origin: OTHER_ORIGIN };
      break;
    case 'presentation.transcript-origin-prefixed':
      if (handover.flow !== 'dc-api') throw new Error(`fault ${fault} applies to the dc-api flow`);
      handover = { flow: 'dc-api', origin: `origin:${handover.origin}` };
      break;
    case 'presentation.transcript-dcapi-handover':
      handover = { flow: 'dc-api', origin: new URL(redirect().responseUri).origin };
      break;
    case 'presentation.transcript-redirect-handover':
      if (handover.flow !== 'dc-api') throw new Error(`fault ${fault} applies to the dc-api flow`);
      if (!binding.clientId) throw new Error('the request has no client_id');
      handover = { flow: 'redirect', clientId: binding.clientId, responseUri: handover.origin };
      break;
    case 'presentation.device-signature-doctype-other':
      deviceAuthentication = { docType: OTHER_DOCTYPE };
      break;
    case 'presentation.device-signature-not-detached':
      deviceAuthentication = { attachPayload: true };
      break;
    case 'presentation.device-signature-other-key':
      holderPrivateKey = (await generateEcKeyPair()).privateKey;
      break;
    case 'presentation.device-signed-element':
      deviceNameSpaces = new Map([[PID_NAMESPACE, new Map<string, unknown>([['family_name', 'Musterfrau']])]]);
      break;
    case 'presentation.device-signature-es256k': {
      const key = keys.secp256k1;
      if (!key) throw new Error('presentation.device-signature-es256k needs the secp256k1 key the mdoc is bound to');
      deviceSigner = { alg: COSE_ALG.ES256K, sign: (data) => signEs256k(key, data) };
      break;
    }
    default:
      throw new Error(`fault ${fault} is not implemented for mdoc`);
  }
  const deviceResponse = await presentMdoc(issuerSigned, {
    holderPrivateKey,
    handover,
    nonce,
    jwkThumbprint: thumbprint,
    elements: requested.elements,
    deviceNameSpaces,
    deviceSigner,
    docType,
    deviceAuthentication,
  });
  if (
    fault === 'presentation.device-signature-bitflip' ||
    fault === 'presentation.device-signature-empty' ||
    fault === 'presentation.device-signature-nil' ||
    fault === 'presentation.no-device-auth' ||
    fault === 'presentation.device-signature-missing'
  ) {
    const response = decodeCbor<CborMap>(deviceResponse);
    const deviceSigned = ((response.get('documents') as CborMap[])[0]?.get('deviceSigned') ?? new Map()) as CborMap;
    if (fault === 'presentation.no-device-auth') {
      deviceSigned.delete('deviceAuth');
    } else if (fault === 'presentation.device-signature-missing') {
      deviceSigned.set('deviceAuth', new Map());
    } else {
      const deviceAuth = deviceSigned.get('deviceAuth') as CborMap;
      const signature = readCose(deviceAuth.get('deviceSignature'));
      deviceAuth.set(
        'deviceSignature',
        fault === 'presentation.device-signature-nil'
          ? withNilSignature(signature)
          : coseValue({ ...signature, signature: fault === 'presentation.device-signature-empty' ? new Uint8Array(0) : flipBitInBytes(signature.signature) }),
      );
    }
    return encodeDeviceResponse(encodeCbor(response));
  }
  return encodeDeviceResponse(deviceResponse);
}

/** Whether the KB-JWT of a presentation carries no `transaction_data_hashes_alg`. */
function hasNoHashAlgorithm(presentation: string): boolean {
  return decodeJws(presentation.slice(presentation.lastIndexOf('~') + 1)).payload.transaction_data_hashes_alg === undefined;
}
