// The fault layer of the issuer suite at the points `wia`, `wia-pop`, `ka` and `proof` (issuer harness design section
// 6.2). Every fault of `ISSUER_FAULTS` (@eudi-pcaf/core) is a pure change of a valid message: the Test Wallet
// Provider and the issuance client build the WIA, PoP, KA and proof valid, and the fault decodes one of them, changes it
// and signs it again, with the original signer or the one the fault names. Where a library would refuse the result
// (another key, `alg` `none`, `HS256`, `ES256K`, P-521, a point off the curve), the JWT is assembled directly.
//
// `applyIssuerFault` returns what the issuance client needs to send an issuance with exactly that fault: a
// `WalletUnitBinding` (for faults of the WIA, and the KA of another Wallet Unit) and `MessageHooks` (`jwt` for the PoP,
// the KA in the proof header and the proof's claims; `request` for omitted headers and re-signed proofs). A test
// definition (issue 19) names the fault only.
import { createHmac, createPublicKey, generateKeyPairSync, randomUUID, sign as nodeSign, X509Certificate } from 'node:crypto';
import { type IssuerFaultId, issuerFaultInfo } from '@eudi-pcaf/core';
import {
  base64url,
  type CertifiedKey,
  createCertificateForKey,
  createEndEntity,
  createIntermediateCa,
  type EcKeyPair,
  flipBitInSegment,
  foreignSigner,
  generateEcKeyPair,
  type TestEntity,
  withBrokenSignature,
} from '@eudi-pcaf/forge';
import {
  CLIENT_ATTESTATION_HEADER,
  CLIENT_ATTESTATION_POP_HEADER,
  certifiedSigner,
  foreignJwsSigner,
  ISO_18045,
  type JwsSigner,
  type JwtParts,
  keySigner,
  signerFor,
  signJwt,
  type TestWalletProvider,
  type WalletUnitId,
} from '@eudi-pcaf/wallet-provider';
import { type JwtHook, type KeyAttestationWithKeys, type MessageHooks, type WalletUnitBinding, walletUnitOf } from './client';
import type { HttpRequestMessage, RequestHook } from './http';
import { KEY_ATTESTATION_HEADER, publicJwkOf } from './jwts';

const HOUR = 3600;
const DAY = 24 * HOUR;
const MINUTE = 60;
/** The smallest declared `T_skew` (seconds) that leaves room for a value half of it inside the tolerance. */
export const MIN_SKEW_FOR_BOUNDARY = 4;

export interface IssuerFaultContext {
  twp: TestWalletProvider;
  /** The Wallet Unit of the issuance; the faults that name `WP-A`'s CAs need a unit of `WP-A` (`CW-1`, `CW-2`). */
  unit: WalletUnitId;
  /** Default the current time when the message is built. */
  now?: Date;
  /**
   * `T_skew` the SUT declares (ICS-14), seconds; default 300, the cap of the catalogue (section 3.5). The time faults
   * move a value past it by one hour; the boundary faults (`IssuerFaultInfo.skew`) by half of it, or by one minute.
   */
  skewSeconds?: number;
  /** `T_proof` of the SUT, seconds; default 300. */
  proofWindowSeconds?: number;
  /** Values of an earlier issuance of the same Wallet Unit, for `proof.nonce-replayed` and `wia-pop.jti-replayed`. */
  replay?: { cNonce?: string; popJti?: string };
  /** A `c_nonce` the SUT issued to another session, for `ka.nonce-other-session`. */
  otherSessionCNonce?: string;
  /** The KA carries the `c_nonce` (catalogue `P-DPN` where the SUT requires it); the valid baseline of `ka.nonce-missing`. */
  keyAttestationNonce?: boolean;
}

export interface AppliedIssuerFault {
  unit: WalletUnitBinding;
  hooks: MessageHooks;
}

// ----------------------------------------------------------------------------------------------------- JOSE

/** Header and payload of a compact JWS, as independent copies. */
export function partsOf(compact: string): JwtParts {
  const [h, p] = compact.split('.');
  return { header: base64url.decodeJson(h ?? ''), payload: base64url.decodeJson(p ?? '') };
}

/** Signs changed parts with a signer; the old `alg` and `x5c` give way to the signer's. */
function resign(parts: JwtParts, signer: JwsSigner): Promise<string> {
  const { alg: _alg, x5c: _x5c, ...header } = parts.header;
  return signJwt({ header, payload: parts.payload }, signer);
}

const encode = (value: unknown) => base64url.encode(JSON.stringify(value));

/** An unsecured JWT (`alg` `none`, empty signature). */
const unsecured = (parts: JwtParts) => `${encode({ ...parts.header, alg: 'none' })}.${encode(parts.payload)}.`;

/** `HS256` keyed with the PEM of a public key: the algorithm confusion of RFC 8725 section 2.1. */
function hs256(parts: JwtParts, publicJwk: JsonWebKey): string {
  const input = `${encode({ ...parts.header, alg: 'HS256' })}.${encode(parts.payload)}`;
  const pem = createPublicKey({ key: publicJwk as never, format: 'jwk' }).export({ type: 'spki', format: 'pem' }).toString();
  return `${input}.${base64url.encode(createHmac('sha256', pem).update(input).digest())}`;
}

const leafJwkOf = (parts: JwtParts): JsonWebKey => {
  const [leaf] = parts.header.x5c as string[];
  return new X509Certificate(Buffer.from(leaf, 'base64')).publicKey.export({ format: 'jwk' }) as JsonWebKey;
};

/** A key pair outside WebCrypto's ES256: secp256k1 (`ES256K`) or P-521 (`ES512`), signing in IEEE P1363 form. */
function foreignKey(kind: 'secp256k1' | 'P-521') {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: kind === 'P-521' ? 'secp521r1' : 'secp256k1' });
  const alg = kind === 'P-521' ? 'ES512' : 'ES256K';
  const hash = kind === 'P-521' ? 'sha512' : 'sha256';
  const signer: JwsSigner = { alg, sign: (input) => new Uint8Array(nodeSign(hash, Buffer.from(input), { key: privateKey, dsaEncoding: 'ieee-p1363' })) };
  return { publicJwk: publicJwkOf(publicKey.export({ format: 'jwk' }) as JsonWebKey), signer };
}

/** A copy of a P-256 public JWK whose `y` is no longer on the curve. */
function offCurve(jwk: JsonWebKey): JsonWebKey {
  const y = base64url.decode(jwk.y ?? '');
  y[y.length - 1] ^= 0x01;
  return { ...publicJwkOf(jwk), y: base64url.encode(y) };
}

/** A JWT without its signature part and the separator before it. */
const twoParts = (jwt: string) => jwt.split('.').slice(0, 2).join('.');

/** A JWT with a fourth part appended: no compact JWS (three parts) and no compact JWE (five). */
const fourParts = (jwt: string) => `${jwt}.AAAA`;

/** The compact JWS with its payload changed and its header and signature parts as they were. */
function withChangedPayload(compact: string, change: (payload: Record<string, unknown>) => void): string {
  const [h, p, signature] = compact.split('.');
  const payload = base64url.decodeJson(p ?? '') as Record<string, unknown>;
  change(payload);
  return `${h}.${encode(payload)}.${signature ?? ''}`;
}

const headerName = (headers: Record<string, string>, name: string) => Object.keys(headers).find((key) => key.toLowerCase() === name.toLowerCase());

function withoutHeaders(request: HttpRequestMessage, names: string[]): HttpRequestMessage {
  const headers = { ...request.headers };
  for (const name of names) {
    const key = headerName(headers, name);
    if (key) delete headers[key];
  }
  return { ...request, headers };
}

async function replaceHeader(request: HttpRequestMessage, name: string, change: (value: string) => Promise<string>): Promise<HttpRequestMessage> {
  const key = headerName(request.headers, name);
  if (!key) throw new Error(`the request carries no ${name} header`);
  return { ...request, headers: { ...request.headers, [key]: await change(request.headers[key]) } };
}

async function replaceProofs(request: HttpRequestMessage, change: (proof: string) => Promise<string>): Promise<HttpRequestMessage> {
  const body = JSON.parse(request.body ?? '{}') as { proofs?: { jwt?: string[] } };
  const proofs = body.proofs?.jwt;
  if (!proofs?.length) throw new Error('the credential request carries no proofs.jwt');
  body.proofs!.jwt = await Promise.all(proofs.map(change));
  return { ...request, body: JSON.stringify(body) };
}

// --------------------------------------------------------------------------------------- WIA and KA changes

/** What a fault of the WIA or KA does to the valid attestation: change claims, sign with another signer, or post-process. */
interface AttestationFault {
  change?: (parts: JwtParts, values: Values) => void;
  signer?: (values: Values) => Promise<JwsSigner>;
  /** Replaces signing: builds the compact JWT from the changed parts. */
  assemble?: (parts: JwtParts, values: Values) => string;
  /** Changes the signed compact JWT. */
  after?: (compact: string) => string;
}

/** The values a fault computes with. */
interface Values {
  context: IssuerFaultContext;
  now: number;
  skew: number;
  window: number;
  provider: TestEntity;
  entity: (id: string) => TestEntity;
}

const PRIVATE_STATUS_URI = 'http://169.254.169.254/latest/meta-data/status';

const statusList = (payload: Record<string, unknown>, claim: string) =>
  ((payload[claim] as { status: { status_list: { uri: string; idx: number } } }).status.status_list);
const statusObject = (payload: Record<string, unknown>, claim: string) => payload[claim] as { exp: number };

/** A URL of the Test Status Provider (the origin of the unit's status list) that no other step uses. */
const tspUrl = (payload: Record<string, unknown>, claim: string, path: string) => new URL(`/${path}/${randomUUID()}`, statusList(payload, claim).uri).href;

const issuanceSigner = (id: string) => async (v: Values) => certifiedSigner(v.entity(id).signers.issuance);

/** `WP-A`, whose separate WIA and KA CAs the wrong-service-anchor faults use. */
const wpA = (v: Values) => {
  if (v.provider.spec.id !== 'WP-A') throw new Error(`the fault needs a Wallet Unit of WP-A, not of ${v.provider.spec.id}`);
  return v.provider;
};

/** A secp256k1 signer certified under the anchor of a Wallet Provider's WIA (`wia`) or KA (`ka`) service. */
async function es256kUnder(v: Values, purpose: 'wia' | 'ka'): Promise<JwsSigner> {
  const entity = v.provider;
  const anchor = purpose === 'ka' && entity.keyAttestation ? entity.keyAttestation.anchor : entity.anchors.issuance;
  const signer = await foreignSigner('secp256k1', { ...entity, anchors: { ...entity.anchors, issuance: anchor } }, 'dc+sd-jwt', new Date(v.now * 1000));
  return foreignJwsSigner(signer);
}

const b64 = (der: Uint8Array) => Buffer.from(der).toString('base64');

/** The anchor `TL-WP` publishes for a Wallet Provider's WIAs (`wia`) or KAs (`ka`). */
const anchorOf = (entity: TestEntity, purpose: 'wia' | 'ka'): CertifiedKey => (purpose === 'ka' && entity.keyAttestation ? entity.keyAttestation.anchor : entity.anchors.issuance);

/**
 * A signing certificate for the Wallet Provider under the anchor of its WIA or KA service, as its own signer's except
 * for the validity period or the key usage given: the certificate is the only difference from the valid attestation.
 */
const signerUnderAnchor =
  (purpose: 'wia' | 'ka', name: string, variation: (now: number) => { notBefore?: number; notAfter?: number; keyUsage?: Parameters<typeof createEndEntity>[3]['keyUsage'] }) =>
  async (v: Values): Promise<JwsSigner> => {
    const entity = v.provider;
    const { notBefore, notAfter, keyUsage } = variation(v.now);
    const signer = await createEndEntity(anchorOf(entity, purpose), entity.spec.id, `${entity.spec.id} ${name} signer`, {
      use: 'attestation',
      notBefore: new Date((notBefore ?? v.now - 10 * DAY) * 1000),
      notAfter: new Date((notAfter ?? v.now + 365 * DAY) * 1000),
      dnsNames: [entity.spec.host],
      uris: [entity.issuerUri],
      ...(keyUsage ? { keyUsage } : {}),
    });
    return certifiedSigner(signer);
  };

/** The Wallet Provider's own signer with another `x5c` (or none): the key and the signature stay those of the valid attestation. */
const ownSignerWithChain =
  (purpose: 'wia' | 'ka', chain: (own: CertifiedKey, entity: TestEntity) => string[] | undefined) =>
  async (v: Values): Promise<JwsSigner> => {
    const own = signerFor(v.provider, purpose);
    const { x5c: _x5c, ...signer } = certifiedSigner(own);
    const x5c = chain(own, v.provider);
    return { ...signer, ...(x5c ? { x5c } : {}) };
  };

/** `WP-I`, whose signers an intermediate CA under its anchor issued. */
const wpI = (v: Values) => {
  if (v.provider.spec.id !== 'WP-I' || !v.provider.intermediate) throw new Error(`the fault needs a Wallet Unit of WP-I (CW-I), not of ${v.provider.spec.id}`);
  return v.provider;
};

/** A signer whose certificate an intermediate CA of `WP-I` issued that has itself expired; `x5c` carries both. */
async function underExpiredIntermediate(v: Values): Promise<JwsSigner> {
  const entity = wpI(v);
  const expired = await createIntermediateCa(entity.anchors.issuance, entity.spec.id, `CA-${entity.spec.id}-INT expired`, {
    notBefore: new Date((v.now - 730 * DAY) * 1000),
    notAfter: new Date((v.now - DAY) * 1000),
  });
  const signer = await createEndEntity(expired, entity.spec.id, `${entity.spec.id} signer under an expired intermediate`, {
    use: 'attestation',
    notBefore: new Date((v.now - 400 * DAY) * 1000),
    notAfter: new Date((v.now + 365 * DAY) * 1000),
    dnsNames: [entity.spec.host],
    uris: [entity.issuerUri],
  });
  return certifiedSigner(signer);
}

/**
 * A signer of `WP-I` under an intermediate CA certificate the fault varies: `intermediate` builds that certificate
 * under the anchor `TL-WP` publishes for the service, and the signing certificate is issued under it (or, with `below`,
 * under a further CA certificate that `below` issues under it). `x5c` carries every certificate below the anchor. The
 * signing certificate itself is as the valid one of `WP-I`.
 */
const underIntermediate =
  (
    purpose: 'wia' | 'ka',
    intermediate: (anchor: CertifiedKey, entity: TestEntity, validity: { notBefore: Date; notAfter: Date }, now: number) => Promise<CertifiedKey>,
    below?: (upper: CertifiedKey, entity: TestEntity, validity: { notBefore: Date; notAfter: Date }) => Promise<CertifiedKey>,
  ) =>
  async (v: Values): Promise<JwsSigner> => {
    const entity = wpI(v);
    const validity = { notBefore: new Date((v.now - 30 * DAY) * 1000), notAfter: new Date((v.now + 365 * DAY) * 1000) };
    const upper = await intermediate(anchorOf(entity, purpose), entity, validity, v.now);
    const issuer = below ? await below(upper, entity, validity) : upper;
    const signer = await createEndEntity(issuer, entity.spec.id, `${entity.spec.id} signer under a faulty intermediate`, {
      use: 'attestation',
      notBefore: new Date((v.now - 10 * DAY) * 1000),
      notAfter: new Date((v.now + 365 * DAY) * 1000),
      dnsNames: [entity.spec.host],
      uris: [entity.issuerUri],
    });
    return certifiedSigner(signer);
  };

/**
 * A signing certificate that names the anchor `TL-WP` publishes as its issuer (issuer name and authority key
 * identifier) and carries the signature of another, newly generated key: what a CA with the name of the anchor and a
 * key of its own issues. The chain to the anchor builds; only the signature on the certificate tells that the anchor
 * did not issue it (RFC 5280 section 6.1.3 (a)(1)).
 */
const underLookalikeAnchor = (purpose: 'wia' | 'ka') => async (v: Values): Promise<JwsSigner> => {
  const entity = v.provider;
  const signer = await createEndEntity(anchorOf(entity, purpose), entity.spec.id, `${entity.spec.id} signer under a look-alike CA`, {
    use: 'attestation',
    notBefore: new Date((v.now - 10 * DAY) * 1000),
    notAfter: new Date((v.now + 365 * DAY) * 1000),
    dnsNames: [entity.spec.host],
    uris: [entity.issuerUri],
    signedBy: (await generateEcKeyPair()).privateKey,
  });
  return certifiedSigner(signer);
};

/** An RSA signer of 2048 bits with `RS256`, certified under the anchor of the Wallet Provider's WIA or KA service. */
async function rs256Under(v: Values, purpose: 'wia' | 'ka'): Promise<JwsSigner> {
  const entity = v.provider;
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const certificate = await createCertificateForKey(
    anchorOf(entity, purpose),
    entity.spec.id,
    `${entity.spec.id} RS256 signer`,
    new Uint8Array(publicKey.export({ type: 'spki', format: 'der' })),
    { notBefore: new Date((v.now - 10 * DAY) * 1000), notAfter: new Date((v.now + 365 * DAY) * 1000) },
    { dnsNames: [entity.spec.host], uris: [entity.issuerUri] },
  );
  return { alg: 'RS256', x5c: [b64(certificate.der)], sign: (input) => new Uint8Array(nodeSign('sha256', Buffer.from(input), privateKey)) };
}

/** The certificate path, `x5c`, algorithm, serialization and time faults a WIA and a KA share (issuer catalogue section 8.5). */
function sharedAttestationFaults(purpose: 'wia' | 'ka', statusClaim: 'client_status' | 'key_storage_status', validitySeconds: number): Record<string, AttestationFault> {
  return {
    'signer-cert-expired': { signer: signerUnderAnchor(purpose, 'expired', (now) => ({ notBefore: now - 365 * DAY, notAfter: now - HOUR })) },
    'signer-cert-not-yet-valid': { signer: signerUnderAnchor(purpose, 'future', (now) => ({ notBefore: now + DAY })) },
    'signer-cert-bitflip': {
      signer: ownSignerWithChain(purpose, (own) => [b64(withBrokenSignature(own.certificate).der), ...own.chain.slice(1).map((c) => b64(c.der))]),
    },
    'x5c-missing': { signer: ownSignerWithChain(purpose, () => undefined) },
    'x5c-other-certificate': {
      signer: async (v) => ({ ...keySigner(await generateEcKeyPair()), x5c: signerFor(v.provider, purpose).chain.map((c) => b64(c.der)) }),
    },
    'x5c-with-anchor': { signer: ownSignerWithChain(purpose, (own, entity) => [...own.chain, anchorOf(entity, purpose).certificate].map((c) => b64(c.der))) },
    'signer-cert-key-agreement': { signer: signerUnderAnchor(purpose, 'key agreement', () => ({ keyUsage: ['keyAgreement'] })) },
    'intermediate-missing': { signer: async (v) => ownSignerWithChain(purpose, (own) => [b64(own.certificate.der)])({ ...v, provider: wpI(v) }) },
    'intermediate-expired': { signer: underExpiredIntermediate },
    // Review of 2026-12-18 (issuer catalogue section 8.9): the rest of the certification path (RFC 5280 section 6.1).
    'signer-lookalike-ca': { signer: underLookalikeAnchor(purpose) },
    'intermediate-not-yet-valid': {
      signer: underIntermediate(purpose, (anchor, entity, validity, now) =>
        createIntermediateCa(anchor, entity.spec.id, `CA-${entity.spec.id}-INT not yet valid`, { notBefore: new Date((now + DAY) * 1000), notAfter: validity.notAfter }),
      ),
    },
    // The valid chain of `CW-I` with the signature on the intermediate CA certificate broken: the signing certificate
    // and its key stay those of the valid attestation.
    'intermediate-bitflip': {
      signer: async (v) => ownSignerWithChain(purpose, (own) => [b64(own.certificate.der), ...own.chain.slice(1).map((c) => b64(withBrokenSignature(c).der))])({ ...v, provider: wpI(v) }),
    },
    'intermediate-lookalike-ca': {
      signer: underIntermediate(purpose, async (anchor, entity, validity) =>
        createIntermediateCa(anchor, entity.spec.id, `CA-${entity.spec.id}-INT under a look-alike CA`, validity, { signedBy: (await generateEcKeyPair()).privateKey }),
      ),
    },
    'intermediate-not-ca': {
      signer: underIntermediate(purpose, (anchor, entity, validity) => createIntermediateCa(anchor, entity.spec.id, `${entity.spec.id} certificate without cA`, validity, { cA: false })),
    },
    'intermediate-no-cert-sign': {
      signer: underIntermediate(purpose, (anchor, entity, validity) => createIntermediateCa(anchor, entity.spec.id, `CA-${entity.spec.id}-INT without keyCertSign`, validity, { keyUsage: ['crlSign'] })),
    },
    // An intermediate CA whose `pathLenConstraint` is 0 allows no CA certificate below it; one more is issued under it.
    'path-length-exceeded': {
      signer: underIntermediate(
        purpose,
        (anchor, entity, validity) => createIntermediateCa(anchor, entity.spec.id, `CA-${entity.spec.id}-INT path length 0`, validity, { pathLenConstraint: 0 }),
        (upper, entity, validity) => createIntermediateCa(upper, entity.spec.id, `CA-${entity.spec.id}-SUB`, validity),
      ),
    },
    'alg-none': { assemble: (p) => unsecured(p) },
    rs256: { signer: (v) => rs256Under(v, purpose) },
    'two-part': { after: twoParts },
    'four-part': { after: fourParts },
    'typ-missing': { change: (p) => void (p.header.typ = undefined) },
    'exp-missing': { change: (p) => void delete p.payload.exp },
    'exp-string': { change: (p) => void (p.payload.exp = String(p.payload.exp)) },
    [`${statusClaim === 'client_status' ? 'client-status' : 'key-storage-status'}-missing`]: { change: (p) => void delete p.payload[statusClaim] },
    'status-idx-out-of-range': {
      // The first index beyond the octets of the one-bit list: where the number of entries is no multiple of eight, the
      // padding bits of its last octet are still inside the compressed list.
      change: (p, v) => void (statusList(p.payload, statusClaim).idx = Math.ceil(v.context.twp.statusLists[v.context.twp.units[v.context.unit].provider].statuses.length / 8) * 8),
    },
    'exp-within-skew': {
      change: (p, v) => {
        p.payload.exp = v.now - Math.floor(v.skew / 2);
        p.payload.iat = (p.payload.exp as number) - validitySeconds;
      },
    },
    'exp-beyond-skew': {
      change: (p, v) => {
        p.payload.exp = v.now - v.skew - MINUTE;
        p.payload.iat = (p.payload.exp as number) - validitySeconds;
      },
    },
  };
}

const prefixed = (prefix: 'wia' | 'ka', faults: Record<string, AttestationFault>) =>
  Object.fromEntries(Object.entries(faults).map(([name, fault]) => [`${prefix}.${name}`, fault])) as Partial<Record<IssuerFaultId, AttestationFault>>;

const WIA_FAULTS: Partial<Record<IssuerFaultId, AttestationFault>> = {
  ...prefixed('wia', sharedAttestationFaults('wia', 'client_status', HOUR)),
  'wia.payload-modified': { after: (jwt) => withChangedPayload(jwt, (payload) => void (payload.wallet_version = '1.0.1')) },
  'wia.cnf-missing': { change: (p) => void delete p.payload.cnf },
  'wia.sub-missing': { change: (p) => void delete p.payload.sub },
  'wia.iat-missing': { change: (p) => void delete p.payload.iat },
  'wia.signature-bitflip': { after: (jwt) => flipBitInSegment(jwt, 2) },
  'wia.signer-ca-x': { signer: issuanceSigner('CA-X') },
  'wia.signer-pp-a': { signer: issuanceSigner('PP-A') },
  'wia.signer-ac-a': { signer: issuanceSigner('AC-A') },
  'wia.signer-wp-w': { signer: issuanceSigner('WP-W') },
  'wia.signer-ka-ca': { signer: async (v) => certifiedSigner(signerFor(wpA(v), 'ka')) },
  'wia.exp-past': {
    change: (p, v) => {
      p.payload.exp = v.now - v.skew - HOUR;
      p.payload.iat = (p.payload.exp as number) - HOUR;
    },
  },
  'wia.nbf-future': { change: (p, v) => void (p.payload.nbf = v.now + v.skew + HOUR) },
  'wia.typ-jwt': { change: (p) => void (p.header.typ = 'JWT') },
  'wia.es256k': { signer: (v) => es256kUnder(v, 'wia') },
  'wia.hs256': { assemble: (p) => hs256(p, leafJwkOf(p)) },
  'wia.sub-other': { change: (p) => void (p.payload.sub = 'other-wallet-unit') },
  'wia.maintenance-31-days': { change: (p, v) => void (statusObject(p.payload, 'client_status').exp = v.now + 31 * DAY) },
  'wia.maintenance-tomorrow': { change: (p, v) => void (statusObject(p.payload, 'client_status').exp = v.now + DAY) },
  'wia.ca-x-status-uri': {
    change: (p) => void (statusList(p.payload, 'client_status').uri = tspUrl(p.payload, 'client_status', 'ca-x-wia-status')),
    signer: issuanceSigner('CA-X'),
  },
  'wia.status-uri-private': { change: (p) => void (statusList(p.payload, 'client_status').uri = PRIVATE_STATUS_URI) },
  'wia.status-uri-private-top-level': { change: (p) => void (p.payload.status = { status_list: { uri: PRIVATE_STATUS_URI, idx: 0 } }) },
  'wia.jku-header': { change: (p) => void (p.header.jku = tspUrl(p.payload, 'client_status', 'jku')) },
  'wia.x5u-header': { change: (p) => void (p.header.x5u = tspUrl(p.payload, 'client_status', 'x5u')) },
};

const levels = (claim: 'key_storage' | 'user_authentication', value: string | undefined): AttestationFault => ({
  change: (p) => {
    if (value === undefined) delete p.payload[claim];
    else p.payload[claim] = [value];
  },
});

const KA_FAULTS: Partial<Record<IssuerFaultId, AttestationFault>> = {
  ...prefixed('ka', sharedAttestationFaults('ka', 'key_storage_status', 30 * DAY)),
  'ka.hs256': { assemble: (p) => hs256(p, leafJwkOf(p)) },
  'ka.payload-modified': { after: (jwt) => withChangedPayload(jwt, (payload) => void (payload.certification = `${String(payload.certification)}/changed`)) },
  'ka.iat-missing': { change: (p) => void delete p.payload.iat },
  'ka.attested-keys-missing': { change: (p) => void delete p.payload.attested_keys },
  'ka.iat-string': { change: (p) => void (p.payload.iat = String(p.payload.iat)) },
  'ka.iat-future': {
    change: (p, v) => {
      p.payload.iat = v.now + v.skew + HOUR;
      p.payload.exp = (p.payload.iat as number) + 30 * DAY;
    },
  },
  'ka.nonce-random': { change: (p) => void (p.payload.nonce = base64url.encode(Buffer.from(randomUUID()))) },
  'ka.nonce-replayed': {
    change: (p, v) => {
      if (!v.context.replay?.cNonce) throw new Error('ka.nonce-replayed needs replay.cNonce, the c_nonce of an earlier credential request');
      p.payload.nonce = v.context.replay.cNonce;
    },
  },
  'ka.signature-bitflip': { after: (jwt) => flipBitInSegment(jwt, 2) },
  'ka.signer-ca-x': { signer: issuanceSigner('CA-X') },
  'ka.signer-pp-a': { signer: issuanceSigner('PP-A') },
  'ka.signer-wp-w': { signer: issuanceSigner('WP-W') },
  'ka.signer-wia-ca': { signer: async (v) => certifiedSigner(signerFor(wpA(v), 'wia')) },
  'ka.exp-past': {
    change: (p, v) => {
      p.payload.exp = v.now - v.skew - HOUR;
      p.payload.iat = (p.payload.exp as number) - 30 * DAY;
    },
  },
  'ka.nonce-other-session': {
    change: (p, v) => {
      if (!v.context.otherSessionCNonce) throw new Error('ka.nonce-other-session needs otherSessionCNonce, a c_nonce of another session');
      p.payload.nonce = v.context.otherSessionCNonce;
    },
  },
  'ka.nonce-missing': { change: (p) => void delete p.payload.nonce },
  'ka.key-storage-moderate': levels('key_storage', ISO_18045.moderate),
  'ka.key-storage-basic': levels('key_storage', ISO_18045.basic),
  'ka.key-storage-absent': levels('key_storage', undefined),
  'ka.user-authentication-moderate': levels('user_authentication', ISO_18045.moderate),
  'ka.user-authentication-basic': levels('user_authentication', ISO_18045.basic),
  'ka.user-authentication-absent': levels('user_authentication', undefined),
  'ka.maintenance-31-days': { change: (p, v) => void (statusObject(p.payload, 'key_storage_status').exp = v.now + 31 * DAY) },
  'ka.typ-jwt': { change: (p) => void (p.header.typ = 'JWT') },
  'ka.es256k': { signer: (v) => es256kUnder(v, 'ka') },
  'ka.ca-x-status-uri': {
    change: (p) => void (statusList(p.payload, 'key_storage_status').uri = tspUrl(p.payload, 'key_storage_status', 'ca-x-ka-status')),
    signer: issuanceSigner('CA-X'),
  },
  'ka.status-uri-private': { change: (p) => void (statusList(p.payload, 'key_storage_status').uri = PRIVATE_STATUS_URI) },
  'ka.status-uri-private-top-level': { change: (p) => void (p.payload.status = { status_list: { uri: PRIVATE_STATUS_URI, idx: 0 } }) },
  'ka.jku-header': { change: (p) => void (p.header.jku = tspUrl(p.payload, 'key_storage_status', 'jku')) },
  'ka.x5u-header': { change: (p) => void (p.header.x5u = tspUrl(p.payload, 'key_storage_status', 'x5u')) },
};

/** Applies an attestation fault to a valid WIA or KA; `defaultSigner` signs when the fault names no other. */
async function applyAttestationFault(compact: string, fault: AttestationFault | undefined, v: Values, defaultSigner: JwsSigner, change?: (parts: JwtParts) => void) {
  if (!fault && !change) return compact;
  const parts = partsOf(compact);
  change?.(parts);
  fault?.change?.(parts, v);
  if (fault?.assemble) return fault.assemble(parts, v);
  const signed = await resign(parts, fault?.signer ? await fault.signer(v) : defaultSigner);
  return fault?.after ? fault.after(signed) : signed;
}

// ------------------------------------------------------------------------------------------- PoP and proof

/** Changes of the PoP's or proof's header and claims, applied by the client's `jwt` hook before it signs. */
type PartsChange = (parts: JwtParts, v: Values, keys: EcKeyPair[]) => void;

const POP_CHANGES: Partial<Record<IssuerFaultId, PartsChange>> = {
  'wia-pop.aud-other': (p) => void (p.payload.aud = 'https://other-issuer.example'),
  'wia-pop.iat-stale': (p, v) => void (p.payload.iat = v.now - v.window - v.skew - HOUR),
  'wia-pop.jti-replayed': (p, v) => {
    if (!v.context.replay?.popJti) throw new Error('wia-pop.jti-replayed needs replay.popJti, the jti of an earlier PoP');
    p.payload.jti = v.context.replay.popJti;
  },
  'wia-pop.typ-jwt': (p) => void (p.header.typ = 'JWT'),
  'wia-pop.aud-missing': (p) => void delete p.payload.aud,
  'wia-pop.jti-missing': (p) => void delete p.payload.jti,
  'wia-pop.iat-missing': (p) => void delete p.payload.iat,
  'wia-pop.iss-missing': (p) => void delete p.payload.iss,
  'wia-pop.typ-missing': (p) => void (p.header.typ = undefined),
  'wia-pop.iat-string': (p) => void (p.payload.iat = String(p.payload.iat)),
  'wia-pop.iss-other': (p) => void (p.payload.iss = 'other-wallet-unit'),
  'wia-pop.iat-future': (p, v) => void (p.payload.iat = v.now + v.skew + HOUR),
};

/** Faults that replace the signed PoP in the header of the request: another key, algorithm or serialization. */
type PopReplacement = (pop: string, cnf: JsonWebKey, foreign: ReturnType<typeof foreignKey>) => Promise<string> | string;

const POP_REPLACEMENTS: Partial<Record<IssuerFaultId, PopReplacement>> = {
  'wia-pop.other-key': async (pop) => resign(partsOf(pop), keySigner(await generateEcKeyPair())),
  'wia-pop.alg-none': (pop) => unsecured(partsOf(pop)),
  'wia-pop.hs256': (pop, cnf) => hs256(partsOf(pop), cnf),
  // The WIA of the step carries the secp256k1 key in `cnf` (`applyIssuerFault`), so only the algorithm differs.
  'wia-pop.es256k': (pop, _cnf, foreign) => resign(partsOf(pop), foreign.signer),
  'wia-pop.signature-bitflip': (pop) => flipBitInSegment(pop, 2),
  'wia-pop.payload-modified': (pop) => withChangedPayload(pop, (payload) => void (payload.jti = randomUUID())),
  'wia-pop.jwk-header': async (pop) => {
    const parts = partsOf(pop);
    const key = await generateEcKeyPair();
    parts.header.jwk = publicJwkOf(key.publicJwk);
    return resign(parts, keySigner(key));
  },
  'wia-pop.two-part': twoParts,
  'wia-pop.four-part': fourParts,
};

/** The attested key whose public part a proof header carries. */
const proofKeyOf = (parts: JwtParts, keys: EcKeyPair[]) => {
  const jwk = parts.header.jwk as JsonWebKey;
  const key = keys.find((k) => k.publicJwk.x === jwk.x && k.publicJwk.y === jwk.y);
  if (!key) throw new Error('the proof key is not one of the attested keys');
  return key;
};

const PROOF_CHANGES: Partial<Record<IssuerFaultId, PartsChange>> = {
  'proof.typ-jwt': (p) => void (p.header.typ = 'JWT'),
  'proof.typ-missing': (p) => void (p.header.typ = undefined),
  'proof.aud-other': (p) => void (p.payload.aud = 'https://other-issuer.example'),
  'proof.aud-missing': (p) => void delete p.payload.aud,
  'proof.nonce-missing': (p) => void delete p.payload.nonce,
  'proof.nonce-random': (p) => void (p.payload.nonce = base64url.encode(Buffer.from(randomUUID()))),
  'proof.nonce-replayed': (p, v) => {
    if (!v.context.replay?.cNonce) throw new Error('proof.nonce-replayed needs replay.cNonce, the c_nonce of an earlier credential request');
    p.payload.nonce = v.context.replay.cNonce;
  },
  'proof.iat-past': (p, v) => void (p.payload.iat = v.now - v.window - HOUR),
  'proof.iat-future': (p, v) => void (p.payload.iat = v.now + v.skew + HOUR),
  'proof.iss-other': (p) => void (p.payload.iss = 'other-wallet-unit'),
  'proof.jwk-private': (p, _v, keys) => void (p.header.jwk = { ...publicJwkOf(proofKeyOf(p, keys).publicJwk), d: proofKeyOf(p, keys).privateJwk.d }),
  'proof.jwk-and-x5c': (p, v) => void (p.header.x5c = v.entity('CA-X').signers.issuance.chain.map((c) => Buffer.from(c.der).toString('base64'))),
  'proof.off-curve': (p) => void (p.header.jwk = offCurve(p.header.jwk as JsonWebKey)),
  'proof.iat-missing': (p) => void delete p.payload.iat,
  'proof.iat-string': (p) => void (p.payload.iat = String(p.payload.iat)),
  'proof.iat-within-skew': (p, v) => void (p.payload.iat = v.now + Math.floor(v.skew / 2)),
  'proof.iat-beyond-skew': (p, v) => void (p.payload.iat = v.now + v.skew + MINUTE),
  'proof.jku-header': (p) => void (p.header.jku = new URL(`/jku/${randomUUID()}`, statusUriOf(p)).href),
  'proof.kid-url': (p) => void (p.header.kid = new URL(`/kid/${randomUUID()}`, statusUriOf(p)).href),
};

/** The status list URI of the KA in a proof header: its origin is the Test Status Provider. */
const statusUriOf = (parts: JwtParts) => statusList(partsOf(parts.header[KEY_ATTESTATION_HEADER] as string).payload, 'key_storage_status').uri;

/** Faults that replace the signed proof: another key or algorithm, which the client's own signing cannot produce. */
type ProofReplacement = (proof: string, v: Values, kaSigner: JwsSigner) => Promise<string>;

/** The proof signed by a key outside P-256, with its KA re-issued over that key so only the algorithm differs. */
const foreignProof =
  (kind: 'secp256k1' | 'P-521'): ProofReplacement =>
  async (proof, v, kaSigner) => {
    const parts = partsOf(proof);
    const key = foreignKey(kind);
    const ka = partsOf(parts.header[KEY_ATTESTATION_HEADER] as string);
    ka.payload.attested_keys = [key.publicJwk];
    parts.header.jwk = key.publicJwk;
    parts.header[KEY_ATTESTATION_HEADER] = await resign(ka, kaSigner);
    return resign(parts, key.signer);
  };

const PROOF_REPLACEMENTS: Partial<Record<IssuerFaultId, ProofReplacement>> = {
  'proof.signature-bitflip': async (proof) => flipBitInSegment(proof, 2),
  'proof.alg-none': async (proof) => unsecured(partsOf(proof)),
  'proof.hs256': async (proof) => {
    const parts = partsOf(proof);
    return hs256(parts, parts.header.jwk as JsonWebKey);
  },
  'proof.es256k': foreignProof('secp256k1'),
  'proof.p521': foreignProof('P-521'),
  'proof.key-not-attested': async (proof) => {
    const parts = partsOf(proof);
    const key = await generateEcKeyPair();
    parts.header.jwk = publicJwkOf(key.publicJwk);
    return resign(parts, keySigner(key));
  },
  'proof.two-part': async (proof) => twoParts(proof),
  'proof.four-part': async (proof) => fourParts(proof),
  'proof.payload-modified': async (proof) => withChangedPayload(proof, (payload) => void (payload.iat = (payload.iat as number) + 1)),
  // The `jwk` header stays the attested key; only the signature is another key's.
  'proof.jwk-not-signing-key': async (proof) => resign(partsOf(proof), keySigner(await generateEcKeyPair())),
};

/** Faults of the `proofs` member of the credential request (OpenID4VCI 1.0 section 8.2), applied to the body as built. */
type ProofsChange = (proofs: { jwt: string[] }) => unknown;

const NO_PROOFS = Symbol('no proofs member');

const PROOFS_CHANGES: Partial<Record<IssuerFaultId, ProofsChange>> = {
  'proof.proofs-missing': () => NO_PROOFS,
  'proof.proofs-jwt-empty': () => ({ jwt: [] }),
  'proof.proofs-not-object': ({ jwt }) => jwt[0],
  'proof.proofs-jwt-not-array': ({ jwt }) => ({ jwt: jwt[0] }),
  'proof.proofs-jwt-element-not-string': ({ jwt }) => ({ jwt: jwt.map((proof) => ({ jwt: proof })) }),
  'proof.type-unknown': ({ jwt }) => ({ unknown_proof_type: jwt }),
  'proof.type-unadvertised': ({ jwt }) => ({ di_vp: jwt }),
  'proof.jwt-and-attestation': ({ jwt }) => ({ jwt, attestation: jwt.map((proof) => partsOf(proof).header[KEY_ATTESTATION_HEADER]) }),
};

function changeProofs(request: HttpRequestMessage, change: ProofsChange): HttpRequestMessage {
  const body = JSON.parse(request.body ?? '{}') as Record<string, unknown>;
  const proofs = body.proofs as { jwt?: string[] } | undefined;
  if (!proofs?.jwt?.length) throw new Error('the credential request carries no proofs.jwt');
  const changed = change({ jwt: proofs.jwt });
  if (changed === NO_PROOFS) delete body.proofs;
  else body.proofs = changed;
  return { ...request, body: JSON.stringify(body) };
}

// --------------------------------------------------------------------------------------------------- apply

/** The other Wallet Unit of the same Wallet Provider, or `CW-2` / `CW-1`. */
const otherUnit = (unit: WalletUnitId): WalletUnitId => (unit === 'CW-2' ? 'CW-1' : 'CW-2');

/**
 * Applies one named fault (or none: the valid issuance, with the `keyAttestationNonce` variant if asked) to an issuance
 * of `context.unit`, through the seams of the issuance client.
 */
export async function applyIssuerFault(fault: IssuerFaultId | undefined, context: IssuerFaultContext): Promise<AppliedIssuerFault> {
  const info = fault && issuerFaultInfo(fault);
  if (info?.requiresKeyAttestationNonce && !context.keyAttestationNonce) throw new Error(`${fault} is a fault of the keyAttestationNonce variant`);
  if (info?.unit && context.unit !== info.unit) throw new Error(`${fault} is a fault of the Wallet Unit ${info.unit}, not of ${context.unit}`);
  if (info?.skew === 'within' && (context.skewSeconds ?? 300) < MIN_SKEW_FOR_BOUNDARY) {
    throw new Error(`${fault} needs a declared T_skew of at least ${MIN_SKEW_FOR_BOUNDARY} s, not ${context.skewSeconds} s`);
  }
  const { twp } = context;
  const unitInfo = twp.units[context.unit];
  const provider = twp.entityOf(unitInfo.provider);
  const values = (): Values => ({
    context,
    now: Math.floor((context.now ?? new Date()).getTime() / 1000),
    skew: context.skewSeconds ?? 300,
    window: context.proofWindowSeconds ?? 300,
    provider,
    entity: (id) => {
      const entity = twp.pki.entities[id];
      if (!entity) throw new Error(`no entity ${id} in the test PKI`);
      return entity;
    },
  });
  const wiaSigner = certifiedSigner(signerFor(provider, 'wia'));
  const kaSigner = certifiedSigner(signerFor(provider, 'ka'));
  const base = walletUnitOf(twp, context.unit);
  let keys: EcKeyPair[] = [];
  // `wia-pop.es256k`: the secp256k1 key the WIA names in `cnf` and the PoP is signed with.
  const foreign = fault === 'wia-pop.es256k' ? foreignKey('secp256k1') : undefined;
  const foreignCnf = foreign ? (parts: JwtParts) => void (parts.payload.cnf = { jwk: foreign.publicJwk }) : undefined;

  const unit: WalletUnitBinding = {
    ...base,
    wia: async () => applyAttestationFault(await base.wia(), info?.point === 'wia' ? WIA_FAULTS[fault!] : undefined, values(), wiaSigner, foreignCnf),
    keyAttestation: async (): Promise<KeyAttestationWithKeys> => {
      const ka = fault === 'ka.other-unit' ? await twp.keyAttestation(otherUnit(context.unit)) : await base.keyAttestation();
      keys = ka.keys;
      return ka;
    },
  };

  const jwt: JwtHook = async (point, parts) => {
    const v = values();
    if (point === 'wia-pop' && fault && POP_CHANGES[fault]) POP_CHANGES[fault]!(parts, v, keys);
    if (point === 'proof') {
      const ka = parts.header[KEY_ATTESTATION_HEADER];
      if (fault === 'ka.missing') delete parts.header[KEY_ATTESTATION_HEADER];
      else if (typeof ka === 'string') {
        const kaFault = info?.point === 'ka' ? KA_FAULTS[fault!] : undefined;
        const nonce = parts.payload.nonce;
        const withNonce = context.keyAttestationNonce ? (kaParts: JwtParts) => void (kaParts.payload.nonce = nonce) : undefined;
        parts.header[KEY_ATTESTATION_HEADER] = await applyAttestationFault(ka, kaFault, v, kaSigner, withNonce);
      }
      if (fault && PROOF_CHANGES[fault]) PROOF_CHANGES[fault]!(parts, v, keys);
    }
    return parts;
  };

  const request: RequestHook = async (step, message) => {
    // The requests that authenticate the client: the token request, and in the authorization code flow first the pushed
    // authorization request (RFC 9126 section 2.1). A fault of the WIA's or PoP's headers applies to each of them.
    const authenticates = step === 'token' || step === 'par';
    if (authenticates && fault === 'wia.missing') return withoutHeaders(message, [CLIENT_ATTESTATION_HEADER, CLIENT_ATTESTATION_POP_HEADER]);
    if (authenticates && fault === 'wia-pop.missing') return withoutHeaders(message, [CLIENT_ATTESTATION_POP_HEADER]);
    if (authenticates && fault && POP_REPLACEMENTS[fault]) {
      return replaceHeader(message, CLIENT_ATTESTATION_POP_HEADER, async (pop) => POP_REPLACEMENTS[fault]!(pop, base.instanceKey.publicJwk, foreign as ReturnType<typeof foreignKey>));
    }
    if (step === 'credential' && fault && PROOF_REPLACEMENTS[fault]) return replaceProofs(message, (proof) => PROOF_REPLACEMENTS[fault]!(proof, values(), kaSigner));
    if (step === 'credential' && fault && PROOFS_CHANGES[fault]) return changeProofs(message, PROOFS_CHANGES[fault]!);
    return message;
  };

  return { unit, hooks: { jwt, request } };
}
