// The fault layer for mdoc (harness design section 4.3): the faults of the issued mdoc, of the Status List Token in CWT
// format and of the identifier list. Each one decodes the valid artifact as raw CBOR, changes it and assembles and
// signs the COSE structure again, so no library stands between a valid artifact and its deliberate fault.
import { createPublicKey, generateKeyPairSync, randomUUID, sign as nodeSign, createHmac } from 'node:crypto';
import { type FaultId, faultInfo, type FaultPoint } from '@eudi-pcaf/core';
import { createCertificate } from '@owf/x509';
import {
  type CborMap,
  COSE,
  COSE_ALG,
  type CoseStructure,
  coseValue,
  decodeCbor,
  decodeEmbedded,
  embedded,
  encodeCbor,
  macStructure,
  readCose,
  sigStructure,
  Tagged,
  tdate,
  x5chainValue,
} from './cbor';
import { derEcdsaSignature, generateEcKeyPair, randomSerial, sha256, signEs256 } from './crypto';
import { BOUNDARY_LIST_LIFETIME, decompressionBomb, EXPIRED_LIFETIME, justOutside, otherSigner, type ServedStatusList, type StatusListFaultContext, withBadEscape, withinSkew, withoutScheme, withSpace } from './faults';
import type { CertifiedKey, TestEntity } from './pki';
import { createHash } from 'node:crypto';
import { foreignSigner, isSignerFault } from './signers';
import { isRobustMdocCredentialFault, robustMdocCredential } from './robustness';
import { isPolicyMdocFault, isPolicyStatusListCwtFault, policyMdocCredential, policyStatusListCwt } from './policy-faults';

const HOUR = 3600;
const DAY_MS = 24 * 60 * 60 * 1000;
const seconds = (date: Date) => Math.floor(date.getTime() / 1000);

function ensure(fault: FaultId, point: FaultPoint, format: string) {
  const info = faultInfo(fault);
  if (info.point !== point || info.format !== format) throw new Error(`fault ${fault} does not apply to the ${point} in ${format} format`);
}

/** Flips one bit in the middle of a byte string. */
export function flipBitInBytes(bytes: Uint8Array): Uint8Array {
  if (bytes.length === 0) throw new Error('nothing to flip');
  const copy = new Uint8Array(bytes);
  copy[Math.floor(copy.length / 2)] ^= 0x01;
  return copy;
}

/** The COSE structure with `nil` in place of its signature, which RFC 9052 section 4.2 defines as a byte string. */
export const withNilSignature = (structure: CoseStructure): unknown => {
  const array = [structure.protectedBytes, structure.unprotectedHeader, structure.payload, null];
  return structure.tag === undefined ? array : new Tagged(structure.tag, array);
};

/** Signs a changed COSE_Sign1 again with ES256, keeping its tag and headers. */
async function resign(structure: CoseStructure, payload: Uint8Array, privateKey: CryptoKey, protectedHeader = structure.protectedHeader) {
  const protectedBytes = encodeCbor(protectedHeader);
  const signature = await signEs256(privateKey, sigStructure(protectedBytes, payload));
  return coseValue({ tag: structure.tag, protectedBytes, unprotectedHeader: structure.unprotectedHeader, payload, signature });
}

// --------------------------------------------------------------------------- mdoc

export interface MdocFaultContext {
  /** The document signer that signed the MSO; the changed MSO is signed with it again. */
  signer: CertifiedKey;
  now: Date;
  /** `T_skew`, seconds. */
  skewSeconds: number;
  /** Number of entries in the referenced status list (for `mdoc.status-idx-out-of-range`). */
  statusListEntries?: number;
  /** The issuing entity, for the faults that certify another key under its anchor. */
  issuer?: TestEntity;
}

/** The administrative expiry date of `default_credential_pid` in mdoc format, and a day that does not exist. */
const EXPIRY_DATE = '2031-08-31';
export const IMPOSSIBLE_DATE = '2031-02-30';

/** A header label of the private-use range of the COSE Header Parameters registry (below -65536), for `mdoc.issuer-auth-crit-unknown`. */
const PRIVATE_COSE_LABEL = -65537;

/** The docType of the faults that present an mdoc of another type: an mDL (ISO/IEC 18013-5). */
export const OTHER_DOCTYPE = 'org.iso.18013.5.1.mDL';

/** The `IssuerSignedItem` of `element`, decoded, with its namespace, the namespace array and its index. */
function issuerSignedItem(issuerSigned: CborMap, element: string) {
  for (const [namespace, items] of issuerSigned.get('nameSpaces') as Map<string, unknown[]>) {
    const index = items.findIndex((item) => decodeEmbedded<CborMap>(item).get('elementIdentifier') === element);
    if (index >= 0) return { namespace, items, index, item: decodeEmbedded<CborMap>(items[index]) };
  }
  throw new Error(`the mdoc has no IssuerSignedItem for ${element}`);
}

/**
 * The CBOR encoding of `map` in which the unsigned integer that follows the text key `key` is written in the next
 * larger form (RFC 8949 section 3.1 prefers the shortest form but does not require it), so the content is the same and
 * the bytes are not.
 */
function withWiderUnsigned(map: CborMap, key: string): Uint8Array {
  const bytes = encodeCbor(map);
  const at = Buffer.from(bytes).indexOf(Buffer.from(encodeCbor(key)));
  if (at < 0) throw new Error(`the item has no key ${key}`);
  const head = at + encodeCbor(key).length;
  const info = (bytes[head] as number) & 0x1f;
  if (bytes[head] >> 5 !== 0 || info > 26) throw new Error(`the value of ${key} is not an unsigned integer of at most 32 bits`);
  const size = info < 24 ? 0 : 1 << (info - 24);
  const value = bytes.slice(head + 1, head + 1 + size);
  const wider = info < 24 ? [0x18, info] : [0x19 + (info - 24), ...new Array<number>(size).fill(0), ...value];
  return Uint8Array.from([...bytes.slice(0, head), ...wider, ...bytes.slice(head + 1 + size)]);
}

const statusListEntryOf = (mso: CborMap): CborMap => {
  const entry = (mso.get('status') as CborMap | undefined)?.get('status_list');
  if (!(entry instanceof Map)) throw new Error('the MSO has no status_list entry to change');
  return entry;
};
const validityInfoOf = (mso: CborMap) => mso.get('validityInfo') as CborMap;
/** A tdate of the `validityInfo` of a valid MSO, as it is encoded and as a date. */
const validityDate = (mso: CborMap, element: 'signed' | 'validFrom' | 'validUntil') => {
  const tagged = validityInfoOf(mso).get(element);
  if (!(tagged instanceof Tagged) || tagged.tag !== 0 || typeof tagged.value !== 'string') throw new Error(`the MSO has no tdate ${element} to change`);
  return { tagged, date: new Date(tagged.value) };
};

const MDOC_CHANGES: Partial<Record<FaultId, (mso: CborMap, ctx: MdocFaultContext) => void>> = {
  'mdoc.valid-until-past': (m, c) => void validityInfoOf(m).set('validUntil', tdate(new Date(c.now.getTime() - (c.skewSeconds + HOUR) * 1000))),
  'mdoc.valid-from-future': (m, c) => void validityInfoOf(m).set('validFrom', tdate(new Date(c.now.getTime() + (c.skewSeconds + HOUR) * 1000))),
  'mdoc.expected-update-past': (m, c) => void validityInfoOf(m).set('expectedUpdate', tdate(new Date(c.now.getTime() - DAY_MS))),
  // Time values at the boundary of the clock tolerance, missing, in another encoding or inconsistent (catalogue section 8.7).
  'mdoc.valid-until-within-skew': (m, c) => void validityInfoOf(m).set('validUntil', tdate(new Date(c.now.getTime() - withinSkew(c.skewSeconds) * 1000))),
  'mdoc.valid-until-just-past': (m, c) => void validityInfoOf(m).set('validUntil', tdate(new Date(c.now.getTime() - justOutside(c.skewSeconds) * 1000))),
  'mdoc.valid-from-within-skew': (m, c) => void validityInfoOf(m).set('validFrom', tdate(new Date(c.now.getTime() + withinSkew(c.skewSeconds) * 1000))),
  'mdoc.valid-from-just-future': (m, c) => void validityInfoOf(m).set('validFrom', tdate(new Date(c.now.getTime() + justOutside(c.skewSeconds) * 1000))),
  'mdoc.no-signed': (m) => void validityInfoOf(m).delete('signed'),
  'mdoc.no-valid-from': (m) => void validityInfoOf(m).delete('validFrom'),
  'mdoc.no-valid-until': (m) => void validityInfoOf(m).delete('validUntil'),
  'mdoc.valid-until-not-a-date': (m) => void validityInfoOf(m).set('validUntil', new Tagged(0, 'not a date')),
  'mdoc.signed-not-a-date': (m) => void (validityDate(m, 'signed'), validityInfoOf(m).set('signed', new Tagged(0, 'not a date'))),
  'mdoc.valid-from-not-a-date': (m) => void (validityDate(m, 'validFrom'), validityInfoOf(m).set('validFrom', new Tagged(0, 'not a date'))),
  'mdoc.valid-until-untagged': (m) => void validityInfoOf(m).set('validUntil', (validityDate(m, 'validUntil').tagged.value as string)),
  'mdoc.valid-until-epoch': (m) => void validityInfoOf(m).set('validUntil', new Tagged(1, Math.floor(validityDate(m, 'validUntil').date.getTime() / 1000))),
  'mdoc.signed-future': (m, c) => void validityInfoOf(m).set('signed', tdate(new Date(c.now.getTime() + (c.skewSeconds + HOUR) * 1000))),
  'mdoc.valid-from-before-signed': (m) => void validityInfoOf(m).set('validFrom', tdate(new Date(validityDate(m, 'signed').date.getTime() - DAY_MS))),
  'mdoc.valid-until-before-valid-from': (m) => void validityInfoOf(m).set('validUntil', tdate(new Date(validityDate(m, 'validFrom').date.getTime() - DAY_MS))),
  'mdoc.status-no-idx': (m) => void statusListEntryOf(m).delete('idx'),
  'mdoc.status-no-uri': (m) => void statusListEntryOf(m).delete('uri'),
  'mdoc.status-idx-negative': (m) => void statusListEntryOf(m).set('idx', -1),
  'mdoc.status-idx-text': (m) => void statusListEntryOf(m).set('idx', '7'),
  'mdoc.status-uri-invalid': (m) => void statusListEntryOf(m).set('uri', 'not a uri'),
  'mdoc.status-idx-out-of-range': (m, c) => {
    if (c.statusListEntries === undefined) throw new Error('mdoc.status-idx-out-of-range needs the size of the status list');
    statusListEntryOf(m).set('idx', c.statusListEntries);
  },
  'mdoc.no-status': (m) => void m.delete('status'),
  // A status reference that is present and cannot be used (catalogue section 8.8); the valid reference is read first,
  // so each fault changes an MSO that has one.
  'mdoc.status-empty': (m) => void (statusListEntryOf(m), m.set('status', new Map())),
  'mdoc.status-not-map': (m) => void (statusListEntryOf(m), m.set('status', 'status_list')),
  'mdoc.status-list-not-map': (m) => {
    const entry = statusListEntryOf(m);
    (m.get('status') as CborMap).set('status_list', [entry.get('idx'), entry.get('uri')]);
  },
  'mdoc.status-idx-fraction': (m) => void statusListEntryOf(m).set('idx', Number(statusListEntryOf(m).get('idx')) + 0.5),
  'mdoc.status-uri-empty': (m) => void statusListEntryOf(m).set('uri', ''),
  'mdoc.status-uri-no-scheme': (m) => void statusListEntryOf(m).set('uri', withoutScheme(String(statusListEntryOf(m).get('uri')))),
  'mdoc.status-uri-space': (m) => void statusListEntryOf(m).set('uri', withSpace(String(statusListEntryOf(m).get('uri')))),
  'mdoc.status-uri-bad-escape': (m) => void statusListEntryOf(m).set('uri', withBadEscape(String(statusListEntryOf(m).get('uri')))),
  'mdoc.status-uri-bstr': (m) => void statusListEntryOf(m).set('uri', new TextEncoder().encode(String(statusListEntryOf(m).get('uri')))),
  'mdoc.no-device-key': (m) => void m.delete('deviceKeyInfo'),
  // RFC 9053 section 7.1: the curve P-256 (1) belongs to the key type EC2 (2); the key type becomes OKP (1).
  'mdoc.device-key-okp-p256': (m) => void ((m.get('deviceKeyInfo') as CborMap).get('deviceKey') as CborMap).set(1, 1),
  'mdoc.mso-doctype-other': (m) => void m.set('docType', OTHER_DOCTYPE),
  'mdoc.doctype-other': (m) => void m.set('docType', OTHER_DOCTYPE),
};

/** Applies a credential fault to an issued mdoc (`IssuerSigned`, CBOR) and returns the changed `IssuerSigned`. */
export async function applyMdocFault(fault: FaultId, issuerSignedBytes: Uint8Array, ctx: MdocFaultContext): Promise<Uint8Array> {
  ensure(fault, 'credential', 'mso_mdoc');
  if (isRobustMdocCredentialFault(fault)) return robustMdocCredential(issuerSignedBytes, fault);
  if (isPolicyMdocFault(fault)) return policyMdocCredential(issuerSignedBytes, ctx.signer, ctx.issuer);
  const issuerSigned = decodeCbor<CborMap>(issuerSignedBytes);
  const issuerAuth = readCose(issuerSigned.get('issuerAuth'));
  const mso = decodeEmbedded<CborMap>(decodeCbor(issuerAuth.payload ?? new Uint8Array()));
  // A signer fault is applied when the mdoc is issued (forgePresentation): the MSO stays the one of a valid mdoc.
  if (isSignerFault(fault)) return issuerSignedBytes;
  switch (fault) {
    case 'mdoc.signature-bitflip':
      issuerSigned.set('issuerAuth', coseValue({ ...issuerAuth, signature: flipBitInBytes(issuerAuth.signature) }));
      return encodeCbor(issuerSigned);
    case 'mdoc.signature-der':
      issuerSigned.set('issuerAuth', coseValue({ ...issuerAuth, signature: derEcdsaSignature(issuerAuth.signature) }));
      return encodeCbor(issuerSigned);
    case 'mdoc.signature-empty':
      issuerSigned.set('issuerAuth', coseValue({ ...issuerAuth, signature: new Uint8Array(0) }));
      return encodeCbor(issuerSigned);
    case 'mdoc.signature-nil':
      issuerSigned.set('issuerAuth', withNilSignature(issuerAuth));
      return encodeCbor(issuerSigned);
    case 'mdoc.other-key':
      // A valid ES256 signature by a key the document signer certificate does not certify; `x5chain` stays as it is.
      issuerSigned.set('issuerAuth', await resign(issuerAuth, issuerAuth.payload as Uint8Array, (await generateEcKeyPair()).privateKey));
      return encodeCbor(issuerSigned);
    case 'mdoc.issuer-auth-esp256': {
      // RFC 9864 section 2.1: ESP256 (-9) is ECDSA on P-256 with SHA-256, the signature ES256 makes with a P-256 key.
      const header = new Map(issuerAuth.protectedHeader);
      header.set(COSE.alg, COSE_ALG.ESP256);
      issuerSigned.set('issuerAuth', await resign(issuerAuth, issuerAuth.payload as Uint8Array, ctx.signer.key.privateKey, header));
      return encodeCbor(issuerSigned);
    }
    case 'mdoc.issuer-auth-mac0-public-key': {
      // The array of a COSE_Mac0 has the form of a COSE_Sign1; IssuerAuth is untagged, so `alg` alone tells them apart.
      const header = new Map(issuerAuth.protectedHeader);
      header.set(COSE.alg, COSE_ALG.HMAC256);
      const protectedBytes = encodeCbor(header);
      const payload = issuerAuth.payload as Uint8Array;
      const tag = new Uint8Array(createHmac('sha256', macKeyOf(ctx.signer)).update(macStructure(protectedBytes, payload)).digest());
      issuerSigned.set('issuerAuth', coseValue({ tag: issuerAuth.tag, protectedBytes, unprotectedHeader: issuerAuth.unprotectedHeader, payload, signature: tag }));
      return encodeCbor(issuerSigned);
    }
    case 'mdoc.issuer-auth-no-alg':
    case 'mdoc.issuer-auth-alg-unprotected': {
      // RFC 9052 section 3: a protected header without entries is a byte string of length zero.
      const header = new Map(issuerAuth.protectedHeader);
      header.delete(COSE.alg);
      const protectedBytes = header.size ? encodeCbor(header) : new Uint8Array(0);
      const unprotectedHeader = new Map(issuerAuth.unprotectedHeader);
      if (fault === 'mdoc.issuer-auth-alg-unprotected') unprotectedHeader.set(COSE.alg, COSE_ALG.ES256);
      const payload = issuerAuth.payload as Uint8Array;
      const signature = await signEs256(ctx.signer.key.privateKey, sigStructure(protectedBytes, payload));
      issuerSigned.set('issuerAuth', coseValue({ tag: issuerAuth.tag, protectedBytes, unprotectedHeader, payload, signature }));
      return encodeCbor(issuerSigned);
    }
    case 'mdoc.no-x5chain': {
      // The x5chain is in the unprotected header, which the signature does not cover.
      const unprotectedHeader = new Map(issuerAuth.unprotectedHeader);
      unprotectedHeader.delete(COSE.x5chain);
      issuerSigned.set('issuerAuth', coseValue({ ...issuerAuth, unprotectedHeader }));
      return encodeCbor(issuerSigned);
    }
    case 'mdoc.digest-algorithm-unknown':
      // A name without an algorithm: the value digests cannot follow it and stay as they are.
      mso.set('digestAlgorithm', 'SHA-999');
      issuerSigned.set('issuerAuth', await resign(issuerAuth, encodeCbor(embedded(mso)), ctx.signer.key.privateKey));
      return encodeCbor(issuerSigned);
    case 'mdoc.issuer-auth-duplicate-label': {
      // RFC 9052 section 3: a label that appears several times makes the message malformed. The map holds the entries
      // of the valid protected header (`alg`) and `alg` again, and the signature covers these bytes.
      const alg = encodeCbor(new Map([[COSE.alg, COSE_ALG.ES256]])).slice(1);
      const protectedBytes = Uint8Array.from([0xa0 + issuerAuth.protectedHeader.size + 1, ...issuerAuth.protectedBytes.slice(1), ...alg]);
      const payload = issuerAuth.payload as Uint8Array;
      const signature = await signEs256(ctx.signer.key.privateKey, sigStructure(protectedBytes, payload));
      issuerSigned.set('issuerAuth', coseValue({ tag: issuerAuth.tag, protectedBytes, unprotectedHeader: issuerAuth.unprotectedHeader, payload, signature }));
      return encodeCbor(issuerSigned);
    }
    case 'mdoc.issuer-auth-crit-unknown': {
      // RFC 9052 section 3.1: `crit` (2) lists a private label the protected header carries and no verifier understands.
      const header = new Map(issuerAuth.protectedHeader);
      header.set(PRIVATE_COSE_LABEL, 1);
      header.set(COSE.crit, [PRIVATE_COSE_LABEL]);
      issuerSigned.set('issuerAuth', await resign(issuerAuth, issuerAuth.payload as Uint8Array, ctx.signer.key.privateKey, header));
      return encodeCbor(issuerSigned);
    }
    case 'mdoc.issuer-auth-es384-p256':
    case 'mdoc.issuer-auth-esp384-p256': {
      // ECDSA with SHA-384 by the document signer's P-256 key, so r and s are 32 octets each, under an alg that names
      // SHA-384: ES384 (-35, polymorphic) or ESP384 (-51, which RFC 9864 fixes to P-384).
      const header = new Map(issuerAuth.protectedHeader);
      header.set(COSE.alg, fault === 'mdoc.issuer-auth-es384-p256' ? COSE_ALG.ES384 : COSE_ALG.ESP384);
      const protectedBytes = encodeCbor(header);
      const payload = issuerAuth.payload as Uint8Array;
      const signed = await globalThis.crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-384' }, ctx.signer.key.privateKey, Uint8Array.from(sigStructure(protectedBytes, payload)));
      issuerSigned.set('issuerAuth', coseValue({ tag: issuerAuth.tag, protectedBytes, unprotectedHeader: issuerAuth.unprotectedHeader, payload, signature: new Uint8Array(signed) }));
      return encodeCbor(issuerSigned);
    }
    case 'mdoc.mso-not-tag24':
      issuerSigned.set('issuerAuth', await resign(issuerAuth, encodeCbor(mso), ctx.signer.key.privateKey));
      return encodeCbor(issuerSigned);
    case 'mdoc.digest-reencoded-item': {
      const { items, index, item } = issuerSignedItem(issuerSigned, 'family_name');
      items[index] = new Tagged(24, withWiderUnsigned(item, 'digestID'));
      return encodeCbor(issuerSigned);
    }
    case 'mdoc.digest-truncated': {
      const { namespace, item } = issuerSignedItem(issuerSigned, 'family_name');
      const digests = (mso.get('valueDigests') as CborMap).get(namespace) as CborMap;
      digests.set(item.get('digestID'), (digests.get(item.get('digestID')) as Uint8Array).slice(0, 20));
      issuerSigned.set('issuerAuth', await resign(issuerAuth, encodeCbor(embedded(mso)), ctx.signer.key.privateKey));
      return encodeCbor(issuerSigned);
    }
    case 'mdoc.element-value-changed':
    case 'mdoc.digest-id-unknown': {
      const { items, index, item } = issuerSignedItem(issuerSigned, 'family_name');
      if (fault === 'mdoc.element-value-changed') item.set('elementValue', 'Musterfrau');
      else item.set('digestID', 0xfffff);
      items[index] = embedded(item);
      return encodeCbor(issuerSigned);
    }
    case 'mdoc.digest-sha1':
    case 'mdoc.digest-sha384':
    case 'mdoc.digest-sha512': {
      const [hash, name] = { 'mdoc.digest-sha1': ['sha1', 'SHA-1'], 'mdoc.digest-sha384': ['sha384', 'SHA-384'], 'mdoc.digest-sha512': ['sha512', 'SHA-512'] }[fault];
      const valueDigests = mso.get('valueDigests') as CborMap;
      for (const [namespace, items] of issuerSigned.get('nameSpaces') as Map<string, unknown[]>) {
        const digests = valueDigests.get(namespace) as CborMap;
        for (const item of items) {
          digests.set(decodeEmbedded<CborMap>(item).get('digestID'), new Uint8Array(createHash(hash).update(encodeCbor(item)).digest()));
        }
      }
      mso.set('digestAlgorithm', name);
      issuerSigned.set('issuerAuth', await resign(issuerAuth, encodeCbor(embedded(mso)), ctx.signer.key.privateKey));
      return encodeCbor(issuerSigned);
    }
    case 'mdoc.es256k':
    case 'mdoc.key-p192':
    case 'mdoc.key-rsa1024': {
      if (!ctx.issuer) throw new Error(`fault ${fault} needs the issuing entity`);
      const signer = await foreignSigner(fault === 'mdoc.es256k' ? 'secp256k1' : fault === 'mdoc.key-p192' ? 'p192' : 'rsa1024', ctx.issuer, 'mso_mdoc', ctx.now);
      const header = new Map(issuerAuth.protectedHeader);
      header.set(COSE.alg, signer.coseAlg);
      const protectedBytes = encodeCbor(header);
      const unprotectedHeader = new Map(issuerAuth.unprotectedHeader);
      unprotectedHeader.set(COSE.x5chain, x5chainValue([signer.certificate.der]));
      const payload = issuerAuth.payload as Uint8Array;
      const signature = signer.sign(sigStructure(protectedBytes, payload));
      issuerSigned.set('issuerAuth', coseValue({ tag: issuerAuth.tag, protectedBytes, unprotectedHeader, payload, signature }));
      return encodeCbor(issuerSigned);
    }
  }
  if (fault === 'mdoc.expiry-date-impossible' || fault === 'mdoc.expiry-date-tstr') {
    // The administrative expiry date of the PID in another value or encoding. The item is changed in the raw CBOR,
    // because a date library turns a day that does not exist into the day it overflows to; the MSO then digests the
    // changed item, so the value is the only difference.
    const { namespace, items, index, item } = issuerSignedItem(issuerSigned, 'expiry_date');
    item.set('elementValue', fault === 'mdoc.expiry-date-tstr' ? EXPIRY_DATE : new Tagged(1004, IMPOSSIBLE_DATE));
    items[index] = embedded(item);
    ((mso.get('valueDigests') as CborMap).get(namespace) as CborMap).set(item.get('digestID'), sha256(encodeCbor(items[index])));
    issuerSigned.set('issuerAuth', await resign(issuerAuth, encodeCbor(embedded(mso)), ctx.signer.key.privateKey));
    return encodeCbor(issuerSigned);
  }
  const change = MDOC_CHANGES[fault];
  if (!change) throw new Error(`fault ${fault} is not implemented`);
  change(mso, ctx);
  issuerSigned.set('issuerAuth', await resign(issuerAuth, encodeCbor(embedded(mso)), ctx.signer.key.privateKey));
  return encodeCbor(issuerSigned);
}

/** COSE elliptic curve secp256k1 (RFC 8812 section 3.1). */
const COSE_CRV_SECP256K1 = 8;

/**
 * Binds an issued mdoc to a device key on secp256k1, which @owf/mdoc does not issue: the MSO's `deviceKey` becomes that
 * EC2 key and the IssuerAuth is signed again by the document signer (the `ES256K` device authentication fault).
 */
export async function bindMdocToSecp256k1Key(issuerSignedBytes: Uint8Array, publicJwk: JsonWebKey, signer: CertifiedKey): Promise<Uint8Array> {
  if (publicJwk.crv !== 'secp256k1' || !publicJwk.x || !publicJwk.y) throw new Error('not a secp256k1 public key');
  const issuerSigned = decodeCbor<CborMap>(issuerSignedBytes);
  const issuerAuth = readCose(issuerSigned.get('issuerAuth'));
  const mso = decodeEmbedded<CborMap>(decodeCbor(issuerAuth.payload ?? new Uint8Array()));
  const deviceKey = new Map<number, unknown>([
    [1, 2],
    [-1, COSE_CRV_SECP256K1],
    [-2, new Uint8Array(Buffer.from(publicJwk.x, 'base64url'))],
    [-3, new Uint8Array(Buffer.from(publicJwk.y, 'base64url'))],
  ]);
  (mso.get('deviceKeyInfo') as CborMap).set('deviceKey', deviceKey);
  issuerSigned.set('issuerAuth', await resign(issuerAuth, encodeCbor(embedded(mso)), signer.key.privateKey));
  return encodeCbor(issuerSigned);
}

// --------------------------------------------------------------------------- Status List Token (CWT)

const STATUS_LIST_CWT = 'application/statuslist+cwt';
const CLAIM = { iss: 1, sub: 2, exp: 4, nbf: 5, iat: 6, ttl: 65534, statusList: 65533, identifierList: 65530 } as const;

/**
 * A certificate under the issuer's revocation anchor whose key is on secp256k1, or on P-192 (`prime192v1`), and that
 * key. The P-192 key signs under the algorithm of the valid list (`ES256`), so the curve of the key is the only
 * difference, as for `credential.key-p192`.
 */
async function secp256k1Signer(ctx: StatusListFaultContext, namedCurve: 'secp256k1' | 'prime192v1' = 'secp256k1') {
  const anchor = ctx.pki.entities[ctx.issuer].anchors.revocation;
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve });
  const certificate = await createCertificate({
    subject: [
      ['countryName', 'DE'],
      ['organizationName', ctx.issuer],
      ['commonName', `${ctx.issuer} ${namedCurve === 'secp256k1' ? 'ES256K' : 'P-192'} status list signer`],
    ],
    subjectPublicKey: new Uint8Array(publicKey.export({ type: 'spki', format: 'der' })),
    issuerCertificate: anchor.certificate.der,
    serialNumber: randomSerial(),
    notBefore: new Date(ctx.now.getTime() - DAY_MS),
    notAfter: new Date(ctx.now.getTime() + 365 * DAY_MS),
    signatureAlgorithm: 'ES256',
    keyUsage: ['digitalSignature'],
    hasher: (data: ArrayBuffer) => sha256(new Uint8Array(data)),
    signer: (tbs: Uint8Array) => signEs256(anchor.key.privateKey, tbs),
  });
  return { certificate, privateKey };
}

/** The DER SubjectPublicKeyInfo of a signer certificate: the "encoded public key" of the COSE_Mac0 confusion. */
export function macKeyOf(signer: CertifiedKey): Uint8Array {
  return new Uint8Array(createPublicKey({ key: signer.certificate.pem, format: 'pem' }).export({ type: 'spki', format: 'der' }));
}

const cwt = (value: unknown): ServedStatusList => ({ body: encodeCbor(value), contentType: STATUS_LIST_CWT });

/**
 * Ends the validity period of a CWT claims set at `exp`: the issued at claim (6) and, if present, the not before claim
 * (5) stay as far before it as in the valid list, but at most `EXPIRED_LIFETIME` (see `endValidityAt` for the JWT
 * formats).
 */
function endCwtValidityAt(claims: CborMap, exp: number): void {
  const current = claims.get(CLAIM.exp);
  if (typeof current !== 'number') throw new Error('the claims set has no expiration time to move');
  for (const claim of [CLAIM.iat, CLAIM.nbf]) {
    const value = claims.get(claim);
    if (typeof value === 'number') claims.set(claim, exp - Math.min(current - value, EXPIRED_LIFETIME));
  }
  claims.set(CLAIM.exp, exp);
}

/** The numeric claim `claim` of a CWT claims set, which a fault needs in order to change it. */
function cwtNumber(claims: CborMap, claim: number): number {
  const value = claims.get(claim);
  if (typeof value !== 'number') throw new Error(`the claims set has no numeric claim ${claim} to change`);
  return value;
}

/** Ends the validity period of a CWT claims set at `exp` and starts it `BOUNDARY_LIST_LIFETIME` seconds earlier (see there). */
function endCwtValidityShortlyAt(claims: CborMap, exp: number): void {
  cwtNumber(claims, CLAIM.exp);
  claims.set(CLAIM.iat, exp - BOUNDARY_LIST_LIFETIME);
  claims.set(CLAIM.exp, exp);
}

/** Applies a Status List Token fault to a valid token in CWT format and returns what the Test Status Provider serves. */
export async function applyStatusListCwtFault(fault: FaultId, token: Uint8Array, ctx: StatusListFaultContext): Promise<ServedStatusList> {
  ensure(fault, 'status-list', 'cwt');
  if (isPolicyStatusListCwtFault(fault)) return { body: await policyStatusListCwt(fault, token, ctx.signer, ctx.now, ctx.skewSeconds), contentType: STATUS_LIST_CWT };
  const structure = readCose(decodeCbor(token));
  const claims = decodeCbor<CborMap>(structure.payload ?? new Uint8Array());
  const list = () => claims.get(CLAIM.statusList) as CborMap;
  const withClaims = async (change: () => void) => {
    change();
    return cwt(await resign(structure, encodeCbor(claims), ctx.signer.key.privateKey));
  };
  const withHeader = async (change: (header: CborMap) => void) => {
    const header = new Map(structure.protectedHeader);
    change(header);
    return cwt(await resign(structure, structure.payload as Uint8Array, ctx.signer.key.privateKey, header));
  };
  const now = seconds(ctx.now);
  switch (fault) {
    case 'status-list-cwt.signature-bitflip':
      return cwt(coseValue({ ...structure, signature: flipBitInBytes(structure.signature) }));
    case 'status-list-cwt.bare-list':
      return { body: encodeCbor(list()), contentType: 'application/cbor' };
    case 'status-list-cwt.exp-past':
      return withClaims(() => endCwtValidityAt(claims, now - ctx.skewSeconds - HOUR));
    // Time values at the boundary of the clock tolerance, of another type, missing or inconsistent (catalogue section 8.7).
    case 'status-list-cwt.exp-within-skew':
      return withClaims(() => endCwtValidityShortlyAt(claims, now - withinSkew(ctx.skewSeconds)));
    case 'status-list-cwt.exp-just-past':
      return withClaims(() => endCwtValidityShortlyAt(claims, now - justOutside(ctx.skewSeconds)));
    case 'status-list-cwt.no-exp':
    case 'status-list-cwt.no-exp-no-ttl':
      return withClaims(() => {
        cwtNumber(claims, CLAIM.exp);
        claims.delete(CLAIM.exp);
        if (fault === 'status-list-cwt.no-exp-no-ttl') claims.delete(CLAIM.ttl);
      });
    case 'status-list-cwt.exp-text':
      return withClaims(() => claims.set(CLAIM.exp, String(cwtNumber(claims, CLAIM.exp))));
    case 'status-list-cwt.iat-text':
      return withClaims(() => claims.set(CLAIM.iat, String(cwtNumber(claims, CLAIM.iat))));
    case 'status-list-cwt.ttl-text':
      return withClaims(() => claims.set(CLAIM.ttl, String(cwtNumber(claims, CLAIM.ttl))));
    case 'status-list-cwt.ttl-negative':
      return withClaims(() => claims.set(CLAIM.ttl, -cwtNumber(claims, CLAIM.ttl)));
    case 'status-list-cwt.exp-before-iat':
      return withClaims(() => claims.set(CLAIM.exp, cwtNumber(claims, CLAIM.iat) - HOUR - ctx.skewSeconds));
    case 'status-list-cwt.iat-within-skew':
      return withClaims(() => claims.set(CLAIM.iat, now + withinSkew(ctx.skewSeconds)));
    case 'status-list-cwt.iat-just-future':
      return withClaims(() => claims.set(CLAIM.iat, now + justOutside(ctx.skewSeconds)));
    case 'status-list-cwt.sub-other':
      return withClaims(() => claims.set(CLAIM.sub, ctx.uri.replace(/[^/]+$/, randomUUID())));
    case 'status-list-cwt.typ-cwt':
      return withHeader((header) => header.set(COSE.typ, 'application/cwt'));
    case 'status-list-cwt.no-sub':
      return withClaims(() => claims.delete(CLAIM.sub));
    case 'status-list-cwt.no-iat':
      return withClaims(() => claims.delete(CLAIM.iat));
    case 'status-list-cwt.no-status-list':
      return withClaims(() => claims.delete(CLAIM.statusList));
    case 'status-list-cwt.no-bits':
      return withClaims(() => list().delete('bits'));
    case 'status-list-cwt.no-lst':
      return withClaims(() => list().delete('lst'));
    case 'status-list-cwt.no-x5chain':
      return withHeader((header) => header.delete(COSE.x5chain));
    case 'status-list-cwt.lst-not-zlib':
      return withClaims(() => list().set('lst', new TextEncoder().encode('not zlib data')));
    case 'status-list-cwt.decompression-bomb': {
      // Every entry of the inflated list is 0x00, so a Relying Party without a size limit would accept.
      const lst = await decompressionBomb();
      return withClaims(() => claims.set(CLAIM.statusList, new Map<string, unknown>([['bits', 1], ['lst', lst]])));
    }
    case 'status-list-cwt.bits-3':
      return withClaims(() => list().set('bits', 3));
    case 'status-list-cwt.es256k': {
      const k1 = await secp256k1Signer(ctx);
      const header = new Map(structure.protectedHeader);
      header.set(COSE.alg, COSE_ALG.ES256K);
      header.set(COSE.x5chain, x5chainValue([k1.certificate.der, ...ctx.signer.chain.slice(1).map((c) => c.der)]));
      const protectedBytes = encodeCbor(header);
      const payload = structure.payload as Uint8Array;
      const signature = nodeSign('sha256', sigStructure(protectedBytes, payload), { key: k1.privateKey, dsaEncoding: 'ieee-p1363' });
      return cwt(coseValue({ ...structure, protectedBytes, payload, signature: new Uint8Array(signature) }));
    }
    case 'status-list-cwt.key-p192': {
      // The protected header of the valid token (`alg` -7) with the certificate of a P-192 key, which signs with SHA-256.
      const p192 = await secp256k1Signer(ctx, 'prime192v1');
      const header = new Map(structure.protectedHeader);
      header.set(COSE.x5chain, x5chainValue([p192.certificate.der, ...ctx.signer.chain.slice(1).map((c) => c.der)]));
      const protectedBytes = encodeCbor(header);
      const payload = structure.payload as Uint8Array;
      const signature = nodeSign('sha256', sigStructure(protectedBytes, payload), { key: p192.privateKey, dsaEncoding: 'ieee-p1363' });
      return cwt(coseValue({ ...structure, protectedBytes, payload, signature: new Uint8Array(signature) }));
    }
    case 'status-list-cwt.other-key':
      // A valid ES256 signature by a key the certificate chain does not certify; `x5chain` stays the valid chain.
      return cwt(await resign(structure, structure.payload as Uint8Array, (await generateEcKeyPair()).privateKey));
    case 'status-list-cwt.signature-empty':
      return cwt(coseValue({ ...structure, signature: new Uint8Array(0) }));
    case 'status-list-cwt.signature-nil':
      return cwt(withNilSignature(structure));
    case 'status-list-cwt.duplicate-label': {
      // RFC 9052 section 3: a label that appears several times makes the message malformed. The map holds the entries
      // of the valid protected header and `alg` again, and the signature covers these bytes.
      if (structure.protectedHeader.size >= 23) throw new Error('the protected header has too many entries for a one-byte map head');
      const alg = encodeCbor(new Map([[COSE.alg, COSE_ALG.ES256]])).slice(1);
      const protectedBytes = Uint8Array.from([0xa0 + structure.protectedHeader.size + 1, ...structure.protectedBytes.slice(1), ...alg]);
      const payload = structure.payload as Uint8Array;
      const signature = await signEs256(ctx.signer.key.privateKey, sigStructure(protectedBytes, payload));
      return cwt(coseValue({ ...structure, protectedBytes, payload, signature }));
    }
    case 'status-list-cwt.mac0-public-key': {
      const header = new Map(structure.protectedHeader);
      header.set(COSE.alg, COSE_ALG.HMAC256);
      const protectedBytes = encodeCbor(header);
      const payload = structure.payload as Uint8Array;
      const tag = new Uint8Array(createHmac('sha256', macKeyOf(ctx.signer)).update(macStructure(protectedBytes, payload)).digest());
      return cwt(coseValue({ tag: 17, protectedBytes, unprotectedHeader: structure.unprotectedHeader, payload, signature: tag }));
    }
    default: {
      const signer = await otherSigner(fault, ctx);
      const header = new Map(structure.protectedHeader);
      header.set(COSE.x5chain, x5chainValue(signer.chain.map((c) => c.der)));
      return cwt(await resign(structure, structure.payload as Uint8Array, signer.key.privateKey, header));
    }
  }
}

// --------------------------------------------------------------------------- identifier list (CWT)

const IDENTIFIER_LIST_CWT = 'application/identifierlist+cwt';

/** Applies an identifier list fault to a valid identifier list and returns what the Test Status Provider serves. */
export async function applyIdentifierListFault(fault: FaultId, token: Uint8Array, ctx: StatusListFaultContext): Promise<ServedStatusList> {
  ensure(fault, 'identifier-list', 'cwt');
  const structure = readCose(decodeCbor(token));
  const served = (value: unknown): ServedStatusList => ({ body: encodeCbor(value), contentType: IDENTIFIER_LIST_CWT });
  switch (fault) {
    case 'identifier-list.signature-bitflip':
      return served(coseValue({ ...structure, signature: flipBitInBytes(structure.signature) }));
    case 'identifier-list.exp-past': {
      const claims = decodeCbor<CborMap>(structure.payload ?? new Uint8Array());
      endCwtValidityAt(claims, seconds(ctx.now) - ctx.skewSeconds - HOUR);
      return served(await resign(structure, encodeCbor(claims), ctx.signer.key.privateKey));
    }
    // Time values at the boundary of the clock tolerance, missing or of another type (catalogue section 8.7).
    case 'identifier-list.exp-within-skew':
    case 'identifier-list.exp-just-past':
    case 'identifier-list.no-exp':
    case 'identifier-list.exp-text': {
      const claims = decodeCbor<CborMap>(structure.payload ?? new Uint8Array());
      const now = seconds(ctx.now);
      if (fault === 'identifier-list.exp-within-skew') endCwtValidityShortlyAt(claims, now - withinSkew(ctx.skewSeconds));
      else if (fault === 'identifier-list.exp-just-past') endCwtValidityShortlyAt(claims, now - justOutside(ctx.skewSeconds));
      else if (fault === 'identifier-list.exp-text') claims.set(CLAIM.exp, String(cwtNumber(claims, CLAIM.exp)));
      else {
        cwtNumber(claims, CLAIM.exp);
        claims.delete(CLAIM.exp);
      }
      return served(await resign(structure, encodeCbor(claims), ctx.signer.key.privateKey));
    }
    case 'identifier-list.signer-ca-x': {
      const signer = ctx.pki.entities['CA-X'].signers.revocation;
      const header = new Map(structure.protectedHeader);
      header.set(COSE.x5chain, x5chainValue(signer.chain.map((c) => c.der)));
      return served(await resign(structure, structure.payload as Uint8Array, signer.key.privateKey, header));
    }
  }
  // The signer, signature, form and content variations of the Status List Token in CWT format (catalogue section 8.8).
  const payload = structure.payload as Uint8Array;
  const claims = decodeCbor<CborMap>(payload);
  const withClaims = async (change: () => void) => {
    change();
    return served(await resign(structure, encodeCbor(claims), ctx.signer.key.privateKey));
  };
  const withHeader = async (change: (header: CborMap) => void, key = ctx.signer.key.privateKey) => {
    const header = new Map(structure.protectedHeader);
    change(header);
    return served(await resign(structure, payload, key, header));
  };
  switch (fault) {
    case 'identifier-list.no-x5chain':
      return withHeader((header) => header.delete(COSE.x5chain));
    case 'identifier-list.other-key':
      // A valid ES256 signature by a key the certificate chain does not certify; `x5chain` stays the valid chain.
      return served(await resign(structure, payload, (await generateEcKeyPair()).privateKey));
    case 'identifier-list.signature-empty':
      return served(coseValue({ ...structure, signature: new Uint8Array(0) }));
    case 'identifier-list.signature-nil':
      return served(withNilSignature(structure));
    case 'identifier-list.es256k': {
      const k1 = await secp256k1Signer(ctx);
      const header = new Map(structure.protectedHeader);
      header.set(COSE.alg, COSE_ALG.ES256K);
      header.set(COSE.x5chain, x5chainValue([k1.certificate.der, ...ctx.signer.chain.slice(1).map((c) => c.der)]));
      const protectedBytes = encodeCbor(header);
      const signature = nodeSign('sha256', sigStructure(protectedBytes, payload), { key: k1.privateKey, dsaEncoding: 'ieee-p1363' });
      return served(coseValue({ ...structure, protectedBytes, payload, signature: new Uint8Array(signature) }));
    }
    case 'identifier-list.key-p192': {
      const p192 = await secp256k1Signer(ctx, 'prime192v1');
      const header = new Map(structure.protectedHeader);
      header.set(COSE.x5chain, x5chainValue([p192.certificate.der, ...ctx.signer.chain.slice(1).map((c) => c.der)]));
      const protectedBytes = encodeCbor(header);
      const signature = nodeSign('sha256', sigStructure(protectedBytes, payload), { key: p192.privateKey, dsaEncoding: 'ieee-p1363' });
      return served(coseValue({ ...structure, protectedBytes, payload, signature: new Uint8Array(signature) }));
    }
    case 'identifier-list.mac0-public-key': {
      const header = new Map(structure.protectedHeader);
      header.set(COSE.alg, COSE_ALG.HMAC256);
      const protectedBytes = encodeCbor(header);
      const tag = new Uint8Array(createHmac('sha256', macKeyOf(ctx.signer)).update(macStructure(protectedBytes, payload)).digest());
      return served(coseValue({ tag: 17, protectedBytes, unprotectedHeader: structure.unprotectedHeader, payload, signature: tag }));
    }
    case 'identifier-list.bare-list':
      return { body: encodeCbor(claims.get(CLAIM.identifierList)), contentType: 'application/cbor' };
    case 'identifier-list.no-identifier-list':
      return withClaims(() => claims.delete(CLAIM.identifierList));
    case 'identifier-list.no-identifiers':
      return withClaims(() => (claims.get(CLAIM.identifierList) as CborMap).delete('identifiers'));
    case 'identifier-list.typ-cwt':
      return withHeader((header) => header.set(COSE.typ, 'application/cwt'));
    case 'identifier-list.typ-statuslist':
      return withHeader((header) => header.set(COSE.typ, STATUS_LIST_CWT));
    case 'identifier-list.sub-other':
      return withClaims(() => claims.set(CLAIM.sub, ctx.uri.replace(/[^/]+$/, randomUUID())));
    case 'identifier-list.no-sub':
      return withClaims(() => claims.delete(CLAIM.sub));
    case 'identifier-list.no-iat':
      return withClaims(() => claims.delete(CLAIM.iat));
    default: {
      // Another signer certificate (`otherSigner`): the list is the valid one, signed by it and carrying its chain.
      const signer = await otherSigner(fault, ctx);
      return withHeader((header) => header.set(COSE.x5chain, x5chainValue(signer.chain.map((c) => c.der))), signer.key.privateKey);
    }
  }
}
