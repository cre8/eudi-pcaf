// The fault layer (harness design section 4.3): pure, named functions that turn a valid artifact into one with exactly
// one deliberate fault. The catalogue (point, target check, FCAF wording) is FAULTS in @eudi-pcaf/core; this
// module implements every entry, at three points: the issued credential, the Status List Token, the Authorization
// Response.
import { createHash, createHmac, createPublicKey, generateKeyPairSync, randomBytes, randomUUID, sign as nodeSign } from 'node:crypto';
import { createDeflate, deflateRawSync } from 'node:zlib';
import { boundaryMarginSeconds, type FaultId, faultInfo, type FaultPoint, type Flow } from '@eudi-pcaf/core';
import { CompactEncrypt, CompactSign, exportJWK, generateKeyPair, importJWK, type JWK } from 'jose';
import { createCertificate } from '@owf/x509';
import { base64url, derEcdsaSignature, type EcKeyPair, generateEcKeyPair, randomSerial, sha256, signEs256 } from './crypto';
import { decodeJws, flipBitInSegment, resignJws } from './jose';
import { signerProfile, signerSubject } from './certificate-profile';
import { type CertifiedKey, createEndEntity, createIntermediateCa, createSelfSignedCa, createSelfSignedSigner, type TestEntity, type TestPki, withBrokenSignature } from './pki';
import { foreignSigner, isSignerFault } from './signers';
import { isRobustSdJwtCredentialFault, robustResponse, robustSdJwtCredential, signRaw, withMember } from './robustness';
import { isPolicyCredentialFault, isPolicyStatusListFault, policySdJwtCredential, policyStatusListJwt } from './policy-faults';

const HOUR = 3600;
const DAY_MS = 24 * 60 * 60 * 1000;
const x5cOf = (key: CertifiedKey) => key.chain.map((certificate) => Buffer.from(certificate.der).toString('base64'));
const seconds = (date: Date) => Math.floor(date.getTime() / 1000);

function ensurePoint(fault: FaultId, point: FaultPoint, format?: string) {
  const info = faultInfo(fault);
  if (info.point !== point) throw new Error(`fault ${fault} does not apply to the ${point}`);
  if (format && info.format !== format) throw new Error(`fault ${fault} applies to ${info.format}, not ${format}`);
}

// --------------------------------------------------------------------------- credential

export interface CredentialFaultContext {
  /** The key that signed the credential; the changed issuer-signed JWT is signed with it again. */
  signer: CertifiedKey;
  now: Date;
  /** `T_skew`, seconds. */
  skewSeconds: number;
  /** Number of entries in the referenced status list (for `credential.status-idx-out-of-range`). */
  statusListEntries?: number;
  /** The issuing entity, for the faults that certify another key under its anchor. */
  issuer?: TestEntity;
}

type Payload = Record<string, unknown> & { status?: { status_list?: Record<string, unknown> } };

/**
 * The URL a remote key reference of a fault names (`jku`, `x5u`, a URL in `kid`): the status list URI of the credential
 * followed by `/key`. It is a URL of the Test Status Provider, which serves nothing there and logs every request for
 * it, so the controller can record whether the Relying Party followed the reference (`KEY_FETCH`).
 */
export const keyReferenceUri = (statusUri: string) => `${statusUri}/key`;

/** The key reference URL for an issued SD-JWT VC, from the status reference in its Issuer-signed JWT. */
export function keyReferenceUriOf(sdJwt: string): string {
  return keyReferenceUri(String(statusListOf(decodeJws(sdJwt.split('~')[0] ?? '').payload as Payload).uri));
}

/** The JWK SHA-256 thumbprint (RFC 7638) of an EC public key, base64url. */
const thumbprintOf = (jwk: JsonWebKey) => base64url.encode(sha256(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y })));

const cnfJwkOf = (payload: Payload): JsonWebKey => {
  const jwk = (payload.cnf as { jwk?: JsonWebKey } | undefined)?.jwk;
  if (!jwk) throw new Error('the credential has no cnf.jwk');
  return jwk;
};

/**
 * What the header of a JWS signed with another key offers for that key (`fault` ends in `other-key`, `-jwk`, `-kid`,
 * `-jku` or `-x5u`): nothing, the key itself, or `keyUri`, at which nothing is served.
 */
export function otherKeyOffer(fault: FaultId, publicJwk: JsonWebKey, keyUri: () => string): Record<string, unknown> {
  if (fault.endsWith('other-key-jwk')) return { jwk: publicJwk };
  if (fault.endsWith('other-key-kid')) return { kid: keyUri() };
  if (fault.endsWith('other-key-jku')) return { jku: keyUri() };
  if (fault.endsWith('other-key-x5u')) return { x5u: keyUri() };
  return {};
}

/**
 * The longest validity period of an artifact a fault lets expire, seconds. The signing certificates of the test PKI
 * are valid from one day before the PKI was made (`createEntity`), so an expired artifact that kept the lifetime of
 * the valid one (30 days for a PID) would carry an `iat` weeks before the `notBefore` of its own signing certificate,
 * and a Relying Party that validates the certificate path at the time of signing would refuse it for that.
 */
export const EXPIRED_LIFETIME = HOUR;

/**
 * Ends the validity period of a JWT payload at `exp`: `iat` and `nbf` stay as far before `exp` as in the valid
 * artifact, but at most `EXPIRED_LIFETIME`. The artifact stays consistent in itself (`iat` and `nbf` before `exp`) and
 * issued within the validity period of its signing certificate, so the time at which it expired is the only reason to
 * refuse it. A fault that set `exp` alone left `exp` before `iat` and `nbf`.
 */
export function endValidityAt(payload: Record<string, unknown>, exp: number): void {
  if (typeof payload.exp !== 'number') throw new Error('the payload has no exp to move');
  for (const claim of ['iat', 'nbf']) {
    if (typeof payload[claim] === 'number') payload[claim] = exp - Math.min(payload.exp - (payload[claim] as number), EXPIRED_LIFETIME);
  }
  payload.exp = exp;
}

/**
 * Ends the validity period of a Status List Token or identifier list payload at `exp` and starts it `lifetime` seconds
 * earlier (`iat`): a list issued minutes ago with a short lifetime. The faults at the boundary of the clock tolerance
 * use it, so the list is not a day old besides: a Relying Party with a short maximum age (ICS RP.R.7) would refuse
 * that for its age, and the boundary of `exp` would not be what the step shows.
 */
export const BOUNDARY_LIST_LIFETIME = 300;

/** `T_skew` plus the boundary margin, seconds: how far a time "just outside" the clock tolerance lies from now. */
export const justOutside = (skewSeconds: number) => skewSeconds + boundaryMarginSeconds(skewSeconds);
/** Half of `T_skew`, seconds: how far a time "inside" the clock tolerance lies from now. */
export const withinSkew = (skewSeconds: number) => Math.floor(skewSeconds / 2);

/** The numeric time claim `claim` of a JWT payload, which a fault needs in order to change it. */
const timeClaim = (payload: Record<string, unknown>, claim: string): number => {
  const value = payload[claim];
  if (typeof value !== 'number') throw new Error(`the payload has no ${claim} to change`);
  return value;
};

/** A URI without its scheme and the `://` after it: `host/path`, which is no URI ([RFC3986] section 3). */
export const withoutScheme = (uri: string) => uri.replace(/^[A-Za-z][A-Za-z0-9+.-]*:\/\//, '');
/** A URI with a space after its last `/`: a character [RFC3986] section 2 does not allow in a URI. */
export const withSpace = (uri: string) => uri.replace(/\/([^/]*)$/, '/ $1');
/** A URI with `%GG` after its last `/`: a `%` without two hexadecimal digits, which is no percent-encoding ([RFC3986] section 2.1). */
export const withBadEscape = (uri: string) => uri.replace(/\/([^/]*)$/, '/%GG$1');

const CREDENTIAL_CHANGES: Partial<Record<FaultId, (payload: Payload, ctx: CredentialFaultContext) => void>> = {
  // Time values at the boundary of the clock tolerance, of another type, missing or inconsistent (catalogue section 8.7).
  'credential.exp-just-past': (p, c) => endValidityAt(p, seconds(c.now) - justOutside(c.skewSeconds)),
  'credential.nbf-within-skew': (p, c) => void (p.nbf = seconds(c.now) + withinSkew(c.skewSeconds)),
  'credential.nbf-just-future': (p, c) => void (p.nbf = seconds(c.now) + justOutside(c.skewSeconds)),
  'credential.exp-string': (p) => void (p.exp = String(timeClaim(p, 'exp'))),
  'credential.nbf-string': (p) => void (p.nbf = String(timeClaim(p, 'nbf'))),
  'credential.iat-string': (p) => void (p.iat = String(timeClaim(p, 'iat'))),
  'credential.no-exp': (p) => {
    timeClaim(p, 'exp');
    delete p.exp;
  },
  'credential.no-iat': (p) => {
    timeClaim(p, 'iat');
    delete p.iat;
  },
  'credential.exp-before-nbf': (p, c) => void (p.exp = Math.min(timeClaim(p, 'iat'), timeClaim(p, 'nbf')) - HOUR - c.skewSeconds),
  'credential.exp-past': (p, c) => endValidityAt(p, seconds(c.now) - c.skewSeconds - HOUR),
  'credential.exp-within-skew': (p, c) => endValidityAt(p, seconds(c.now) - Math.floor(c.skewSeconds / 2)),
  'credential.nbf-future': (p, c) => void (p.nbf = seconds(c.now) + c.skewSeconds + HOUR),
  'credential.status-no-idx': (p) => void delete statusListOf(p).idx,
  'credential.status-no-uri': (p) => void delete statusListOf(p).uri,
  'credential.status-idx-negative': (p) => void (statusListOf(p).idx = -1),
  'credential.status-idx-string': (p) => void (statusListOf(p).idx = '7'),
  'credential.status-uri-invalid': (p) => void (statusListOf(p).uri = 'not a uri'),
  'credential.status-idx-out-of-range': (p, c) => {
    if (c.statusListEntries === undefined) throw new Error('credential.status-idx-out-of-range needs the size of the status list');
    statusListOf(p).idx = c.statusListEntries;
  },
  'credential.no-status': (p) => void delete p.status,
  // A status reference that is present and cannot be used (catalogue section 8.8); the valid reference is read first,
  // so each fault changes a credential that has one.
  'credential.status-empty': (p) => void (statusListOf(p), (p.status = {})),
  'credential.status-not-object': (p) => void (statusListOf(p), ((p as Record<string, unknown>).status = 'status_list')),
  'credential.status-list-not-object': (p) => {
    const { idx, uri } = statusListOf(p);
    (p.status as Record<string, unknown>).status_list = [idx, uri];
  },
  'credential.status-idx-fraction': (p) => void (statusListOf(p).idx = Number(statusListOf(p).idx) + 0.5),
  'credential.status-uri-empty': (p) => void (statusListOf(p).uri = ''),
  'credential.status-uri-no-scheme': (p) => void (statusListOf(p).uri = withoutScheme(String(statusListOf(p).uri))),
  'credential.status-uri-space': (p) => void (statusListOf(p).uri = withSpace(String(statusListOf(p).uri))),
  'credential.status-uri-bad-escape': (p) => void (statusListOf(p).uri = withBadEscape(String(statusListOf(p).uri))),
  'credential.no-cnf': (p) => void delete p.cnf,
  'credential.minimal-cnf-jwk': (p) => {
    const jwk = (p.cnf as { jwk?: JsonWebKey } | undefined)?.jwk;
    if (!jwk) throw new Error('the credential has no cnf.jwk');
    p.cnf = { jwk: { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y } };
  },
  // HAIP 1.0 section 6.1 puts the key in `cnf.jwk`; a `kid` alone gives a Relying Party no key.
  'credential.cnf-no-jwk': (p) => void (p.cnf = { kid: thumbprintOf(cnfJwkOf(p)) }),
  'credential.cnf-jwk-private': (p) => void (p.cnf = { jwk: { ...cnfJwkOf(p), d: base64url.encode(randomBytes(32)) } }),
  'credential.cnf-jwk-off-curve': (p) => void (p.cnf = { jwk: offCurvePoint() }),
  // RFC 7517 section 4.6 (`x5u` of a JWK) and RFC 7800 section 3.5 (`jku` with `kid` in `cnf`): remote references to
  // the key, besides the key itself.
  'credential.cnf-jwk-x5u': (p) => void (p.cnf = { jwk: { ...cnfJwkOf(p), x5u: keyReferenceUri(String(statusListOf(p).uri)) } }),
  'credential.cnf-jku': (p) => {
    const jwk = cnfJwkOf(p);
    p.cnf = { jwk, jku: keyReferenceUri(String(statusListOf(p).uri)), kid: thumbprintOf(jwk) };
  },
};

function statusListOf(payload: Payload): Record<string, unknown> {
  const reference = payload.status?.status_list;
  if (!reference) throw new Error('the credential has no status reference to change');
  return reference;
}

/** A disclosure (RFC 9901 section 4.2): base64url of the JSON array, and its digest with `alg` (default SHA-256). */
export const encodeDisclosure = (elements: unknown[]) => base64url.encode(JSON.stringify(elements));
const NODE_HASH: Record<string, string> = { 'sha-256': 'sha256', 'sha-384': 'sha384', 'sha-512': 'sha512', md5: 'md5', 'sha-1': 'sha1' };
export const disclosureDigest = (disclosure: string, alg = 'sha-256') => base64url.encode(createHash(NODE_HASH[alg] ?? alg).update(disclosure).digest());
const decodeDisclosure = (disclosure: string) => base64url.decodeJson<unknown[]>(disclosure);
const salt = () => base64url.encode(randomBytes(16));

/** An issued SD-JWT VC taken apart: the issuer-signed JWT and its disclosures. */
interface SdJwtParts {
  jwt: string;
  disclosures: string[];
}

const indexOfClaim = (parts: SdJwtParts, name: string) => {
  const index = parts.disclosures.findIndex((d) => decodeDisclosure(d)[1] === name);
  if (index < 0) throw new Error(`the credential has no disclosure of ${name}`);
  return index;
};

/** Replaces a digest in the payload's top-level `_sd`. */
const replaceDigest = (payload: Payload, from: string, to: string[]) => {
  const sd = (payload._sd as string[] | undefined) ?? [];
  const at = sd.indexOf(from);
  if (at < 0) throw new Error('the digest is not in _sd');
  sd.splice(at, 1, ...to);
  payload._sd = sd;
};

/**
 * The faults of the disclosures (IssuerIntegrity_008 to _012, _014, _015): change the disclosures, and the issuer-signed
 * payload where the fault names it, which the issuer's key then signs again.
 */
async function applyDisclosureFault(fault: FaultId, parts: SdJwtParts, ctx: CredentialFaultContext): Promise<SdJwtParts | undefined> {
  const resign = (change: (payload: Payload) => void) => resignJws(parts.jwt, ({ payload }) => change(payload as Payload), ctx.signer.key.privateKey);
  const disclosures = [...parts.disclosures];
  switch (fault) {
    case 'credential.disclosure-foreign':
      return { jwt: parts.jwt, disclosures: [...disclosures, encodeDisclosure([salt(), 'family_name', 'Musterfrau'])] };
    case 'credential.disclosure-modified': {
      const at = indexOfClaim(parts, 'family_name');
      const [s, name] = decodeDisclosure(disclosures[at]);
      disclosures[at] = encodeDisclosure([s, name, 'Musterfrau']);
      return { jwt: parts.jwt, disclosures };
    }
    case 'credential.disclosure-duplicate': {
      const at = indexOfClaim(parts, 'family_name');
      disclosures.splice(at + 1, 0, disclosures[at]);
      return { jwt: parts.jwt, disclosures };
    }
    case 'credential.digest-duplicate': {
      const digest = disclosureDigest(disclosures[indexOfClaim(parts, 'family_name')]);
      return { jwt: await resign((p) => void (p._sd as string[]).push(digest)), disclosures };
    }
    case 'credential.disclosure-name-sd':
    case 'credential.disclosure-name-ellipsis': {
      const extra = encodeDisclosure([salt(), fault === 'credential.disclosure-name-sd' ? '_sd' : '...', 'x']);
      return { jwt: await resign((p) => void (p._sd as string[]).push(disclosureDigest(extra))), disclosures: [...disclosures, extra] };
    }
    case 'credential.disclosure-name-present': {
      const value = decodeDisclosure(disclosures[indexOfClaim(parts, 'family_name')])[2];
      return { jwt: await resign((p) => void (p.family_name = value)), disclosures };
    }
    case 'credential.disclosure-two-elements': {
      const at = indexOfClaim(parts, 'family_name');
      const [s, , value] = decodeDisclosure(disclosures[at]);
      const old = disclosures[at];
      disclosures[at] = encodeDisclosure([s, value]);
      return { jwt: await resign((p) => replaceDigest(p, disclosureDigest(old), [disclosureDigest(disclosures[at])])), disclosures };
    }
    case 'credential.disclosure-four-elements': {
      const at = indexOfClaim(parts, 'family_name');
      const [s, name, value] = decodeDisclosure(disclosures[at]);
      const old = disclosures[at];
      disclosures[at] = encodeDisclosure([s, name, value, 'extra']);
      return { jwt: await resign((p) => replaceDigest(p, disclosureDigest(old), [disclosureDigest(disclosures[at])])), disclosures };
    }
    case 'credential.disclosure-array-three-elements': {
      const at = indexOfClaim(parts, 'nationalities');
      const old = disclosures[at];
      const [first] = decodeDisclosure(old)[2] as unknown[];
      const element = encodeDisclosure([salt(), 'nationality', first]);
      disclosures.splice(at, 1, element);
      const jwt = await resign((p) => {
        replaceDigest(p, disclosureDigest(old), []);
        p.nationalities = [{ '...': disclosureDigest(element) }];
      });
      return { jwt, disclosures };
    }
    case 'credential.sd-alg-unknown':
      // A name without an algorithm: the digests cannot follow it and stay as they are.
      return { jwt: await resign((p) => void (p._sd_alg = 'sha-999')), disclosures };
    case 'credential.sd-alg-md5':
    case 'credential.sd-alg-sha1':
    case 'credential.sd-alg-sha384':
    case 'credential.sd-alg-sha512': {
      const alg = { 'credential.sd-alg-md5': 'md5', 'credential.sd-alg-sha1': 'sha-1', 'credential.sd-alg-sha384': 'sha-384', 'credential.sd-alg-sha512': 'sha-512' }[fault];
      const jwt = await resign((p) => {
        p._sd = (p._sd as string[]).map((digest) => {
          const disclosure = disclosures.find((d) => disclosureDigest(d) === digest);
          return disclosure ? disclosureDigest(disclosure, alg) : digest;
        });
        p._sd_alg = alg;
      });
      return { jwt, disclosures };
    }
    case 'credential.exp-disclosed':
    case 'credential.iss-disclosed': {
      // SD-JWT VC section 2.2.2.3 forbids these claims in disclosures: the claim moves from the payload into one.
      const name = fault === 'credential.exp-disclosed' ? 'exp' : 'iss';
      let disclosure = '';
      const jwt = await resign((p) => {
        if (p[name] === undefined) throw new Error(`the credential has no ${name} claim to disclose`);
        disclosure = encodeDisclosure([salt(), name, p[name]]);
        delete p[name];
        (p._sd as string[]).push(disclosureDigest(disclosure));
      });
      return { jwt, disclosures: [...disclosures, disclosure] };
    }
    case 'credential.decoys': {
      const decoys = [0, 1, 2].map(() => base64url.encode(sha256(randomBytes(32))));
      return { jwt: await resign((p) => void (p._sd as string[]).push(...decoys)), disclosures };
    }
    case 'credential.recursive-disclosures': {
      const at = indexOfClaim(parts, 'place_of_birth');
      const old = disclosures[at];
      const value = decodeDisclosure(old)[2] as Record<string, unknown>;
      const members = Object.entries(value).map(([name, v]) => encodeDisclosure([salt(), name, v]));
      disclosures[at] = encodeDisclosure([salt(), 'place_of_birth', { _sd: members.map((d) => disclosureDigest(d)).sort() }]);
      disclosures.push(...members);
      return { jwt: await resign((p) => replaceDigest(p, disclosureDigest(old), [disclosureDigest(disclosures[at])])), disclosures };
    }
    default:
      return undefined;
  }
}

const join = (parts: SdJwtParts) => `${[parts.jwt, ...parts.disclosures].join('~')}~`;

/** Applies a credential fault to an issued SD-JWT VC (issuer-signed JWT `~` disclosures `~`, without KB-JWT). */
export async function applyCredentialFault(fault: FaultId, sdJwt: string, ctx: CredentialFaultContext): Promise<string> {
  ensurePoint(fault, 'credential', 'dc+sd-jwt');
  if (isRobustSdJwtCredentialFault(fault)) return robustSdJwtCredential(sdJwt, fault, ctx.signer);
  if (isPolicyCredentialFault(fault)) return policySdJwtCredential(sdJwt, ctx.signer, ctx.now, ctx.skewSeconds);
  const [issuerJwt, ...rest] = sdJwt.split('~');
  const parts: SdJwtParts = { jwt: issuerJwt, disclosures: rest.filter(Boolean) };
  // A signer fault is applied when the credential is issued (forgePresentation).
  if (isSignerFault(fault)) return sdJwt;
  const unsigned = (header: Record<string, unknown>) => {
    const decoded = decodeJws(issuerJwt);
    return `${base64url.encode(JSON.stringify({ ...decoded.header, ...header }))}.${base64url.encode(JSON.stringify(decoded.payload))}`;
  };
  const withJwt = (jwt: string) => join({ ...parts, jwt });
  switch (fault) {
    case 'credential.signature-bitflip':
      return withJwt(flipBitInSegment(issuerJwt, 2));
    case 'credential.signature-der': {
      const [header, payload, signature] = issuerJwt.split('.');
      return withJwt(`${header}.${payload}.${base64url.encode(derEcdsaSignature(base64url.decode(signature ?? '')))}`);
    }
    case 'credential.alg-none':
      return withJwt(`${unsigned({ alg: 'none' })}.`);
    case 'credential.alg-hs256': {
      const input = unsigned({ alg: 'HS256' });
      return withJwt(`${input}.${base64url.encode(createHmac('sha256', hmacKeyOf(ctx.signer)).update(input).digest())}`);
    }
    case 'credential.es256k':
    case 'credential.key-p192':
    case 'credential.key-rsa1024': {
      if (!ctx.issuer) throw new Error(`fault ${fault} needs the issuing entity`);
      const kind = fault === 'credential.es256k' ? 'secp256k1' : fault === 'credential.key-p192' ? 'p192' : 'rsa1024';
      const signer = await foreignSigner(kind, ctx.issuer, 'dc+sd-jwt', ctx.now);
      // The key is the only difference where the format allows it: a key on P-192 signs under the `alg` of the valid
      // credential, `ES256`. An RSA key cannot sign under an ECDSA algorithm, so `alg` follows the key (`PS256`).
      const input = unsigned({ alg: signer.jwsAlg, x5c: [Buffer.from(signer.certificate.der).toString('base64')] });
      return withJwt(`${input}.${base64url.encode(signer.sign(input))}`);
    }
    case 'credential.other-key':
    case 'credential.other-key-jwk':
    case 'credential.other-key-kid':
    case 'credential.other-key-jku':
    case 'credential.other-key-x5u': {
      // A valid ES256 signature by a key the certificate chain does not certify; the chain stays the valid one.
      const other = await generateEcKeyPair();
      const offer = otherKeyOffer(fault, other.publicJwk, () => keyReferenceUriOf(sdJwt));
      return withJwt(await resignJws(issuerJwt, ({ header }) => void Object.assign(header, offer), other.privateKey));
    }
    case 'credential.signature-empty':
      return withJwt(`${issuerJwt.split('.').slice(0, 2).join('.')}.`);
    case 'credential.signature-padded':
      return withJwt(`${issuerJwt}==`);
    case 'credential.jws-two-segments':
      return withJwt(issuerJwt.split('.').slice(0, 2).join('.'));
    case 'credential.jws-four-segments':
      return withJwt(`${issuerJwt}.AAAA`);
    case 'credential.alg-missing':
      return withJwt(await resignJws(issuerJwt, ({ header }) => void delete header.alg, ctx.signer.key.privateKey));
    case 'credential.alg-es384-p256': {
      // ECDSA with SHA-384 by the signer's P-256 key under `ES384`, which RFC 7518 section 3.4 defines as P-384.
      const input = unsigned({ alg: 'ES384' });
      const signed = await globalThis.crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-384' }, ctx.signer.key.privateKey, new TextEncoder().encode(input));
      return withJwt(`${input}.${base64url.encode(new Uint8Array(signed))}`);
    }
    case 'credential.duplicate-alg': {
      const { header, payload } = decodeJws(issuerJwt);
      return withJwt(await signRaw(withMember({ ...header, alg: 'ES256' }, 'alg', 'none'), JSON.stringify(payload), ctx.signer.key.privateKey));
    }
    case 'credential.duplicate-vct': {
      const { header, payload } = decodeJws(issuerJwt);
      return withJwt(await signRaw(JSON.stringify(header), withMember(payload, 'vct', 'urn:eudi:other:1'), ctx.signer.key.privateKey));
    }
    case 'credential.crit-unknown':
      return withJwt(
        await resignJws(
          issuerJwt,
          ({ header }) => {
            header.rp_conformance_ext = 1;
            header.crit = ['rp_conformance_ext'];
          },
          ctx.signer.key.privateKey,
        ),
      );
    case 'credential.no-x5c':
      return withJwt(await resignJws(issuerJwt, ({ header }) => void delete header.x5c, ctx.signer.key.privateKey));
    case 'credential.typ-missing':
      return withJwt(await resignJws(issuerJwt, ({ header }) => void delete header.typ, ctx.signer.key.privateKey));
    case 'credential.typ-jwt':
      return withJwt(await resignJws(issuerJwt, ({ header }) => void (header.typ = 'JWT'), ctx.signer.key.privateKey));
    case 'credential.typ-vc-sd-jwt':
      return withJwt(await resignJws(issuerJwt, ({ header }) => void (header.typ = 'vc+sd-jwt'), ctx.signer.key.privateKey));
    case 'credential.typ-application-prefix':
      return withJwt(await resignJws(issuerJwt, ({ header }) => void (header.typ = 'application/dc+sd-jwt'), ctx.signer.key.privateKey));
    case 'credential.vct-other':
      return withJwt(await resignJws(issuerJwt, ({ payload }) => void (payload.vct = 'urn:eudi:other:1'), ctx.signer.key.privateKey));
    // The type and the issuer claim of the Issuer-signed JWT (catalogue section 8.9).
    case 'credential.vct-missing':
      return withJwt(await resignJws(issuerJwt, ({ payload }) => void delete payload.vct, ctx.signer.key.privateKey));
    case 'credential.vct-number':
      return withJwt(await resignJws(issuerJwt, ({ payload }) => void (payload.vct = 1), ctx.signer.key.privateKey));
    case 'credential.vct-array':
      return withJwt(await resignJws(issuerJwt, ({ payload }) => void (payload.vct = [payload.vct]), ctx.signer.key.privateKey));
    case 'credential.iss-missing':
      return withJwt(await resignJws(issuerJwt, ({ payload }) => void delete payload.iss, ctx.signer.key.privateKey));
    case 'credential.iss-number':
      return withJwt(await resignJws(issuerJwt, ({ payload }) => void (payload.iss = 1), ctx.signer.key.privateKey));
  }
  const disclosed = await applyDisclosureFault(fault, parts, ctx);
  if (disclosed) return join(disclosed);
  const change = CREDENTIAL_CHANGES[fault];
  if (!change) throw new Error(`fault ${fault} is not implemented`);
  const changed = await resignJws(issuerJwt, ({ payload }) => change(payload as Payload, ctx), ctx.signer.key.privateKey);
  return [changed, ...rest].join('~');
}

// --------------------------------------------------------------------------- Status List Token

export interface StatusListFaultContext {
  pki: TestPki;
  /** The entity that issued the credential. */
  issuer: string;
  /** The key that signed the valid token. */
  signer: CertifiedKey;
  /** The key that signed the credential. */
  credentialSigner: CertifiedKey;
  /** The credential's status URI. */
  uri: string;
  now: Date;
  skewSeconds: number;
}

/** What the Test Status Provider serves for a status list or identifier list URI: text (JWT, JSON) or CBOR. */
export interface ServedStatusList {
  body: string | Uint8Array;
  contentType: string;
}

const STATUS_LIST_JWT = 'application/statuslist+jwt';

let bomb: Promise<Uint8Array> | undefined;

/** A ZLIB stream that inflates to 1 GiB of zero bytes (about 1 MB), built once per process. */
export function decompressionBomb(): Promise<Uint8Array> {
  bomb ??= new Promise<Uint8Array>((resolve, reject) => {
    const deflate = createDeflate({ level: 9 });
    const chunks: Buffer[] = [];
    deflate.on('data', (chunk: Buffer) => chunks.push(chunk));
    deflate.on('error', reject);
    deflate.on('end', () => resolve(new Uint8Array(Buffer.concat(chunks))));
    const zeros = Buffer.alloc(1 << 20);
    let written = 0;
    const write = () => {
      while (written < 1024) {
        written++;
        if (!deflate.write(zeros)) return void deflate.once('drain', write);
      }
      deflate.end();
    };
    write();
  });
  return bomb;
}

const validity = (now: Date, notBefore: number, notAfter: number) => ({
  notBefore: new Date(now.getTime() + notBefore),
  notAfter: new Date(now.getTime() + notAfter),
});

/**
 * Status list signers that differ from the valid one only in the property the fault names; the same signers serve the
 * faults of both formats (`status-list.signer-ca-x`, `status-list-cwt.signer-ca-x`, …).
 */
export async function otherSigner(fault: FaultId, ctx: StatusListFaultContext): Promise<CertifiedKey> {
  const { pki, now } = ctx;
  const revocationAnchor = pki.entities[ctx.issuer].anchors.revocation;
  /** A validity period with the subject alternative names of the valid status list signer certificate. */
  const named = (period: { notBefore: Date; notAfter: Date }) => ({ ...period, dnsNames: [pki.entities[ctx.issuer].spec.host], uris: [pki.entities[ctx.issuer].issuerUri] });
  switch (fault.replace(/^(status-list(-cwt)?|identifier-list)\./, '')) {
    case 'signer-ca-x':
      return pki.entities['CA-X'].signers.revocation;
    case 'signer-pp-b-revocation':
      return pki.entities['PP-B'].signers.revocation;
    case 'signer-wp-a-revocation':
      return pki.entities['WP-A'].signers.revocation;
    case 'signer-ac-a':
      return pki.entities['AC-A'].signers.issuance;
    case 'signer-credential-certificate':
      return ctx.credentialSigner;
    case 'signer-self-signed':
      return createSelfSignedSigner('RP conformance untrusted signer', 'Self-signed status list signer', now, { use: 'other' });
    case 'signer-other-issuance-certificate':
      return createEndEntity(pki.entities[ctx.issuer].anchors.issuance, ctx.issuer, `${ctx.issuer} other issuance certificate`, { ...validity(now, -DAY_MS, 365 * DAY_MS), use: 'attestation' });
    case 'embedded-root': {
      const root = await createSelfSignedCa('RP conformance untrusted root', 'Untrusted root', validity(now, -DAY_MS, 365 * DAY_MS));
      await pki.publishCa?.(root);
      const leaf = await createEndEntity(root, 'RP conformance untrusted root', 'Status list signer under an untrusted root', validity(now, -DAY_MS, 365 * DAY_MS));
      return { ...leaf, chain: [leaf.certificate, root.certificate] };
    }
    // The certificates outside their validity period carry the names of the valid signer certificate (`named`), so the
    // validity period is the only difference.
    case 'signer-expired':
      return createEndEntity(revocationAnchor, ctx.issuer, `${ctx.issuer} expired status list signer`, named(validity(now, -365 * DAY_MS, -DAY_MS)));
    case 'signer-not-yet-valid':
      return createEndEntity(revocationAnchor, ctx.issuer, `${ctx.issuer} future status list signer`, named(validity(now, DAY_MS, 365 * DAY_MS)));
    // The validity period of the signer certificate ends or starts just outside, or inside, the clock tolerance.
    case 'signer-expired-just':
      return createEndEntity(revocationAnchor, ctx.issuer, `${ctx.issuer} status list signer expired beyond the tolerance`, named(validity(now, -365 * DAY_MS, -justOutside(ctx.skewSeconds) * 1000)));
    case 'signer-not-yet-valid-just':
      return createEndEntity(revocationAnchor, ctx.issuer, `${ctx.issuer} status list signer valid beyond the tolerance`, named(validity(now, justOutside(ctx.skewSeconds) * 1000, 365 * DAY_MS)));
    case 'signer-expired-within-skew':
      return createEndEntity(revocationAnchor, ctx.issuer, `${ctx.issuer} status list signer expired within the tolerance`, named(validity(now, -365 * DAY_MS, -withinSkew(ctx.skewSeconds) * 1000)));
    case 'signer-not-yet-valid-within-skew':
      return createEndEntity(revocationAnchor, ctx.issuer, `${ctx.issuer} status list signer valid within the tolerance`, named(validity(now, withinSkew(ctx.skewSeconds) * 1000, 365 * DAY_MS)));
    case 'signer-certificate-bitflip': {
      // The valid signer's certificate and key: only the signature of the anchor on the certificate does not verify.
      const broken = withBrokenSignature(ctx.signer.certificate);
      return { ...ctx.signer, certificate: broken, chain: [broken, ...ctx.signer.chain.slice(1)] };
    }
    case 'signer-lookalike-ca': {
      // A certificate that names the revocation anchor as its issuer and is signed by another CA with that subject name.
      const entity = pki.entities[ctx.issuer];
      const lookalike = await createSelfSignedCa(ctx.issuer, revocationAnchor.certificate.subject.commonName ?? `CA-${ctx.issuer}`, validity(now, -30 * DAY_MS, 365 * DAY_MS), {
        uri: entity.issuerUri,
      });
      return createEndEntity(revocationAnchor, ctx.issuer, `${ctx.issuer} status list signer under a look-alike CA`, {
        ...validity(now, -DAY_MS, 365 * DAY_MS),
        dnsNames: [entity.spec.host],
        uris: [entity.issuerUri],
        signedBy: lookalike.key.privateKey,
      });
    }
    case 'anchor-in-chain':
      return { ...ctx.signer, chain: [...ctx.signer.chain, revocationAnchor.certificate] };
    // The certificate path of a signer under an intermediate CA (`PP-I`, whose status list signer `CA-PP-I-INT`
    // issues): the path variations of the credential's signing certificate (signers.ts), for the Status List Token.
    case 'intermediate-missing':
      intermediateOf(fault, ctx);
      return { ...ctx.signer, chain: [ctx.signer.certificate] };
    case 'intermediate-certificate-bitflip': {
      const broken = withBrokenSignature(intermediateOf(fault, ctx).certificate);
      return { ...ctx.signer, chain: [ctx.signer.certificate, broken, ...ctx.signer.chain.slice(2)] };
    }
    case 'intermediate-lookalike-ca': {
      intermediateOf(fault, ctx);
      const lookalike = await createSelfSignedCa(ctx.issuer, revocationAnchor.certificate.subject.commonName ?? `CA-${ctx.issuer}`, validity(now, -30 * DAY_MS, 365 * DAY_MS), {
        uri: pki.entities[ctx.issuer].issuerUri,
        pathLenConstraint: 2,
      });
      const forged = await createIntermediateCa(revocationAnchor, ctx.issuer, `CA-${ctx.issuer}-INT under a look-alike CA`, validity(now, -30 * DAY_MS, 365 * DAY_MS), {
        signedBy: lookalike.key.privateKey,
      });
      return statusSignerUnder(forged, 'under an intermediate CA of a look-alike CA', ctx);
    }
    case 'path-length-exceeded': {
      // A CA certificate under `CA-PP-I-INT`, whose path length constraint is 0; the anchor allows two.
      const below = await createIntermediateCa(intermediateOf(fault, ctx), ctx.issuer, `CA-${ctx.issuer}-INT below its path length`, validity(now, -30 * DAY_MS, 365 * DAY_MS));
      return statusSignerUnder(below, 'beyond the path length', ctx);
    }
    case 'intermediate-no-key-cert-sign': {
      intermediateOf(fault, ctx);
      const noCertSign = await createIntermediateCa(revocationAnchor, ctx.issuer, `CA-${ctx.issuer}-INT without keyCertSign`, validity(now, -30 * DAY_MS, 365 * DAY_MS), { keyUsage: ['crlSign'] });
      return statusSignerUnder(noCertSign, 'under a CA without keyCertSign', ctx);
    }
    case 'issuer-not-ca': {
      intermediateOf(fault, ctx);
      const notCa = await createIntermediateCa(revocationAnchor, ctx.issuer, `${ctx.issuer} certificate without cA`, validity(now, -30 * DAY_MS, 365 * DAY_MS), { cA: false });
      return statusSignerUnder(notCa, 'under a certificate without cA', ctx);
    }
    case 'intermediate-expired':
    case 'intermediate-not-yet-valid':
    case 'intermediate-expired-just':
    case 'intermediate-not-yet-valid-just': {
      intermediateOf(fault, ctx);
      const just = justOutside(ctx.skewSeconds) * 1000;
      const period = {
        'intermediate-expired': validity(now, -2 * 365 * DAY_MS, -DAY_MS),
        'intermediate-not-yet-valid': validity(now, DAY_MS, 2 * 365 * DAY_MS),
        'intermediate-expired-just': validity(now, -2 * 365 * DAY_MS, -just),
        'intermediate-not-yet-valid-just': validity(now, just, 2 * 365 * DAY_MS),
      }[fault.replace(/^(status-list(-cwt)?|identifier-list)\./, '') as 'intermediate-expired'];
      const ca = await createIntermediateCa(revocationAnchor, ctx.issuer, `CA-${ctx.issuer}-INT outside its validity period`, period);
      return statusSignerUnder(ca, 'under an intermediate CA outside its validity period', ctx);
    }
    default:
      throw new Error(`fault ${fault} does not change the signer`);
  }
}

/** The intermediate CA that issued the status list signer of the credential's issuer (`PP-I`). */
function intermediateOf(fault: FaultId, ctx: StatusListFaultContext): CertifiedKey {
  const intermediate = ctx.pki.entities[ctx.issuer].intermediate;
  if (!intermediate) throw new Error(`fault ${fault} needs a status list of an issuer with an intermediate CA (PP-I), not ${ctx.issuer}`);
  return intermediate;
}

/**
 * A status list signer certificate issued by `ca`, valid now and with the names of the valid one, so the CA
 * certificate above it is the only difference.
 */
function statusSignerUnder(ca: CertifiedKey, name: string, ctx: StatusListFaultContext): Promise<CertifiedKey> {
  const entity = ctx.pki.entities[ctx.issuer];
  return createEndEntity(ca, ctx.issuer, `${ctx.issuer} status list signer ${name}`, {
    ...validity(ctx.now, -DAY_MS, 365 * DAY_MS),
    dnsNames: [entity.spec.host],
    uris: [entity.issuerUri],
  });
}

/**
 * A certificate under the issuer's revocation anchor whose key is on secp256k1, or on P-192 (`prime192v1`), and that
 * key. The P-192 key signs under the algorithm of the valid list (`ES256`), so the curve of the key is the only
 * difference, as for `credential.key-p192`.
 */
async function secp256k1Signer(ctx: StatusListFaultContext, namedCurve: 'secp256k1' | 'prime192v1' = 'secp256k1') {
  const anchor = ctx.pki.entities[ctx.issuer].anchors.revocation;
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve });
  const certificate = await createCertificate({
    subject: signerSubject(ctx.issuer, `${ctx.issuer} ${namedCurve === 'secp256k1' ? 'ES256K' : 'P-192'} status list signer`),
    subjectPublicKey: new Uint8Array(publicKey.export({ type: 'spki', format: 'der' })),
    issuerCertificate: anchor.certificate.der,
    serialNumber: randomSerial(),
    ...validity(ctx.now, -DAY_MS, 365 * DAY_MS),
    ...signerProfile(anchor, ctx.issuer, 'other', ctx.pki.entities[ctx.issuer].issuerUri),
    signatureAlgorithm: 'ES256',
    keyUsage: ['digitalSignature'],
    hasher: (data: ArrayBuffer) => sha256(new Uint8Array(data)),
    signer: (tbs: Uint8Array) => signEs256(anchor.key.privateKey, tbs),
  });
  return { certificate, privateKey };
}

/** Applies a Status List Token fault to a valid token and returns what the Test Status Provider serves. */
export async function applyStatusListFault(fault: FaultId, token: string, ctx: StatusListFaultContext): Promise<ServedStatusList> {
  ensurePoint(fault, 'status-list', 'jwt');
  const jwt = (body: string) => ({ body, contentType: STATUS_LIST_JWT });
  if (isPolicyStatusListFault(fault)) return jwt(await policyStatusListJwt(fault, token, ctx.signer, ctx.now, ctx.skewSeconds));
  const resign = async (change: Parameters<typeof resignJws>[1], key = ctx.signer.key.privateKey) => jwt(await resignJws(token, change, key));
  const removeFromList = (member: string) => resign(({ payload }) => void delete (payload.status_list as Record<string, unknown>)[member]);
  const setLst = (lst: string) => resign(({ payload }) => void ((payload.status_list as Record<string, unknown>).lst = lst));
  const now = seconds(ctx.now);
  switch (fault) {
    case 'status-list.signature-bitflip':
      return jwt(flipBitInSegment(token, 2));
    case 'status-list.alg-none': {
      const { header, payload } = decodeJws(token);
      return jwt(`${base64url.encode(JSON.stringify({ ...header, alg: 'none' }))}.${base64url.encode(JSON.stringify(payload))}.`);
    }
    case 'status-list.bare-list':
      return { body: JSON.stringify(decodeJws(token).payload.status_list), contentType: 'application/json' };
    case 'status-list.exp-past':
      return resign(({ payload }) => endValidityAt(payload, now - ctx.skewSeconds - HOUR));
    // Time values at the boundary of the clock tolerance, of another type, missing or inconsistent (catalogue section 8.7).
    case 'status-list.exp-within-skew':
    case 'status-list.exp-just-past': {
      const exp = now - (fault === 'status-list.exp-just-past' ? justOutside(ctx.skewSeconds) : withinSkew(ctx.skewSeconds));
      return resign(({ payload }) => {
        timeClaim(payload, 'exp');
        payload.iat = exp - BOUNDARY_LIST_LIFETIME;
        payload.exp = exp;
      });
    }
    case 'status-list.no-exp':
    case 'status-list.no-exp-no-ttl':
      return resign(({ payload }) => {
        timeClaim(payload, 'exp');
        delete payload.exp;
        if (fault === 'status-list.no-exp-no-ttl') delete payload.ttl;
      });
    case 'status-list.exp-string':
      return resign(({ payload }) => void (payload.exp = String(timeClaim(payload, 'exp'))));
    case 'status-list.iat-string':
      return resign(({ payload }) => void (payload.iat = String(timeClaim(payload, 'iat'))));
    case 'status-list.ttl-string':
      return resign(({ payload }) => void (payload.ttl = String(timeClaim(payload, 'ttl'))));
    case 'status-list.ttl-negative':
      return resign(({ payload }) => void (payload.ttl = -timeClaim(payload, 'ttl')));
    case 'status-list.exp-before-iat':
      return resign(({ payload }) => void (payload.exp = timeClaim(payload, 'iat') - HOUR - ctx.skewSeconds));
    case 'status-list.iat-within-skew':
      return resign(({ payload }) => void (payload.iat = now + withinSkew(ctx.skewSeconds)));
    case 'status-list.iat-just-future':
      return resign(({ payload }) => void (payload.iat = now + justOutside(ctx.skewSeconds)));
    case 'status-list.sub-other':
      return resign(({ payload }) => void (payload.sub = ctx.uri.replace(/[^/]+$/, randomUUID())));
    case 'status-list.typ-jwt':
      return resign(({ header }) => void (header.typ = 'JWT'));
    case 'status-list.no-sub':
      return resign(({ payload }) => void delete payload.sub);
    case 'status-list.no-iat':
      return resign(({ payload }) => void delete payload.iat);
    case 'status-list.no-status-list':
      return resign(({ payload }) => void delete payload.status_list);
    case 'status-list.no-bits':
      return removeFromList('bits');
    case 'status-list.no-lst':
      return removeFromList('lst');
    case 'status-list.no-x5c':
      return resign(({ header }) => void delete header.x5c);
    case 'status-list.lst-not-base64url': {
      const lst = String((decodeJws(token).payload.status_list as { lst: string }).lst);
      return setLst(`${lst.slice(0, 4)}***${lst.slice(4)}`);
    }
    case 'status-list.lst-not-zlib':
      return setLst(base64url.encode('not zlib data'));
    case 'status-list.decompression-bomb': {
      // Every entry of the inflated list is 0x00, so a Relying Party without a size limit would accept.
      const lst = base64url.encode(await decompressionBomb());
      return resign(({ payload }) => void (payload.status_list = { bits: 1, lst }));
    }
    case 'status-list.bits-3':
      return resign(({ payload }) => void ((payload.status_list as Record<string, unknown>).bits = 3));
    case 'status-list.es256k': {
      const k1 = await secp256k1Signer(ctx);
      const { header, payload } = decodeJws(token);
      const x5c = [Buffer.from(k1.certificate.der).toString('base64'), ...x5cOf(ctx.signer).slice(1)];
      const input = `${base64url.encode(JSON.stringify({ ...header, alg: 'ES256K', x5c }))}.${base64url.encode(JSON.stringify(payload))}`;
      const signature = nodeSign('sha256', Buffer.from(input), { key: k1.privateKey, dsaEncoding: 'ieee-p1363' });
      return jwt(`${input}.${base64url.encode(signature)}`);
    }
    case 'status-list.key-p192': {
      // The header of the valid token (`alg` `ES256`) with the certificate of a P-192 key, which signs with SHA-256.
      const p192 = await secp256k1Signer(ctx, 'prime192v1');
      const { header, payload } = decodeJws(token);
      const x5c = [Buffer.from(p192.certificate.der).toString('base64'), ...x5cOf(ctx.signer).slice(1)];
      const input = `${base64url.encode(JSON.stringify({ ...header, x5c }))}.${base64url.encode(JSON.stringify(payload))}`;
      const signature = nodeSign('sha256', Buffer.from(input), { key: p192.privateKey, dsaEncoding: 'ieee-p1363' });
      return jwt(`${input}.${base64url.encode(signature)}`);
    }
    case 'status-list.hs256-public-key': {
      const { header, payload } = decodeJws(token);
      const input = `${base64url.encode(JSON.stringify({ ...header, alg: 'HS256' }))}.${base64url.encode(JSON.stringify(payload))}`;
      return jwt(`${input}.${base64url.encode(createHmac('sha256', hmacKeyOf(ctx.signer)).update(input).digest())}`);
    }
    case 'status-list.other-key':
    case 'status-list.other-key-jwk':
    case 'status-list.other-key-jku': {
      // A valid ES256 signature by a key the certificate chain does not certify; `x5c` stays the valid chain.
      const other = await generateEcKeyPair();
      const offer = otherKeyOffer(fault, other.publicJwk, () => keyReferenceUri(ctx.uri));
      return resign(({ header }) => void Object.assign(header, offer), other.privateKey);
    }
    case 'status-list.signature-empty':
      return jwt(`${token.split('.').slice(0, 2).join('.')}.`);
    case 'status-list.duplicate-alg': {
      const { header, payload } = decodeJws(token);
      return jwt(await signRaw(withMember({ ...header, alg: 'ES256' }, 'alg', 'none'), JSON.stringify(payload), ctx.signer.key.privateKey));
    }
    case 'status-list.duplicate-sub': {
      const { header, payload } = decodeJws(token);
      return jwt(await signRaw(JSON.stringify(header), withMember(payload, 'sub', ctx.uri.replace(/[^/]+$/, randomUUID())), ctx.signer.key.privateKey));
    }
    default: {
      const signer = await otherSigner(fault, ctx);
      return resign(({ header }) => void (header.x5c = x5cOf(signer)), signer.key.privateKey);
    }
  }
}

/** The "encoded public key" of the HS256 confusion: the PEM of the signer certificate's SubjectPublicKeyInfo. */
export function hmacKeyOf(signer: CertifiedKey): string {
  return createPublicKey({ key: signer.certificate.pem, format: 'pem' }).export({ type: 'spki', format: 'pem' }).toString();
}

// --------------------------------------------------------------------------- Authorization Response

export interface ResponseInput {
  /** The decrypted payload of a valid response: `vp_token` and `state`. */
  payload: Record<string, unknown>;
  /** The Relying Party's encryption key from the request's `client_metadata`. */
  recipient: JWK;
  /** Content encryption of the valid response. */
  enc: string;
  /** The Conformance Wallet's key, for `response.jws`. */
  walletKey: EcKeyPair;
  /** For `response.other-transaction-key`: the encryption key recorded for another transaction. */
  otherTransactionKey?: JWK;
  /** For `response.oversized`: the maximum response size the Relying Party declares (ICS RP.P.11), bytes. */
  maxResponseBytes?: number;
  /** For `response.state-other-transaction`: the `state` of another transaction of the Relying Party. */
  otherTransactionState?: string;
}

/** What `encryptRaw` leaves out of or adds to the protected header of the valid JWE, and how it encodes the header. */
interface RawJweOptions {
  enc: string;
  /** Changes the members of the valid protected header (`alg`, `enc`, `kid`, `epk`) before encryption. */
  header?: (header: Record<string, unknown>) => void;
  /** The text of the protected header from its JSON; default the JSON itself. */
  headerText?: (json: string) => string;
}

const GCM_KEY_BITS: Record<string, number> = { A128GCM: 128, A256GCM: 256 };

/**
 * A compact JWE with `ECDH-ES` on P-256 and AES-GCM, assembled without a JOSE library (RFC 7516 section 5.1, RFC 7518
 * section 4.6.2), so that the protected header can lack a member or be no JSON at all while the key agreement, the
 * content encryption and the additional authenticated data are those of the header as it is sent.
 */
export async function encryptRaw(plaintext: Uint8Array, recipient: JWK, options: RawJweOptions): Promise<string> {
  const bits = GCM_KEY_BITS[options.enc];
  if (!bits) throw new Error(`encryptRaw supports A128GCM and A256GCM, not ${options.enc}`);
  const { subtle } = globalThis.crypto;
  const ephemeral = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const { kty, crv, x, y } = await subtle.exportKey('jwk', ephemeral.publicKey);
  const recipientKey = await subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', x: recipient.x, y: recipient.y }, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const z = new Uint8Array(await subtle.deriveBits({ name: 'ECDH', public: recipientKey }, ephemeral.privateKey, 256));
  // Concat KDF (RFC 7518 section 4.6.2) for direct key agreement: AlgorithmID is `enc`, PartyUInfo and PartyVInfo are empty.
  const uint32 = (value: number) => Uint8Array.of(value >>> 24, (value >>> 16) & 0xff, (value >>> 8) & 0xff, value & 0xff);
  const algorithmId = new TextEncoder().encode(options.enc);
  const otherInfo = Buffer.concat([uint32(algorithmId.length), algorithmId, uint32(0), uint32(0), uint32(bits)]);
  const cek = createHash('sha256').update(Buffer.concat([uint32(1), z, otherInfo])).digest().subarray(0, bits / 8);
  const header: Record<string, unknown> = { alg: 'ECDH-ES', enc: options.enc, ...(recipient.kid ? { kid: recipient.kid } : {}), epk: { kty, crv, x, y } };
  options.header?.(header);
  const json = JSON.stringify(header);
  const protectedHeader = base64url.encode(options.headerText ? options.headerText(json) : json);
  const iv = randomBytes(12);
  const key = await subtle.importKey('raw', new Uint8Array(cek), 'AES-GCM', false, ['encrypt']);
  const sealed = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: new TextEncoder().encode(protectedHeader), tagLength: 128 }, key, new Uint8Array(plaintext)));
  const ciphertext = sealed.subarray(0, sealed.length - 16);
  const tag = sealed.subarray(sealed.length - 16);
  return [protectedHeader, '', base64url.encode(iv), base64url.encode(ciphertext), base64url.encode(tag)].join('.');
}

/** The plaintext of a valid response: the payload as JSON in UTF-8. */
const plaintextOf = (payload: Record<string, unknown>) => new TextEncoder().encode(JSON.stringify(payload));

/** Encrypts a response payload as `direct_post.jwt` or `dc_api.jwt` (ECDH-ES unless `alg` says otherwise). */
export async function encryptResponse(payload: Record<string, unknown>, recipient: JWK, options: { alg?: string; enc: string; kid?: string }) {
  const alg = options.alg ?? 'ECDH-ES';
  const kid = options.kid ?? recipient.kid;
  return new CompactEncrypt(new TextEncoder().encode(JSON.stringify(payload)))
    .setProtectedHeader({ alg, enc: options.enc, ...(kid ? { kid } : {}) })
    .encrypt(await importJWK({ ...recipient, alg: undefined, use: undefined }, alg));
}

const replaceEpk = (jwe: string, epk: JWK) => {
  const [header, ...rest] = jwe.split('.');
  const decoded = base64url.decodeJson<Record<string, unknown>>(header ?? '');
  return [base64url.encode(JSON.stringify({ ...decoded, epk })), ...rest].join('.');
};

/** A P-256 public key whose coordinates are not a point on the curve. */
export function offCurvePoint(): JWK {
  const x = createHash('sha256').update('rp-conformance off-curve x').digest();
  const y = createHash('sha256').update('rp-conformance off-curve y').digest();
  return { kty: 'EC', crv: 'P-256', x: base64url.encode(x), y: base64url.encode(y) };
}

function ensureFlow(fault: FaultId, flow: Flow) {
  ensurePoint(fault, 'response');
  const faultFlow = faultInfo(fault).flow;
  if (faultFlow && faultFlow !== flow) throw new Error(`fault ${fault} applies to the ${faultFlow} flow, not ${flow}`);
}

/**
 * The form parameters the Conformance Wallet posts to `response_uri` (response mode `direct_post.jwt`): the valid
 * response, or one with a fault.
 */
export async function buildAuthorizationResponse(input: ResponseInput, fault?: FaultId): Promise<Record<string, string>> {
  if (fault) ensureFlow(fault, 'redirect');
  return buildEncryptedResponse(input, fault);
}

/**
 * The `data` object the Conformance Wallet returns through the W3C Digital Credentials API (OpenID4VP 1.0 Appendix
 * A.4, response mode `dc_api.jwt`): `response` with the JWE, or the response with a fault. The payload carries no
 * `state`, which the DC API does not use.
 */
export async function buildDcApiResponse(input: ResponseInput, fault?: FaultId): Promise<Record<string, unknown>> {
  if (fault) ensureFlow(fault, 'dc-api');
  if (fault === 'response.dc-api-unencrypted') return { vp_token: input.payload.vp_token };
  return buildEncryptedResponse(input, fault);
}

/** The `response` parameter of both flows: the JWE, or the response fault that both flows share. */
async function buildEncryptedResponse(input: ResponseInput, fault?: FaultId): Promise<Record<string, string>> {
  const encrypted = (jwe: string) => ({ response: jwe });
  const valid = () => encryptResponse(input.payload, input.recipient, { enc: input.enc });
  const robust = await robustResponse(fault, input.payload, (payload) => encryptResponse(payload, input.recipient, { enc: input.enc }), input.maxResponseBytes);
  if (robust) return robust;
  switch (fault) {
    case undefined:
      return encrypted(await valid());
    case 'response.unencrypted':
      return {
        vp_token: JSON.stringify(input.payload.vp_token),
        ...(input.payload.state !== undefined ? { state: String(input.payload.state) } : {}),
      };
    case 'response.foreign-key': {
      const { publicKey } = await generateKeyPair('ECDH-ES', { crv: 'P-256', extractable: true });
      return encrypted(await encryptResponse(input.payload, await exportJWK(publicKey), { enc: input.enc, kid: input.recipient.kid }));
    }
    case 'response.other-transaction-key':
      if (!input.otherTransactionKey) throw new Error('response.other-transaction-key needs the key of another transaction');
      return encrypted(await encryptResponse(input.payload, input.otherTransactionKey, { enc: input.enc }));
    case 'response.alg-ecdh-es-a128kw':
      return encrypted(await encryptResponse(input.payload, input.recipient, { alg: 'ECDH-ES+A128KW', enc: input.enc }));
    case 'response.alg-ecdh-es-a256kw':
      return encrypted(await encryptResponse(input.payload, input.recipient, { alg: 'ECDH-ES+A256KW', enc: input.enc }));
    case 'response.enc-a128cbc-hs256':
      return encrypted(await encryptResponse(input.payload, input.recipient, { enc: 'A128CBC-HS256' }));
    case 'response.ciphertext-bitflip':
      return encrypted(flipBitInSegment(await valid(), 3));
    case 'response.tag-bitflip':
      return encrypted(flipBitInSegment(await valid(), 4));
    case 'response.epk-off-curve':
      return encrypted(replaceEpk(await valid(), offCurvePoint()));
    case 'response.epk-p384': {
      const { publicKey } = await generateKeyPair('ECDH-ES', { crv: 'P-384', extractable: true });
      return encrypted(replaceEpk(await valid(), await exportJWK(publicKey)));
    }
    case 'response.jws':
      return {
        response: await new CompactSign(new TextEncoder().encode(JSON.stringify(input.payload)))
          .setProtectedHeader({ alg: 'ES256', jwk: input.walletKey.publicJwk as JWK })
          .sign(input.walletKey.privateKey),
      };
    case 'response.alg-none':
      return {
        response: `${base64url.encode(JSON.stringify({ alg: 'none' }))}.${base64url.encode(JSON.stringify(input.payload))}.`,
      };
    case 'response.extra-member':
      return encrypted(await encryptResponse({ ...input.payload, foo: 'bar' }, input.recipient, { enc: input.enc }));
    case 'response.state-other':
      return encrypted(await encryptResponse({ ...input.payload, state: base64url.encode(randomBytes(16)) }, input.recipient, { enc: input.enc }));
    case 'response.state-missing': {
      const { state: _state, ...payload } = input.payload;
      return encrypted(await encryptResponse(payload, input.recipient, { enc: input.enc }));
    }
    case 'response.state-other-transaction':
      if (!input.otherTransactionState) throw new Error('response.state-other-transaction needs the state of another transaction');
      if (input.otherTransactionState === input.payload.state) throw new Error('the other transaction has the same state');
      return encrypted(await encryptResponse({ ...input.payload, state: input.otherTransactionState }, input.recipient, { enc: input.enc }));
    // The `vp_token` member of the payload (OpenID4VP 1.0 section 8.1): absent, or of another JSON type.
    case 'response.vp-token-missing': {
      const { vp_token: _vpToken, ...payload } = input.payload;
      return encrypted(await encryptResponse(payload, input.recipient, { enc: input.enc }));
    }
    case 'response.vp-token-string':
    case 'response.vp-token-array': {
      const [entry] = Object.values(input.payload.vp_token as Record<string, unknown[]>);
      if (!Array.isArray(entry) || typeof entry[0] !== 'string') throw new Error(`${fault} needs a vp_token with a presentation`);
      const vpToken = fault === 'response.vp-token-string' ? entry[0] : [entry[0]];
      return encrypted(await encryptResponse({ ...input.payload, vp_token: vpToken }, input.recipient, { enc: input.enc }));
    }
    // The JWE and its plaintext (catalogue section 8.9), assembled by hand where a JOSE library would refuse.
    case 'response.alg-missing':
      return encrypted(await encryptRaw(plaintextOf(input.payload), input.recipient, { enc: input.enc, header: (h) => void delete h.alg }));
    case 'response.enc-missing':
      return encrypted(await encryptRaw(plaintextOf(input.payload), input.recipient, { enc: input.enc, header: (h) => void delete h.enc }));
    case 'response.epk-missing':
      return encrypted(await encryptRaw(plaintextOf(input.payload), input.recipient, { enc: input.enc, header: (h) => void delete h.epk }));
    case 'response.header-not-json':
      return encrypted(await encryptRaw(plaintextOf(input.payload), input.recipient, { enc: input.enc, headerText: (json) => json.slice(0, -1) }));
    case 'response.crit-unknown':
      return encrypted(
        await encryptRaw(plaintextOf(input.payload), input.recipient, {
          enc: input.enc,
          header: (h) => void Object.assign(h, { rp_conformance_ext: 1, crit: ['rp_conformance_ext'] }),
        }),
      );
    case 'response.kid-other':
      return encrypted(await encryptRaw(plaintextOf(input.payload), input.recipient, { enc: input.enc, header: (h) => void (h.kid = `enc-${randomUUID()}`) }));
    case 'response.kid-missing':
      if (!input.recipient.kid) throw new Error('response.kid-missing needs an encryption key with a kid');
      return encrypted(await encryptRaw(plaintextOf(input.payload), input.recipient, { enc: input.enc, header: (h) => void delete h.kid }));
    case 'response.zip-def':
      return encrypted(await encryptRaw(deflateRawSync(plaintextOf(input.payload)), input.recipient, { enc: input.enc, header: (h) => void (h.zip = 'DEF') }));
    case 'response.alg-rsa-oaep-256': {
      const { publicKey } = await generateKeyPair('RSA-OAEP-256', { modulusLength: 2048, extractable: true });
      return encrypted(
        await new CompactEncrypt(plaintextOf(input.payload))
          .setProtectedHeader({ alg: 'RSA-OAEP-256', enc: input.enc, ...(input.recipient.kid ? { kid: input.recipient.kid } : {}) })
          .encrypt(publicKey),
      );
    }
    case 'response.alg-dir': {
      const bits = GCM_KEY_BITS[input.enc];
      if (!bits) throw new Error(`response.alg-dir supports A128GCM and A256GCM, not ${input.enc}`);
      const cek = createHash('sha256').update(base64url.decode(String(input.recipient.x))).digest().subarray(0, bits / 8);
      return encrypted(
        await new CompactEncrypt(plaintextOf(input.payload))
          .setProtectedHeader({ alg: 'dir', enc: input.enc, ...(input.recipient.kid ? { kid: input.recipient.kid } : {}) })
          .encrypt(new Uint8Array(cek)),
      );
    }
    case 'response.iv-bitflip':
      return encrypted(flipBitInSegment(await valid(), 2));
    case 'response.header-changed': {
      const [header, ...rest] = (await valid()).split('.');
      return encrypted([base64url.encode(JSON.stringify({ ...base64url.decodeJson(header ?? ''), foo: 'bar' })), ...rest].join('.'));
    }
    case 'response.tag-truncated': {
      const parts = (await valid()).split('.');
      parts[4] = base64url.encode(base64url.decode(parts[4] ?? '').subarray(0, 12));
      return encrypted(parts.join('.'));
    }
    case 'response.plaintext-not-json':
      return encrypted(await encryptRaw(plaintextOf(input.payload).subarray(0, -1), input.recipient, { enc: input.enc }));
    case 'response.plaintext-array':
      return encrypted(await encryptRaw(new TextEncoder().encode(JSON.stringify([input.payload])), input.recipient, { enc: input.enc }));
    case 'response.plaintext-bom':
      return encrypted(await encryptRaw(Buffer.concat([Uint8Array.of(0xef, 0xbb, 0xbf), plaintextOf(input.payload)]), input.recipient, { enc: input.enc }));
    case 'response.plaintext-invalid-utf8': {
      // `{…,"foo":"<C3 28>"}`: C3 opens a two-byte sequence that 28 does not continue.
      const valid = plaintextOf(input.payload);
      const member = Buffer.concat([Buffer.from(',"foo":"'), Uint8Array.of(0xc3, 0x28), Buffer.from('"}')]);
      return encrypted(await encryptRaw(Buffer.concat([valid.subarray(0, -1), member]), input.recipient, { enc: input.enc }));
    }
    default:
      throw new Error(`fault ${fault} is not implemented`);
  }
}
