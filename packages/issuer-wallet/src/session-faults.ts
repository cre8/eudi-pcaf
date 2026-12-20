// The session faults of issue 25 (`SESSION_FAULTS`, @eudi-pcaf/core): each is a pure change of a valid request of
// the session client (session.ts), applied through its seams after the valid build: the `jwt` hook for the claims of a
// DPoP proof, the `body` hook for the JSON of a credential, notification or deferred request before it is encrypted, the
// `request` hook for headers and the body as sent. Batch faults also set how many proofs the request carries and which
// key signs each. A test definition names the fault only.
import { createHmac, createPublicKey, generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { type AccessTokenChange, accessTokenChangeOf, type DpopBinding, dpopBindingOf, type DpopIntegrity, dpopIntegrityOf, type SessionFaultId, sessionFaultInfo } from '@eudi-pcaf/core';
import { base64url, flipBitInSegment, generateEcKeyPair, sha256 } from '@eudi-pcaf/forge';
import { CLIENT_ATTESTATION_HEADER, CLIENT_ATTESTATION_POP_HEADER, keySigner, signJwt } from '@eudi-pcaf/wallet-provider';
import type { HttpRequestMessage, IssuanceStep } from './http';
import { jwkThumbprintOf, publicJwkOf } from './jwts';
import type { CredentialRequestOptions, SessionHooks } from './session';

const HOUR = 3600;

export interface SessionFaultContext {
  /** `batch_size` the Credential Issuer advertises (ICS-08.batch_size). */
  batchSize?: number;
  /** `T_proof` and `T_skew` of the SUT, seconds; default 300 each (catalogue section 3.5). */
  proofWindowSeconds?: number;
  skewSeconds?: number;
  now?: () => Date;
  /** The access token of the session of another Wallet Unit (`access-token.foreign`). */
  foreignAccessToken?: string;
  /** The DPoP proof of an earlier request of the kind the fault targets, as sent (`dpop.*-jti-replayed`). */
  replayedDpopProof?: string;
}

export interface AppliedSessionFault {
  hooks: SessionHooks;
  /** Options of the credential request: number of proofs and keys, the key of each proof, and whether it is sent as a JWE. */
  credential: Pick<CredentialRequestOptions, 'proofs' | 'keys' | 'keyIndex' | 'encryptRequest'>;
  /** Do not answer `use_dpop_nonce` with a retry. */
  noDpopRetry?: boolean;
}

/** The faults the switch of `applySessionFault` handles one by one; the others are generated per request (`dpopBindingOf`, `dpopIntegrityOf`, `accessTokenChangeOf`). */
type DirectFault = Exclude<
  SessionFaultId,
  `dpop.${'token' | 'refresh' | 'notification' | 'deferred' | 'par'}-${DpopBinding | DpopIntegrity}` | `access-token.${'' | 'deferred-' | 'notification-'}${AccessTokenChange}`
>;

const headerName = (headers: Record<string, string>, name: string) => Object.keys(headers).find((key) => key.toLowerCase() === name.toLowerCase());

function setHeader(request: HttpRequestMessage, name: string, value: string | undefined): HttpRequestMessage {
  const headers = { ...request.headers };
  const key = headerName(headers, name);
  if (key) delete headers[key];
  if (value !== undefined) headers[key ?? name] = value;
  return { ...request, headers };
}

const headerOf = (request: HttpRequestMessage, name: string) => {
  const key = headerName(request.headers, name);
  return key ? request.headers[key] : undefined;
};

/** A JWT without its signature part and the separator before it. */
const twoParts = (jwt: string) => jwt.split('.').slice(0, 2).join('.');

/** The DPoP proof of a request re-signed by a newly generated key, whose public key replaces `jwk`. */
async function resignDpop(request: HttpRequestMessage): Promise<HttpRequestMessage> {
  const proof = headerOf(request, 'DPoP');
  if (!proof) throw new Error('the request carries no DPoP header');
  const [h, p] = proof.split('.');
  const key = await generateEcKeyPair();
  const { alg: _alg, ...header } = base64url.decodeJson(h) as Record<string, unknown>;
  const signed = await signJwt({ header: { ...header, jwk: publicJwkOf(key.publicJwk) }, payload: base64url.decodeJson(p) }, keySigner(key));
  return setHeader(request, 'DPoP', signed);
}

function changeProofs(request: HttpRequestMessage, change: (proofs: string[]) => string[]): HttpRequestMessage {
  const body = JSON.parse(request.body ?? '{}') as { proofs?: { jwt?: string[] } };
  if (!body.proofs?.jwt) throw new Error('the credential request carries no proofs.jwt');
  body.proofs.jwt = change(body.proofs.jwt);
  return { ...request, body: JSON.stringify(body) };
}

/** A P-256 public JWK whose `y` is no longer on the curve. */
function offCurve(jwk: Record<string, unknown>): Record<string, unknown> {
  const y = base64url.decode(String(jwk.y));
  y[y.length - 1] ^= 0x01;
  return { ...jwk, y: base64url.encode(y) };
}

const encodeJson = (value: unknown) => base64url.encode(JSON.stringify(value));

/** Header and payload of the DPoP proof a request carries. */
function dpopPartsOf(request: HttpRequestMessage): { header: Record<string, unknown>; payload: Record<string, unknown>; compact: string } {
  const compact = headerOf(request, 'DPoP');
  if (!compact) throw new Error('the request carries no DPoP header');
  const [h, p] = compact.split('.');
  return { header: base64url.decodeJson(h ?? ''), payload: base64url.decodeJson(p ?? ''), compact };
}

/** The DPoP proof of a request as an unsecured JWT (`alg` `none`, empty signature). */
function unsecuredDpop(request: HttpRequestMessage): HttpRequestMessage {
  const { header, payload } = dpopPartsOf(request);
  return setHeader(request, 'DPoP', `${encodeJson({ ...header, alg: 'none' })}.${encodeJson(payload)}.`);
}

/** The DPoP proof of a request with `HS256`, keyed with the PEM of the public key in its `jwk` (RFC 8725 section 2.1). */
function hs256Dpop(request: HttpRequestMessage): HttpRequestMessage {
  const { header, payload } = dpopPartsOf(request);
  const input = `${encodeJson({ ...header, alg: 'HS256' })}.${encodeJson(payload)}`;
  const pem = createPublicKey({ key: header.jwk as never, format: 'jwk' }).export({ type: 'spki', format: 'pem' }).toString();
  return setHeader(request, 'DPoP', `${input}.${base64url.encode(createHmac('sha256', pem).update(input).digest())}`);
}

const BASE64URL = /[A-Za-z0-9_-]/;

/**
 * Another character of the same kind: a digit for a digit, a lower-case letter for a lower-case letter, an upper-case
 * letter for an upper-case one. The replacement never differs from the original in letter case only, so a token of
 * hexadecimal digits or a UUID, which a Provider may compare without regard to case, is another value too; and a
 * hexadecimal digit stays one.
 */
function otherCharacter(character: string): string {
  if (/[0-9]/.test(character)) return character === '0' ? '1' : '0';
  if (/[a-z]/.test(character)) return character === 'a' ? 'b' : 'a';
  return character === 'A' ? 'B' : 'A';
}

/**
 * An access token with one character changed: the first character from its middle on that is followed by another
 * character of the base64url alphabet, so every bit it stands for counts (the last character of a base64url segment may
 * carry padding bits only), replaced by another character of that alphabet (`otherCharacter`).
 */
export function tamperedToken(token: string): string {
  for (let i = Math.floor(token.length / 2); i < token.length - 1; i += 1) {
    if (BASE64URL.test(token[i] as string) && BASE64URL.test(token[i + 1] as string)) return `${token.slice(0, i)}${otherCharacter(token[i] as string)}${token.slice(i + 1)}`;
  }
  const last = token.length - 1;
  return `${token.slice(0, last)}${otherCharacter(token[last] as string)}`;
}

function changeForm(request: HttpRequestMessage, change: (form: URLSearchParams) => void): HttpRequestMessage {
  const form = new URLSearchParams(request.body ?? '');
  change(form);
  return { ...request, body: form.toString() };
}

/** 10 MiB: above the 1 MiB the reference validator allows and any body limit a Provider should have. */
const OVERSIZE = 10 << 20;
const NESTING = 10_000;

/** Applies one session fault (or none) to a session: the hooks and the options of its credential request. */
export function applySessionFault(fault: SessionFaultId | undefined, context: SessionFaultContext = {}): AppliedSessionFault {
  const batchSize = context.batchSize ?? 1;
  const applied: AppliedSessionFault = { hooks: {}, credential: {} };
  if (!fault) return applied;
  const info = sessionFaultInfo(fault);
  const target = info.request as IssuanceStep;
  const now = () => Math.floor((context.now?.() ?? new Date()).getTime() / 1000);
  const onTarget = (change: (request: HttpRequestMessage) => HttpRequestMessage | Promise<HttpRequestMessage>) => {
    applied.hooks.request = async (step, request) => (step === target ? change(request) : request);
  };
  const dpopClaims = (change: (payload: Record<string, unknown>) => void) => {
    applied.hooks.jwt = (point, parts, { step }) => {
      if (point === 'dpop' && step === target) change(parts.payload);
      return parts;
    };
  };
  const dpopHeader = (change: (header: Record<string, unknown>, key?: { privateJwk: JsonWebKey }) => void) => {
    applied.hooks.jwt = (point, parts, { step, key }) => {
      if (point === 'dpop' && step === target) change(parts.header, key);
      return parts;
    };
  };
  const accessToken = (change: (token: string) => string) => {
    applied.hooks.accessToken = (step, token) => (step === target ? change(token) : token);
  };

  // Catalogue section 8.6: the DPoP binding faults at a request other than the credential request, and the access
  // token faults of any resource request, by the request the fault names.
  const elsewhere = dpopBindingOf(fault);
  if (elsewhere) {
    switch (elsewhere.binding) {
      case 'missing':
        onTarget((r) => setHeader(r, 'DPoP', undefined));
        break;
      case 'other-key':
        onTarget(resignDpop);
        break;
      case 'htm-wrong':
        dpopClaims((p) => void (p.htm = 'GET'));
        break;
      case 'htu-wrong':
        dpopClaims((p) => void (p.htu = `${String(p.htu).replace(/\/$/, '')}/other`));
        break;
      case 'ath-missing':
        dpopClaims((p) => void delete p.ath);
        break;
      case 'ath-wrong':
        dpopClaims((p) => void (p.ath = base64url.encode(sha256(`other-${randomUUID()}`))));
        break;
    }
    return applied;
  }
  // Catalogue section 8.8: the faults of the DPoP proof itself at a request other than the credential request.
  const integrity = dpopIntegrityOf(fault);
  if (integrity) {
    switch (integrity.integrity) {
      case 'signature-bitflip':
        onTarget((r) => setHeader(r, 'DPoP', flipBitInSegment(dpopPartsOf(r).compact, 2)));
        break;
      case 'alg-none':
        onTarget(unsecuredDpop);
        break;
      case 'hs256':
        onTarget(hs256Dpop);
        break;
      case 'typ-jwt':
        dpopHeader((h) => void (h.typ = 'JWT'));
        break;
      case 'jwk-private':
        dpopHeader((h, key) => {
          if (!key?.privateJwk.d) throw new Error(`${fault} needs the DPoP key that signs the proof`);
          h.jwk = { ...(h.jwk as object), d: key.privateJwk.d };
        });
        break;
      case 'jwk-missing':
        dpopHeader((h) => void delete h.jwk);
        break;
      case 'iat-future':
        dpopClaims((p) => void (p.iat = now() + (context.skewSeconds ?? 300) + HOUR));
        break;
      case 'iat-stale':
        dpopClaims((p) => void (p.iat = now() - (context.proofWindowSeconds ?? 300) - (context.skewSeconds ?? 300) - HOUR));
        break;
      case 'iat-missing':
        dpopClaims((p) => void delete p.iat);
        break;
      case 'jti-missing':
        dpopClaims((p) => void delete p.jti);
        break;
    }
    return applied;
  }
  const token = accessTokenChangeOf(fault);
  if (token) {
    if (token.change === 'missing') onTarget((r) => setHeader(r, 'Authorization', undefined));
    else if (token.change === 'random') accessToken(() => base64url.encode(randomBytes(32)));
    else accessToken(tamperedToken);
    return applied;
  }

  const body = (change: (body: Record<string, unknown>) => Record<string, unknown>) => {
    applied.hooks.body = (step, value) => (step === target ? change({ ...value }) : value);
  };

  const direct = fault as DirectFault;
  switch (direct) {
    case 'dpop.missing':
      onTarget((r) => setHeader(r, 'DPoP', undefined));
      break;
    case 'dpop.bearer':
      onTarget((r) => setHeader(r, 'Authorization', (headerOf(r, 'Authorization') ?? '').replace(/^\S+ /, 'Bearer ')));
      break;
    case 'dpop.other-key':
      onTarget(resignDpop);
      break;
    case 'dpop.htm-wrong':
      dpopClaims((p) => void (p.htm = 'GET'));
      break;
    case 'dpop.htu-wrong':
      dpopClaims((p) => void (p.htu = `${String(p.htu).replace(/\/$/, '')}/other`));
      break;
    case 'dpop.ath-missing':
      dpopClaims((p) => void delete p.ath);
      break;
    case 'dpop.ath-wrong':
      dpopClaims((p) => void (p.ath = base64url.encode(sha256(`other-${randomUUID()}`))));
      break;
    case 'dpop.iat-stale':
      dpopClaims((p) => void (p.iat = now() - (context.proofWindowSeconds ?? 300) - (context.skewSeconds ?? 300) - HOUR));
      break;
    case 'dpop.nonce-omitted':
      dpopClaims((p) => void delete p.nonce);
      applied.noDpopRetry = true;
      break;
    case 'access-token.expired':
    case 'access-token.deferred-expired':
    case 'access-token.notification-expired':
    case 'deferred.access-token-foreign':
    case 'notification.id-foreign':
    case 'refresh.token-expired':
    case 'proof.nonce-expired':
    case 'encryption.request-not-encrypted':
      // Not a change of a message: the runner waits until the access token, the refresh token or the `c_nonce` has
      // expired, redeems the `transaction_id` or sends the `notification_id` with the session of another Wallet Unit
      // (packages/controller/src/issuer/session.ts), or the valid request in the clear meets a Credential Issuer that
      // requires encrypted requests.
      break;
    case 'access-token.foreign': {
      const foreign = context.foreignAccessToken;
      if (!foreign) throw new Error(`${fault} needs the access token of the session of another Wallet Unit`);
      accessToken(() => foreign);
      break;
    }
    // The DPoP proof itself (RFC 9449 section 4.3, items 2 to 7 and 11).
    case 'dpop.signature-bitflip':
      onTarget((r) => setHeader(r, 'DPoP', flipBitInSegment(dpopPartsOf(r).compact, 2)));
      break;
    case 'dpop.alg-none':
      onTarget(unsecuredDpop);
      break;
    case 'dpop.hs256':
      onTarget(hs256Dpop);
      break;
    case 'dpop.typ-jwt':
      dpopHeader((h) => void (h.typ = 'JWT'));
      break;
    case 'dpop.jwk-private':
      dpopHeader((h, key) => {
        if (!key?.privateJwk.d) throw new Error(`${fault} needs the DPoP key that signs the proof`);
        h.jwk = { ...(h.jwk as object), d: key.privateJwk.d };
      });
      break;
    case 'dpop.jwk-missing':
      dpopHeader((h) => void delete h.jwk);
      break;
    case 'dpop.iat-future':
      dpopClaims((p) => void (p.iat = now() + (context.skewSeconds ?? 300) + HOUR));
      break;
    case 'dpop.iat-missing':
      dpopClaims((p) => void delete p.iat);
      break;
    case 'dpop.jti-missing':
      dpopClaims((p) => void delete p.jti);
      break;
    case 'dpop.token-jti-replayed':
    case 'dpop.refresh-jti-replayed':
    case 'dpop.notification-jti-replayed': {
      const replayed = context.replayedDpopProof;
      if (!replayed) throw new Error(`${fault} needs the DPoP proof of an earlier ${target} request`);
      onTarget((r) => setHeader(r, 'DPoP', replayed));
      // A retry after `use_dpop_nonce` would send the same proof again; the server nonce, not the `jti`, would refuse it.
      applied.noDpopRetry = true;
      break;
    }
    // RFC 9449 section 10.1: `dpop_jkt` beside a DPoP proof of another key.
    case 'dpop.par-jkt-mismatch':
      onTarget(async (r) => {
        const jkt = jwkThumbprintOf((await generateEcKeyPair()).publicJwk);
        return changeForm(r, (form) => form.set('dpop_jkt', jkt));
      });
      break;
    // FAPI 2.0 Security Profile section 5.3.4; RFC 6750 section 2.3: the access token in the query, not in a header.
    case 'access-token.in-query':
      onTarget((r) => {
        const presented = (headerOf(r, 'Authorization') ?? '').split(' ')[1];
        if (!presented) throw new Error(`${fault} needs the access token of the request`);
        const url = new URL(r.url);
        url.searchParams.set('access_token', presented);
        return { ...setHeader(r, 'Authorization', undefined), url: url.toString() };
      });
      break;
    // The refresh grant: the refresh token and the client authentication of the request.
    case 'refresh.token-unknown':
      onTarget((r) => changeForm(r, (form) => form.set('refresh_token', base64url.encode(randomBytes(32)))));
      break;
    case 'refresh.client-attestation-missing':
      onTarget((r) => setHeader(setHeader(r, CLIENT_ATTESTATION_HEADER, undefined), CLIENT_ATTESTATION_POP_HEADER, undefined));
      break;
    case 'refresh.wia-pop-missing':
      onTarget((r) => setHeader(r, CLIENT_ATTESTATION_POP_HEADER, undefined));
      break;
    // Credential request encryption (OpenID4VCI 1.0 sections 8.2 and 10).
    case 'encryption.request-jwe-corrupted':
      onTarget((r) => ({ ...r, body: flipBitInSegment(r.body ?? '', 4) }));
      break;
    case 'encryption.request-in-clear':
      applied.credential = { encryptRequest: false };
      break;
    case 'batch.over-size':
      applied.credential = { proofs: batchSize + 1, keys: batchSize + 1 };
      break;
    case 'batch.one-bad-proof':
      applied.credential = { proofs: batchSize, keys: batchSize };
      onTarget((r) => changeProofs(r, (proofs) => proofs.map((proof, i) => (i === 1 ? flipBitInSegment(proof, 2) : proof))));
      break;
    case 'batch.same-key-twice':
      applied.credential = { proofs: batchSize, keys: batchSize, keyIndex: (i) => (i === 1 ? 0 : i) };
      break;
    case 'encoding.truncated-json':
      onTarget((r) => ({ ...r, body: (r.body ?? '').slice(0, Math.floor((r.body ?? '').length / 2)) }));
      break;
    case 'encoding.text-plain':
    case 'encoding.token-text-plain':
      onTarget((r) => setHeader(r, 'Content-Type', 'text/plain'));
      break;
    case 'encoding.two-part-jwt':
      onTarget((r) => setHeader(r, CLIENT_ATTESTATION_HEADER, twoParts(headerOf(r, CLIENT_ATTESTATION_HEADER) ?? '')));
      break;
    case 'encoding.dpop-two-part-jwt':
      onTarget((r) => setHeader(r, 'DPoP', twoParts(headerOf(r, 'DPoP') ?? '')));
      break;
    case 'encoding.oversized':
      onTarget((r) => ({ ...r, body: `${(r.body ?? '{}').slice(0, -1)},"padding":"${'a'.repeat(OVERSIZE)}"}` }));
      break;
    case 'encoding.deep-nesting':
      onTarget((r) => ({ ...r, body: `${(r.body ?? '{}').slice(0, -1)},"nested":${'['.repeat(NESTING)}${']'.repeat(NESTING)}}` }));
      break;
    case 'encryption.alg-unsupported': {
      const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ format: 'jwk' }) as Record<string, unknown>;
      body((b) => ({ ...b, credential_response_encryption: { ...(b.credential_response_encryption as object), jwk: { ...rsa, alg: 'RSA-OAEP-256', use: 'enc' } } }));
      break;
    }
    case 'encryption.enc-unsupported':
      body((b) => ({ ...b, credential_response_encryption: { ...(b.credential_response_encryption as object), enc: 'A128CBC-HS256' } }));
      break;
    case 'encryption.off-curve-jwk':
      body((b) => {
        const parameters = b.credential_response_encryption as { jwk: Record<string, unknown> };
        return { ...b, credential_response_encryption: { ...parameters, jwk: offCurve(parameters.jwk) } };
      });
      break;
    case 'notification.id-unknown':
      body((b) => ({ ...b, notification_id: base64url.encode(randomBytes(16)) }));
      break;
    case 'notification.event-unknown':
      body((b) => ({ ...b, event: 'foo' }));
      break;
    case 'deferred.transaction-id-unknown':
      body((b) => ({ ...b, transaction_id: base64url.encode(randomBytes(16)) }));
      break;
    default: {
      const unhandled: never = direct;
      throw new Error(`no implementation of the session fault ${String(unhandled)}`);
    }
  }
  return applied;
}
