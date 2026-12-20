import { type CheckId, CREDENTIAL_CHECKS, STATUS_LIST_CHECKS } from '@eudi-pcaf/core';
import { createHash } from 'node:crypto';
import { base64url, PID_VCT, verifyEs256 } from '@eudi-pcaf/forge';
import { describeKey, processDisclosures, SD_HASH_ALGORITHMS } from './disclosures';
import { checkClaims, type RequestedClaim } from './claims';
import { type Certificate, parseCertificate } from '@owf/x509';
import { CheckRecorder, NotApplicable, type ValidationMode, type ValidationResult } from './checks';
import { decodeSegment, evaluateStatusList, type FetchedStatusList, fail, isUri, leafJwk, type StatusListFreshness } from './status-list';
import type { MatchedIssuer, TrustRule, TrustStore } from './trust';
import { duplicateMember } from './json-members';

export type { FetchedStatusList };

/** Every check of an SD-JWT VC presentation and its Status List Token, in the order the reference validator runs them. */
export const SD_JWT_VC_CHECKS: CheckId[] = [...CREDENTIAL_CHECKS, ...STATUS_LIST_CHECKS];

export interface SdJwtVcValidation extends ValidationResult {
  /** Issuer-signed claims with the disclosed values, when the disclosures check passed. */
  claims?: Record<string, unknown>;
  /** The trusted entity the issuer matched. */
  issuer?: string;
  /** Whether the validator retrieved the status list. */
  statusListFetched: boolean;
  /** Whether the issuer matched a trust list that is used within its grace period (`trust-list-stale`). */
  trustListStale: boolean;
}

export interface SdJwtVcValidationOptions {
  trust: TrustStore;
  /** The root of trust of the credential's category (`TRUST_RULES`), for example a PID/Issuance service of `TL-PID`. */
  trustRule: TrustRule;
  /** `vct` the Relying Party requested. */
  expectedVct: string[];
  nonce: string;
  /** The Client Identifier the KB-JWT must be addressed to. */
  audience: string;
  /** Clock tolerance `T_skew`, seconds. */
  skewSeconds: number;
  /** Freshness window `T_kb` of the KB-JWT, seconds. */
  kbMaxAgeSeconds: number;
  /**
   * A PID without reliable revocation status is rejected (catalogue decision 2): it needs a status reference unless its
   * validity period is at most 24 hours ([ARF] Annex 2, VCR_01, VCR_01b).
   */
  requireStatus: boolean;
  /** Maximum decompressed size of a status list, bytes (ICS RP.R.4). */
  maxStatusListBytes: number;
  /** Status values the Relying Party treats as VALID besides 0x00 (ICS RP.R.3); default none. */
  validStatuses?: number[];
  /** `trusted_authorities` of the credential query the Relying Party sent (OpenID4VP section 6.1.1.1). */
  trustedAuthorities?: { type: string; values: string[] }[];
  /** The claims of the credential query, for the check `claims`; left out, the check does not apply. */
  requestedClaims?: RequestedClaim[];
  /** `claim_sets` of the credential query (OpenID4VP section 6.4.1): the options of `requestedClaims`, by claim `id`, one of which must be disclosed. */
  claimSets?: string[][];
  fetchStatusList: (uri: string) => Promise<FetchedStatusList>;
  mode?: ValidationMode;
  now?: Date;
  /** Freshness policy for Status List Tokens (ICS RP.R.7, RP.R.8). */
  statusListFreshness?: StatusListFreshness;
  /** Reject a PID whose administrative expiry date has passed (ICS RP.P.12 Reject). */
  rejectPastExpiryDate?: boolean;
  /** Require the signing certificate to name the credential's `iss` (ICS RP.P.13 Yes, SD-JWT VC section 2.5). */
  requireIssuerInCertificate?: boolean;
  /**
   * The `_sd_alg` values the Relying Party accepts (RFC 9901 section 7.1 step 2d); default `sha-256`, `sha-384` and
   * `sha-512` (ICS RP.P.15 Yes). HAIP 1.0 section 8 requires only SHA-256.
   */
  sdHashAlgorithms?: readonly string[];
  /**
   * The strings of the request's `transaction_data` that name this credential query in their `credential_ids`
   * (OpenID4VP 1.0 section 5.1), for a Relying Party whose transaction data type returns hashes in the KB-JWT (Appendix
   * B.3.3.1, ICS RP.P.19): `key-binding` then requires their hashes. Left out or empty: no transaction data.
   */
  transactionData?: string[];
}

/** The hash algorithms of `transaction_data_hashes` the validator computes, by their name in the IANA Named Information Hash Algorithm registry. */
/**
 * Hash algorithms `disclosures` refuses as `_sd_alg` (RFC 9901 section 7.1 step 2d: not deemed secure) and the
 * validator can still compute, to compare an `sd_hash` made with them.
 */
const REFUSED_SD_HASH_ALGORITHMS: Record<string, string> = { 'sha-1': 'sha1', md5: 'md5' };

const TRANSACTION_DATA_HASHES: Record<string, string> = { 'sha-256': 'sha256', 'sha-384': 'sha384', 'sha-512': 'sha512' };

/**
 * OpenID4VP 1.0 Appendix B.3.3.1: the KB-JWT carries `transaction_data_hashes`, "A non-empty array of strings where each
 * element is a base64url-encoded hash. Each of these hashes is calculated using a hash function over the string received
 * in the transaction_data request parameter (base64url decoding is not performed before hashing)", with a hash function
 * that "MUST be one of" the values of the request's `transaction_data_hashes_alg`, or SHA-256 when the request names
 * none; `transaction_data_hashes_alg` is "REQUIRED when this parameter was present in the transaction_data request
 * parameter". Returns the first rule the KB-JWT breaks.
 */
function transactionDataDefect(kbPayload: Record<string, unknown>, transactionData: string[]): string | undefined {
  const hashes = kbPayload.transaction_data_hashes;
  if (hashes === undefined) return 'the KB-JWT has no transaction_data_hashes, while the request carries transaction_data for the credential';
  if (!Array.isArray(hashes) || hashes.length === 0 || !hashes.every((hash) => typeof hash === 'string')) return 'the transaction_data_hashes of the KB-JWT is not a non-empty array of strings';
  const requested = transactionData.map((entry) => {
    try {
      return base64url.decodeJson<{ transaction_data_hashes_alg?: unknown }>(entry).transaction_data_hashes_alg;
    } catch {
      return undefined;
    }
  });
  const named = kbPayload.transaction_data_hashes_alg;
  if (named === undefined && requested.some((algorithms) => algorithms !== undefined)) return 'the KB-JWT has no transaction_data_hashes_alg, which the transaction_data of the request names';
  if (named !== undefined && typeof named !== 'string') return `the transaction_data_hashes_alg of the KB-JWT is ${JSON.stringify(named)}, not a string`;
  const used = (named as string | undefined) ?? 'sha-256';
  for (const algorithms of requested) {
    const allowed = Array.isArray(algorithms) ? algorithms : ['sha-256'];
    if (!allowed.includes(used)) return `the KB-JWT hashes the transaction data with ${used}, which is none of the algorithms of the request (${allowed.join(', ')})`;
  }
  const algorithm = TRANSACTION_DATA_HASHES[used];
  if (!algorithm) return `the hash algorithm ${used} of transaction_data_hashes is not supported`;
  if (hashes.length !== transactionData.length) return `the KB-JWT carries ${hashes.length} transaction data hash(es) for ${transactionData.length} transaction data object(s)`;
  for (const [index, entry] of transactionData.entries()) {
    if (hashes[index] !== base64url.encode(createHash(algorithm).update(entry).digest())) return `transaction_data_hashes[${index}] of the KB-JWT is not the ${used} hash of the transaction_data string of the request`;
  }
  return undefined;
}

/** RFC 7515 section 2: base64url without padding, line breaks, white space or other additional characters. */
const BASE64URL = /^[A-Za-z0-9_-]*$/;

/**
 * RFC 7515 section 7.1 and section 5.2: a compact JWS has three segments, each base64url without padding; RFC 7515
 * section 4 and RFC 7519 section 4: no member name occurs twice in the header or in the claims set. Returns the
 * defect of `jws`, named after `what`, or undefined.
 */
function jwsDefect(jws: string, what: string): string | undefined {
  const segments = jws.split('.');
  if (segments.length !== 3) return `${what} has ${segments.length} segments, not the three of a compact JWS`;
  for (const [index, part] of [[0, 'header'], [1, 'payload']] as const) {
    if (!BASE64URL.test(segments[index] ?? '')) return `the ${part} of ${what} is not base64url without padding`;
    let duplicate: string | undefined;
    try {
      duplicate = duplicateMember(Buffer.from(segments[index] ?? '', 'base64url').toString('utf8'));
    } catch {
      // Not JSON text: the check that reads the segment names that.
    }
    if (duplicate !== undefined) return `${what} ${part} carries the member ${duplicate} twice`;
  }
  return undefined;
}

/** The defect of the signature segment of a compact JWS (RFC 7515 section 5.2 step 7), or undefined. */
function signatureDefect(segment: string | undefined, what: string): string | undefined {
  if (!segment) return `${what} has an empty signature`;
  if (!BASE64URL.test(segment)) return `the signature of ${what} is not base64url without padding`;
  return undefined;
}

const DAY = 24 * 60 * 60;

/**
 * SD-JWT VC section 2.5 (draft 28) under ICS RP.P.13: with `x5c` the `iss` claim "is not authenticated by this
 * mechanism", and "a recipient MAY reject an SD-JWT VC whose iss value is not bound to the end-entity certificate
 * according to its policy", for example "through a Subject Alternative Name". The binding the suite takes: the signing
 * certificate names `iss`, by a URI subject alternative name equal to it, or, when it names no URI, by a DNS name equal
 * to its host as `URL.host` gives it. Without `iss` the issuer is the subject of the certificate and there is nothing
 * to compare (`iss` is OPTIONAL, section 2.2.2.3).
 */
function checkIssuerInCertificate(leaf: Certificate, iss: unknown): void {
  if (iss === undefined) return;
  const { uris, dnsNames } = leaf.subjectAlternativeNames;
  if (uris.length > 0) {
    if (!uris.includes(iss as string)) fail(`the signing certificate names the URI ${uris.join(', ')}, not iss ${String(iss)}`);
    return;
  }
  const host = typeof iss === 'string' && URL.canParse(iss) ? new URL(iss).host : undefined;
  if (!host || !dnsNames.includes(host)) fail(`the signing certificate names neither iss ${String(iss)} nor its host (DNS names: ${dnsNames.join(', ') || 'none'})`);
}

/**
 * The reference validator for an SD-JWT VC presentation with KB-JWT (SD-JWT VC, RFC 9901, Token Status List). Every
 * check is evaluated on its own, so a fault can be shown to fail exactly one of them. Trust follows
 * `default_trust_configuration_rp` through `trustRule`: the issuer's chain ends in an anchor of a service that may sign
 * the credential's category, the Status List Token's chain in an anchor the rule names for that service's status lists. Status list procedures run only for a credential that
 * passed every other check (Token Status List section 8.3) unless `mode` is `all`.
 */
export async function validateSdJwtVcPresentation(presentation: string, options: SdJwtVcValidationOptions): Promise<SdJwtVcValidation> {
  const recorder = new CheckRecorder(options.mode ?? 'first-failure');
  const now = options.now ?? new Date();
  const nowSeconds = Math.floor(now.getTime() / 1000);
  const skew = options.skewSeconds;

  let header: Record<string, unknown> = {};
  let payload: Record<string, unknown> = {};
  let kbHeader: Record<string, unknown> = {};
  let kbPayload: Record<string, unknown> = {};
  let kbJwt = '';
  let x5c: string[] = [];
  let issuer: MatchedIssuer | undefined;
  let claims: Record<string, unknown> | undefined;
  let reference: { idx: number; uri: string } | undefined;
  let statusListFetched = false;
  let trustListStale = false;
  const issuerJwt = presentation.split('~')[0] ?? '';

  const result = await recorder.collect(async () => {
    await recorder.run('format', [], () => {
      const parts = presentation.split('~');
      if (parts.length < 2) fail('not an SD-JWT: no ~ separator');
      const defect = jwsDefect(issuerJwt, 'the issuer-signed JWT');
      if (defect) fail(defect);
      header = decodeSegment(issuerJwt.split('.')[0], 'the issuer-signed JWT header');
      payload = decodeSegment(issuerJwt.split('.')[1], 'the issuer-signed JWT payload');
      // A vc+sd-jwt typ is rejected (catalogue decision 6).
      if (header.typ !== 'dc+sd-jwt') fail(`typ is ${String(header.typ)}, expected dc+sd-jwt`);
      if (!Array.isArray(header.x5c) || header.x5c.length === 0 || header.x5c.some((c) => typeof c !== 'string')) fail('x5c is missing');
      x5c = header.x5c as string[];
      // SD-JWT VC section 2.2.2.1, 2.2.2.3: `vct` is REQUIRED and a string; an array with the requested type is not that type.
      if (typeof payload.vct !== 'string') fail(payload.vct === undefined ? 'the issuer-signed JWT has no vct' : `vct ${JSON.stringify(payload.vct)} is not a string`);
      // SD-JWT VC section 2.2.2.2 (draft 28): "a Holder or Verifier treats an SD-JWT VC as being of a given type, if that
      // type is the vct value or one of the values of the aka_vcts array". An `aka_vcts` that is not the "non-empty array
      // of case-sensitive strings" of that section names no further type.
      const akaVcts = Array.isArray(payload.aka_vcts) && payload.aka_vcts.every((type) => typeof type === 'string') ? (payload.aka_vcts as string[]) : [];
      if (![payload.vct as string, ...akaVcts].some((type) => options.expectedVct.includes(type))) {
        fail(`vct ${String(payload.vct)} was not requested${akaVcts.length ? `, and neither was a type of aka_vcts (${akaVcts.join(', ')})` : ''}`);
      }
      // A missing KB-JWT is a failure of key-binding, not of the format (RFC 9901 section 7.3).
      kbJwt = parts[parts.length - 1] ?? '';
      if (kbJwt) {
        kbHeader = decodeSegment(kbJwt.split('.')[0], 'the KB-JWT header');
        kbPayload = decodeSegment(kbJwt.split('.')[1], 'the KB-JWT payload');
      }
    });

    await recorder.run('issuer-trust', ['format'], async () => {
      const match = await options.trust.match(options.trustRule, x5c, now);
      if (!match.ok) fail(match.reason);
      if (match.ok) {
        issuer = { name: match.entity.name, statusAnchors: options.trustRule.statusAnchors(match.entity, match.service) };
        trustListStale = match.stale;
        if (options.requireIssuerInCertificate) checkIssuerInCertificate(match.leaf, payload.iss);
        // Recorded, not failed (catalogue section 8.6): HAIP 1.0 section 6.1.1 forbids the anchor in the chain to its builder only.
        const carried = match.anchorInChain ? '; the chain carries a copy of the trust anchor, which was left out of the path (recorded)' : '';
        return `${match.entity.name} under ${match.anchor.subject.commonName} (${match.list.id}${match.stale ? ', stale within the grace period' : ''})${carried}`;
      }
    });

    await recorder.run('trusted-authorities', ['format'], () => {
      if (!options.trustedAuthorities?.length) return 'the query has no trusted_authorities';
      const certificates = x5c.map((c) => parseCertificate(c));
      for (const authority of options.trustedAuthorities) {
        if (authority.type !== 'aki') fail(`trusted_authorities type ${authority.type} is not supported`);
        const matching = certificates.find(
          (c) => c.authorityKeyIdentifier && authority.values.includes(Buffer.from(c.authorityKeyIdentifier, 'hex').toString('base64url')),
        );
        if (matching) return `${matching.subject.commonName} has an authority key identifier the query names`;
      }
      fail('no certificate in x5c has an authority key identifier that trusted_authorities names');
    });

    // The algorithm and the key are those of the ECCG agreed cryptographic mechanisms that the profile uses: ES256 with
    // a P-256 key (OIA_03, HAIP section 7).
    await recorder.run('issuer-signature', ['format'], async () => {
      // RFC 7515 section 4.1.11: the validator understands no extension, so a JWS that marks one critical is invalid.
      if (header.crit !== undefined) fail(`the issuer-signed JWT header marks ${JSON.stringify(header.crit)} critical, which the validator does not understand`);
      const key = describeKey(x5c[0]);
      if (key !== 'P-256') fail(`the signing certificate holds a key ${key}, not on P-256`);
      if (header.alg !== 'ES256') fail(`alg ${String(header.alg)} is not supported`);
      // The key is that of the first certificate in `x5c` (HAIP 1.0 section 6.1.1, SD-JWT VC section 2.5): a `jwk`,
      // `jku`, `x5u` or `kid` header parameter is not a source of the key, and none is dereferenced.
      const jwk = leafJwk(x5c) as JsonWebKey;
      const [h, p, s] = issuerJwt.split('.');
      const signatureProblem = signatureDefect(s, 'the issuer-signed JWT');
      if (signatureProblem) fail(signatureProblem);
      if (!(await verifyEs256(jwk as JsonWebKey, `${h}.${p}`, base64url.decode(s ?? '')))) fail('the issuer signature does not verify');
    });

    await recorder.run('disclosures', ['format'], () => {
      const { claims: disclosed, count } = processDisclosures(payload, presentation.split('~').slice(1, -1), {
        hashAlgorithms: options.sdHashAlgorithms ?? Object.keys(SD_HASH_ALGORITHMS),
      });
      claims = disclosed;
      return `${count} disclosures`;
    });

    await recorder.run('validity', ['format'], () => {
      // RFC 7519 sections 4.1.4 to 4.1.6: the value of `exp`, `nbf` and `iat` "MUST be a number containing a NumericDate
      // value". A claim of another type is not skipped: a string `exp` would otherwise never expire.
      for (const claim of ['exp', 'nbf', 'iat']) {
        const value = payload[claim];
        if (value !== undefined && (typeof value !== 'number' || !Number.isFinite(value))) fail(`${claim} ${JSON.stringify(value)} is not a NumericDate`);
      }
      if (typeof payload.exp === 'number' && nowSeconds > payload.exp + skew) fail(`expired: exp ${payload.exp}, now ${nowSeconds}, T_skew ${skew}`);
      if (typeof payload.nbf === 'number' && nowSeconds < payload.nbf - skew) fail(`not yet valid: nbf ${payload.nbf}, now ${nowSeconds}, T_skew ${skew}`);
      // A credential iat in the future is recorded only (catalogue decision 5).
      // RP_WS_SM_Validity_020: the administrative expiry date of a PID, under the policy of ICS RP.P.12.
      const expiry = claims?.date_of_expiry;
      if (options.rejectPastExpiryDate && typeof expiry === 'string' && expiry < now.toISOString().slice(0, 10)) fail(`the administrative expiry date ${expiry} has passed`);
      if (typeof payload.iat === 'number' && payload.iat > nowSeconds + skew) return `iat ${payload.iat} lies in the future (informative)`;
      // SD-JWT VC section 2.2.2.3 makes `exp` optional, and no clause requires a Relying Party to refuse a credential
      // without it, so its absence is recorded and not failed. A PID without `exp` and without a status reference
      // fails `status-reference` (validity period unbounded).
      if (payload.exp === undefined) return 'no exp: the credential does not expire by itself (recorded)';
    });

    // Device binding and session binding (RFC 9901 section 7.3, OpenID4VP section 14.1.2): the KB-JWT is present,
    // typed, signed with ES256 by the key in cnf.jwk, over this presentation, for this request.
    await recorder.run('key-binding', ['format'], async () => {
      if (!kbJwt) fail('the presentation has no KB-JWT');
      // RFC 7515 section 4 and RFC 7519 section 4: a member name occurs at most once.
      for (const [index, part] of [[0, 'header'], [1, 'payload']] as const) {
        const duplicate = duplicateMember(Buffer.from(kbJwt.split('.')[index] ?? '', 'base64url').toString('utf8'));
        if (duplicate !== undefined) fail(`the KB-JWT ${part} carries the member ${duplicate} twice`);
      }
      // RFC 7515 section 7.1: three segments.
      const kbDefect = jwsDefect(kbJwt, 'the KB-JWT');
      if (kbDefect) fail(kbDefect);
      if (kbHeader.typ !== 'kb+jwt') fail(`KB-JWT typ is ${String(kbHeader.typ)}`);
      // RFC 7515 section 4.1.11, as for the issuer-signed JWT.
      if (kbHeader.crit !== undefined) fail(`the KB-JWT header marks ${JSON.stringify(kbHeader.crit)} critical, which the validator does not understand`);
      if (kbHeader.alg !== 'ES256') fail(`KB-JWT alg ${String(kbHeader.alg)} is not supported`);
      const jwk = (payload.cnf as { jwk?: JsonWebKey } | undefined)?.jwk;
      if (!jwk) fail('the credential has no cnf.jwk, so it is bound to no key');
      if (jwk?.kty !== 'EC' || jwk.crv !== 'P-256') fail(`cnf.jwk is not a P-256 key (${String(jwk?.crv)})`);
      // RFC 7800 section 3.2: `cnf.jwk` represents the public key; a private key member has no place in a credential.
      if ((jwk as JsonWebKey).d !== undefined) fail('cnf.jwk carries the private key member d');
      const [h, p, s] = kbJwt.split('.');
      const signatureProblem = signatureDefect(s, 'the KB-JWT');
      if (signatureProblem) fail(signatureProblem);
      // The key is `cnf.jwk` alone (RFC 9901 section 4.3.2, SD-JWT VC section 2.4): a `jwk`, `jku`, `x5u` or `kid` in
      // the header of the KB-JWT, or an `x5u` or `jku` in `cnf`, is not a source of the key, and none is dereferenced.
      const { kty, crv, x, y } = jwk as JsonWebKey;
      let verified: boolean;
      try {
        verified = await verifyEs256({ kty, crv, x, y }, `${h}.${p}`, base64url.decode(s ?? ''));
      } catch {
        return fail('cnf.jwk is not a valid public key on P-256');
      }
      if (!verified) fail('the KB-JWT signature does not verify with cnf.jwk');
      // RFC 9901 section 4.3.1: `sd_hash` uses the hash algorithm of `_sd_alg`. An `_sd_alg` the validator does not
      // accept fails `disclosures`; `sd_hash` is still compared under the hash it names (SHA-1, MD5), so that such a
      // credential fails that one check. A name without an algorithm leaves SHA-256.
      const sdHashAlgorithm = { ...REFUSED_SD_HASH_ALGORITHMS, ...SD_HASH_ALGORITHMS }[String(payload._sd_alg ?? 'sha-256')] ?? 'sha256';
      const sdHash = base64url.encode(createHash(sdHashAlgorithm).update(presentation.slice(0, presentation.length - kbJwt.length)).digest());
      if (kbPayload.sd_hash !== sdHash) fail('KB-JWT sd_hash does not match the presentation');
      if (kbPayload.aud !== options.audience) fail(`KB-JWT aud ${String(kbPayload.aud)} is not ${options.audience}`);
      if (kbPayload.nonce !== options.nonce) fail('KB-JWT nonce does not match the request');
      // The transaction the holder authorised with this presentation is the one of the request (OpenID4VP 1.0 section
      // 8.4, Appendix B.3.3.1).
      const transactionDefect = options.transactionData?.length ? transactionDataDefect(kbPayload, options.transactionData) : undefined;
      if (transactionDefect) fail(transactionDefect);
    });

    await recorder.run('kb-freshness', ['format', 'key-binding'], () => {
      if (kbPayload.iat === undefined) fail('KB-JWT has no iat');
      // RFC 9901 section 4.3: `iat` uses "the syntax defined in [RFC7519]", a NumericDate.
      if (typeof kbPayload.iat !== 'number') fail(`KB-JWT iat ${JSON.stringify(kbPayload.iat)} is not a NumericDate`);
      // RFC 7519 section 4.1.4: an `exp` is a NumericDate, a JSON number.
      if (kbPayload.exp !== undefined && typeof kbPayload.exp !== 'number') fail(`KB-JWT exp ${JSON.stringify(kbPayload.exp)} is not a NumericDate`);
      // RFC 9901 section 7.3 step 5h: a KB-JWT is "a valid JWT in all other respects, per [RFC7519]", so an `nbf` is a
      // NumericDate too (RFC 7519 section 4.1.5), and an `exp` that has passed or an `nbf` that has not come refuse it.
      if (kbPayload.nbf !== undefined && typeof kbPayload.nbf !== 'number') fail(`KB-JWT nbf ${JSON.stringify(kbPayload.nbf)} is not a NumericDate`);
      if (typeof kbPayload.exp === 'number' && nowSeconds > kbPayload.exp + skew) fail(`KB-JWT exp ${kbPayload.exp} has passed (now ${nowSeconds}, T_skew ${skew})`);
      if (typeof kbPayload.nbf === 'number' && nowSeconds < kbPayload.nbf - skew) fail(`KB-JWT nbf ${kbPayload.nbf} has not come (now ${nowSeconds}, T_skew ${skew})`);
      const iat = kbPayload.iat as number;
      if (nowSeconds - iat > options.kbMaxAgeSeconds + skew) fail(`KB-JWT iat ${iat} is older than T_kb ${options.kbMaxAgeSeconds} s`);
      if (iat > nowSeconds + skew) fail(`KB-JWT iat ${iat} lies in the future`);
    });

    await recorder.run('status-reference', ['format'], () => {
      const status = payload.status as { status_list?: Record<string, unknown> } | undefined;
      if (status === undefined) {
        const start = typeof payload.nbf === 'number' ? payload.nbf : payload.iat;
        const period = typeof payload.exp === 'number' && typeof start === 'number' ? payload.exp - start : Number.POSITIVE_INFINITY;
        if (!options.requireStatus) return 'no status reference (accepted by policy)';
        if (period <= DAY) return `no status reference; validity period ${period} s is at most 24 hours`;
        fail(`no status reference, and the validity period (${Number.isFinite(period) ? `${period} s` : 'unbounded'}) exceeds 24 hours`);
      }
      const list = status?.status_list;
      if (!list || typeof list !== 'object') fail('status has no status_list');
      if (!Number.isInteger(list?.idx) || (list?.idx as number) < 0) fail(`idx ${JSON.stringify(list?.idx)} is not a non-negative integer`);
      if (!isUri(list?.uri)) fail(`uri ${JSON.stringify(list?.uri)} is not a URI`);
      reference = { idx: list?.idx as number, uri: list?.uri as string };
    });

    // The disclosed claims satisfy the query, and a PID's attributes have the types of the PID rulebook.
    await recorder.run('claims', ['format', 'disclosures'], () => {
      if (!options.requestedClaims) return new NotApplicable('no credential query given');
      return checkClaims(claims ?? {}, options.requestedClaims, payload.vct === PID_VCT ? { encoding: 'sd-jwt-vc' } : undefined, options.claimSets);
    });

    // Status list procedures (Token Status List section 8). In first-failure mode they run only for a valid credential.
    await evaluateStatusList(recorder, {
      format: 'jwt',
      reference,
      issuer,
      fetchStatusList: options.fetchStatusList,
      maxStatusListBytes: options.maxStatusListBytes,
      validStatuses: options.validStatuses,
      skewSeconds: skew,
      now,
      // Recorded before the request, so a failure that ends validation in first-failure mode still counts the fetch.
      onFetched: () => {
        statusListFetched = true;
      },
      freshness: options.statusListFreshness,
    });
  });
  return { ...result, claims: result.failures.includes('disclosures') ? undefined : claims, issuer: issuer?.name, statusListFetched, trustListStale };
}
