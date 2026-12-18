// The reference validator on the issuer side (`OBS-CRED`, issuer harness design sections 4 and 6.3): every credential a
// Provider under test issues runs through the credential checks a Relying Party performs, with the suite's trust
// configuration, except that there is no presentation. `key-binding` and `kb-freshness` check a KB-JWT, which an issued
// credential does not carry; `holder-binding` takes their place: the credential is bound (`cnf.jwk`) to a key the
// Conformance Wallet proved possession of and that the Wallet Unit's key attestation attests. `trusted-authorities`
// checks a query, of which there is none.
import { createHash } from 'node:crypto';
import { type AttestationSubject, type CheckId, type CheckResult, type PidSubject, STATUS_LIST_CHECKS } from '@eudi-pcaf/core';
// Issue 27: the rulebook of `default_credential_A` and the device binding of an attestation.
import { checkAttestationAttributes, checkAttestationDisclosure, checkAttestationType, checkAttestationValues, checkQualifiedService, checkRevocationMethod } from './attestation-rulebook';
import { base64url, type CborMap, decodeCbor, verifyEs256 } from '@eudi-pcaf/forge';
import { CheckRecorder, NotApplicable, type ValidationMode, type ValidationResult } from './checks';
import { describeKey, processDisclosures } from './disclosures';
// Issuer catalogue section 8.7: the output checks added after the coverage audit, and the Type Metadata a Provider publishes.
import { checkIssuerIdentifier, checkPidMdocPicture, checkPidSdJwtPicture, checkValiditySigner } from './issued-output';
import { verifyEcdsaJws } from './jws-verify';
import {
  checkTypeMetadataClaims,
  checkTypeMetadataDocument,
  checkTypeMetadataExtends,
  checkTypeMetadataRendering,
  type FetchedDocument,
  matchesIntegrity,
  resolveTypeMetadata,
  TYPE_METADATA_CHECKS,
  type TypeMetadataChain,
} from './type-metadata';
import {
  asMap,
  checkDocumentSignerTrust,
  checkMdocValidity,
  checkValueDigests,
  deviceKeyOfMso,
  type IssuerSignedElement,
  readIssuerSigned,
  readMsoStatus,
  validityOf,
  verifyIssuerAuth,
} from './mdoc';
import {
  checkPidDocType,
  checkPidFormats,
  checkPidMdocAttributes,
  checkPidMdocDates,
  checkPidMdocPortraitOptOut,
  checkPidMdocValues,
  checkPidSdJwtAttributes,
  checkPidSdJwtDates,
  checkPidSdJwtExtension,
  checkPidSdJwtPortraitOptOut,
  checkPidSdJwtValues,
  checkPidUnique,
  checkPidVct,
  pidMdocClaims,
} from './pid-rulebook';
import { attempt, decodeSegment, evaluateStatusList, type FetchedStatusList, fail, isUri, leafJwk } from './status-list';
import type { MatchedIssuer, TrustRule, TrustStore } from './trust';

/** The checks of an issued SD-JWT VC, in the order the reference validator runs them. */
export const ISSUED_CREDENTIAL_CHECKS = ['format', 'issuer-trust', 'issuer-signature', 'disclosures', 'validity', 'holder-binding', 'status-reference'] as const satisfies CheckId[];

/** Every check of an issued SD-JWT VC and its Status List Token. */
export const ISSUED_SD_JWT_VC_CHECKS: CheckId[] = [...ISSUED_CREDENTIAL_CHECKS, ...STATUS_LIST_CHECKS];

export interface IssuedSdJwtVcValidation extends ValidationResult {
  /** Issuer-signed claims with the disclosed values, when the disclosures check passed. */
  claims?: Record<string, unknown>;
  /** The trusted entity the issuer matched. */
  issuer?: string;
  statusListFetched: boolean;
}

export interface IssuedSdJwtVcValidationOptions {
  trust: TrustStore;
  /** The root of trust of the Provider's category (`TRUST_RULES`), for a PID Provider `PP-T` on `TL-PID`. */
  trustRule: TrustRule;
  /**
   * The entity the Provider was enrolled as (`PP-T`, `QP-T`, `PB-T`, `EP-T`): a chain to another entity of the same list
   * fails `issuer-trust`, since the Provider under test signs with its enrolled keys only.
   */
  issuerEntity?: string;
  /** The `vct` of the credential configuration the Conformance Wallet requested. */
  expectedVct: string[];
  /** The public keys of the proofs the Conformance Wallet sent in the credential request. */
  proofKeys: JsonWebKey[];
  /** The key attestations the proofs carried; their `attested_keys` must contain the bound key. */
  keyAttestations: string[];
  /** Clock tolerance of the validator, seconds. */
  skewSeconds: number;
  /** A PID needs a status reference unless its validity period is at most 24 hours (VCR_01, VCR_01b). */
  requireStatus: boolean;
  /** Maximum decompressed size of a status list, bytes. */
  maxStatusListBytes: number;
  /**
   * Issue 27: the configuration is device-bound (default). For a configuration without cryptographic binding (ICS-04
   * `P-NDB`), `holder-binding` passes when the credential is bound to no key and fails when it is.
   */
  deviceBound?: boolean;
  fetchStatusList: (uri: string) => Promise<FetchedStatusList>;
  /** Default `all`: every check whose prerequisites passed is evaluated, so the report shows each of them. */
  mode?: ValidationMode;
  now?: Date;
  /** The checks of `ISSUER_OUTPUT_CHECKS` to run after the credential and status list checks, with what they compare. */
  output?: IssuedOutputOptions;
}

/**
 * What the output checks of a test case compare the issued credential with (issuer catalogue sections 5.1.3 and 5.1.4).
 * Only the checks in `checks` run; the credential checks and status list checks always do.
 */
export interface IssuedOutputOptions {
  checks: CheckId[];
  /** `pid-values`: the test subject's data the adapter seeded. */
  subject?: PidSubject;
  /** Issue 27, `attestation-values`: the test subject's `default_credential_A` data the adapter seeded. */
  attestationSubject?: AttestationSubject;
  /** `validity-declared`: the validity period the ICS declares for the configuration, seconds. */
  declaredValiditySeconds?: number;
  /** `validity-declared`: the tolerance, the timestamp precision the ICS declares (ICS-16), seconds. */
  precisionSeconds?: number;
  /** `type-metadata`: fetches the Type Metadata of an https `vct`, and for the `type-metadata-*` checks what it references. */
  fetchTypeMetadata?: (url: string) => Promise<FetchedDocument>;
  /**
   * `type-metadata` and the `type-metadata-*` checks: the URL the ICS declares for the Type Metadata of the
   * configuration's type (`ICS-02.type_metadata.<format>`), for a `vct` that is no https URL (SD-JWT VC section 5.3.3).
   */
  typeMetadataUrl?: string;
  /** `pid-extension`: the claims a published rulebook documents for a domestic `vct`. */
  documentedClaims?: string[];
}

const DAY = 24 * 60 * 60;
const wants = (output: IssuedOutputOptions | undefined, check: CheckId) => Boolean(output?.checks.includes(check));

/** Two public JWKs name the same EC key. */
export const sameEcKey = (a: JsonWebKey | undefined, b: JsonWebKey | undefined) =>
  Boolean(a && b && a.kty === 'EC' && b.kty === 'EC' && a.crv === b.crv && a.x === b.x && a.y === b.y);

/**
 * `holder-binding`: the credential's `cnf.jwk` is a P-256 key, equal to the key of one of the proofs the Conformance
 * Wallet sent, and listed in the `attested_keys` of one of the key attestations those proofs carried. Returns the
 * detail on success, throws (`fail`) otherwise. The KAs are only decoded here; their signature and trust are the
 * request checks of the issuer side, not checks of what the Provider issued.
 */
export function checkHolderBinding(payload: Record<string, unknown>, proofKeys: JsonWebKey[], keyAttestations: string[]): string {
  const jwk = (payload.cnf as { jwk?: JsonWebKey } | undefined)?.jwk;
  if (!jwk) return fail('the credential has no cnf.jwk, so it is bound to no key');
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256') fail(`cnf.jwk is not a P-256 key (${String(jwk.kty)} ${String(jwk.crv)})`);
  const proof = proofKeys.findIndex((key) => sameEcKey(key, jwk));
  if (proof < 0) fail(`cnf.jwk is none of the ${proofKeys.length} proof key(s) of the credential request`);
  for (const [index, ka] of keyAttestations.entries()) {
    const attested = decodeSegment(ka.split('.')[1], 'the key attestation payload').attested_keys;
    if (Array.isArray(attested) && attested.some((key) => sameEcKey(key as JsonWebKey, jwk))) {
      return `cnf.jwk is the key of proof ${proof + 1} and attested_keys entry of key attestation ${index + 1}`;
    }
  }
  return fail('cnf.jwk is a proof key, but no key attestation of the request lists it in attested_keys');
}

/**
 * The reference validator for an SD-JWT VC as a Provider issued it (SD-JWT VC, RFC 9901, Token Status List): the same
 * checks and order as `validateSdJwtVcPresentation`, with `holder-binding` instead of `key-binding` and `kb-freshness`.
 * Trust follows `trustRule`: for a PID Provider the issuer's chain ends in the PID/Issuance anchor of `PP-T` on
 * `TL-PID`, the Status List Token's chain in the PID/Revocation anchor of the same entity.
 */
export async function validateIssuedSdJwtVc(credential: string, options: IssuedSdJwtVcValidationOptions): Promise<IssuedSdJwtVcValidation> {
  const recorder = new CheckRecorder(options.mode ?? 'all');
  const now = options.now ?? new Date();
  const nowSeconds = Math.floor(now.getTime() / 1000);
  const skew = options.skewSeconds;
  const parts = credential.split('~');
  const issuerJwt = parts[0] ?? '';

  let header: Record<string, unknown> = {};
  let payload: Record<string, unknown> = {};
  let x5c: string[] = [];
  let issuer: MatchedIssuer | undefined;
  let claims: Record<string, unknown> | undefined;
  let reference: { idx: number; uri: string } | undefined;
  let statusListFetched = false;
  let matched: { service: { type: string; status?: string }; list: string } | undefined;

  const result = await recorder.collect(async () => {
    await recorder.run('format', [], () => {
      if (parts.length < 2) fail('not an SD-JWT: no ~ separator');
      // An issued SD-JWT ends with `~`: no KB-JWT (RFC 9901 section 4).
      if (parts[parts.length - 1] !== '') fail('the issued SD-JWT carries a KB-JWT or does not end with ~');
      header = decodeSegment(issuerJwt.split('.')[0], 'the issuer-signed JWT header');
      payload = decodeSegment(issuerJwt.split('.')[1], 'the issuer-signed JWT payload');
      if (header.typ !== 'dc+sd-jwt') fail(`typ is ${String(header.typ)}, expected dc+sd-jwt`);
      if (!Array.isArray(header.x5c) || header.x5c.length === 0 || header.x5c.some((c) => typeof c !== 'string')) fail('x5c is missing');
      x5c = header.x5c as string[];
      // SD-JWT VC section 2.2.2.1: "Its value MUST be a case-sensitive string". Not compared as text: an array of one
      // element reads like its element.
      if (typeof payload.vct !== 'string') fail(`vct ${JSON.stringify(payload.vct)} is not a JSON string`);
      // SD-JWT VC section 2.2.2.2 (draft 28): the value of `aka_vcts` "MUST be a non-empty array of case-sensitive
      // strings", and "The array MUST NOT contain the value of the vct claim of the SD-JWT VC".
      if (payload.aka_vcts !== undefined) {
        const aka = payload.aka_vcts;
        if (!Array.isArray(aka) || aka.length === 0 || !aka.every((type) => typeof type === 'string')) fail(`aka_vcts ${JSON.stringify(aka)} is not a non-empty array of strings`);
        if ((aka as string[]).includes(payload.vct as string)) fail(`aka_vcts contains the value of vct, ${String(payload.vct)}`);
      }
      if (!options.expectedVct.includes(payload.vct as string)) fail(`vct ${String(payload.vct)} is not the requested ${options.expectedVct.join(', ')}`);
    });

    await recorder.run('issuer-trust', ['format'], async () => {
      const match = await options.trust.match(options.trustRule, x5c, now);
      if (!match.ok) fail(match.reason);
      if (match.ok && options.issuerEntity && match.entity.name !== options.issuerEntity) {
        fail(`the chain ends in an anchor of ${match.entity.name} (${match.list.id}), not of the enrolled ${options.issuerEntity}`);
      }
      if (match.ok) {
        issuer = { name: match.entity.name, statusAnchors: options.trustRule.statusAnchors(match.entity, match.service) };
        matched = { service: match.service, list: match.list.id };
        return `${match.entity.name} under ${match.anchor.subject.commonName} (${match.list.id})`;
      }
    });

    await recorder.run('issuer-signature', ['format'], async () => {
      const key = describeKey(x5c[0]);
      const [h, p, s] = issuerJwt.split('.');
      // The ECCG agreed ECDSA algorithms (`signer-algorithm` of `SM_IssuerIntegrity_001`): ES256 on P-256, ES384 on P-384
      // and ES512 on P-521, each with the curve and hash RFC 7518 section 3.4 gives it.
      if (header.alg === 'ES384' || header.alg === 'ES512') {
        const reason = verifyEcdsaJws(header.alg, x5c[0], `${h}.${p}`, attempt(() => base64url.decode(s ?? ''), 'the signature is not base64url'));
        if (reason) fail(reason === 'the signature does not verify' ? 'the issuer signature does not verify' : reason);
        return `${header.alg} with the key ${key} of the signing certificate`;
      }
      if (key !== 'P-256') fail(`the signing certificate holds a key ${key}, not on P-256`);
      if (header.alg !== 'ES256') fail(`alg ${String(header.alg)} is not supported`);
      if (!(await verifyEs256(leafJwk(x5c) as JsonWebKey, `${h}.${p}`, base64url.decode(s ?? '')))) fail('the issuer signature does not verify');
    });

    await recorder.run('disclosures', ['format'], () => {
      const { claims: disclosed, count } = processDisclosures(payload, parts.slice(1, -1));
      claims = disclosed;
      return `${count} disclosures`;
    });

    // `iat` MAY be in a Disclosure (SD-JWT VC section 2.2.2.3; `exp` and `nbf` must not): the time claims of the
    // credential are those of the issuer-signed payload, with `iat` from its Disclosure where the payload has none.
    const times = (): Record<string, unknown> => (payload.iat === undefined && claims?.iat !== undefined ? { ...payload, iat: claims.iat } : payload);

    await recorder.run('validity', ['format'], () => {
      if (typeof payload.exp === 'number' && nowSeconds > payload.exp + skew) fail(`expired: exp ${payload.exp}, now ${nowSeconds}, skew ${skew}`);
      if (typeof payload.nbf === 'number' && nowSeconds < payload.nbf - skew) fail(`not yet valid: nbf ${payload.nbf}, now ${nowSeconds}, skew ${skew}`);
      const iat = times().iat;
      if (typeof iat === 'number' && iat > nowSeconds + skew) return `iat ${iat} lies in the future (informative)`;
    });

    await recorder.run('holder-binding', ['format'], () => (options.deviceBound === false ? checkNotBound(payload.cnf !== undefined, 'cnf') : checkHolderBinding(payload, options.proofKeys, options.keyAttestations)));

    await recorder.run('status-reference', ['format'], () => {
      const status = payload.status as { status_list?: Record<string, unknown> } | undefined;
      if (status === undefined) {
        const start = typeof payload.nbf === 'number' ? payload.nbf : times().iat;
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

    await evaluateStatusList(recorder, {
      format: 'jwt',
      reference,
      issuer,
      fetchStatusList: options.fetchStatusList,
      maxStatusListBytes: options.maxStatusListBytes,
      skewSeconds: skew,
      now,
      onFetched: () => {
        statusListFetched = true;
      },
    });

    const output = options.output;
    if (wants(output, 'validity-period')) await recorder.run('validity-period', ['format'], () => checkSdJwtValidityPeriod(times(), nowSeconds, skew));
    if (wants(output, 'validity-declared')) await recorder.run('validity-declared', ['format'], () => checkDeclaredValidity(sdJwtPeriod(times()), output as IssuedOutputOptions));
    // The `type-metadata-*` checks read the documents `type-metadata` proved retrievable and well-formed, so it runs with them.
    const published = TYPE_METADATA_CHECKS.filter((check) => wants(output, check));
    if (wants(output, 'type-metadata') || published.length) await recorder.run('type-metadata', ['format'], () => checkTypeMetadata(payload, output?.fetchTypeMetadata, output?.typeMetadataUrl));
    if (published.length) {
      let resolved: ReturnType<typeof resolveTypeMetadata> | undefined;
      const chain = () => (resolved ??= resolveTypeMetadata(payload, { ...(output?.fetchTypeMetadata ? { fetch: output.fetchTypeMetadata } : {}), ...(output?.typeMetadataUrl ? { declaredUrl: output.typeMetadataUrl } : {}) }));
      const withChain = async (use: (chain: TypeMetadataChain) => Promise<string | NotApplicable> | string | NotApplicable) => {
        const documents = await chain();
        return documents instanceof NotApplicable ? documents : use(documents);
      };
      if (wants(output, 'type-metadata-document')) await recorder.run('type-metadata-document', ['type-metadata'], () => withChain(checkTypeMetadataDocument));
      if (wants(output, 'type-metadata-extends')) await recorder.run('type-metadata-extends', ['type-metadata'], () => withChain(checkTypeMetadataExtends));
      if (wants(output, 'type-metadata-claims')) {
        await recorder.run('type-metadata-claims', ['type-metadata', 'disclosures'], () => withChain((documents) => checkTypeMetadataClaims(documents, payload, parts.slice(1, -1))));
      }
      if (wants(output, 'type-metadata-rendering')) await recorder.run('type-metadata-rendering', ['type-metadata'], () => withChain((documents) => checkTypeMetadataRendering(documents, output?.fetchTypeMetadata)));
    }
    if (wants(output, 'validity-signer')) {
      await recorder.run('validity-signer', ['format'], () => {
        const { iat, nbf, exp } = times() as { iat?: unknown; nbf?: unknown; exp?: unknown };
        const issued = typeof iat === 'number' ? iat : typeof nbf === 'number' ? nbf : undefined;
        return checkValiditySigner(x5c[0], issued, typeof exp === 'number' ? exp : undefined, { issued: typeof iat === 'number' ? 'iat' : 'nbf', until: 'exp' });
      });
    }
    if (wants(output, 'issuer-identifier')) await recorder.run('issuer-identifier', ['format'], () => checkIssuerIdentifier(payload, x5c[0]));
    if (wants(output, 'pid-type')) await recorder.run('pid-type', ['format'], () => checkPidVct(payload));
    const disclosed = () => claims as Record<string, unknown>;
    if (wants(output, 'pid-attributes')) await recorder.run('pid-attributes', ['disclosures'], () => checkPidSdJwtAttributes(disclosed()));
    if (wants(output, 'pid-values')) await recorder.run('pid-values', ['disclosures'], () => checkPidSdJwtValues(disclosed(), requireSubject(output)));
    if (wants(output, 'pid-dates')) await recorder.run('pid-dates', ['disclosures'], () => checkPidSdJwtDates(disclosed(), skew));
    if (wants(output, 'pid-extension')) await recorder.run('pid-extension', ['disclosures'], () => checkPidSdJwtExtension(disclosed(), output?.documentedClaims));
    if (wants(output, 'pid-portrait')) await recorder.run('pid-portrait', ['disclosures'], () => checkPidSdJwtPortraitOptOut(disclosed()));
    if (wants(output, 'pid-picture')) await recorder.run('pid-picture', ['disclosures'], () => checkPidSdJwtPicture(disclosed()));
    // Issue 27: the rulebook of `default_credential_A`, the revocation method and the qualified service.
    if (wants(output, 'attestation-type')) await recorder.run('attestation-type', ['format'], () => checkAttestationType('dc+sd-jwt', payload.vct));
    if (wants(output, 'attestation-attributes')) await recorder.run('attestation-attributes', ['disclosures'], () => checkAttestationAttributes(disclosed(), now));
    if (wants(output, 'attestation-values')) await recorder.run('attestation-values', ['disclosures'], () => checkAttestationValues(disclosed(), requireAttestationSubject(output)));
    if (wants(output, 'attestation-disclosure')) await recorder.run('attestation-disclosure', ['disclosures'], () => checkAttestationDisclosure(payload, parts.slice(1, -1)));
    if (wants(output, 'revocation-method')) {
      await recorder.run('revocation-method', ['format'], () => {
        const start = typeof payload.nbf === 'number' ? payload.nbf : times().iat;
        const period = typeof payload.exp === 'number' && typeof start === 'number' ? payload.exp - start : undefined;
        return checkRevocationMethod(isObject(payload.status) && isObject((payload.status as Record<string, unknown>).status_list), period);
      });
    }
    if (wants(output, 'qualified-service')) await recorder.run('qualified-service', ['issuer-trust'], () => checkQualifiedService(matched?.service, matched?.list));
  });
  return { ...result, claims: result.failures.includes('disclosures') ? undefined : claims, issuer: issuer?.name, statusListFetched };
}

const requireSubject = (output: IssuedOutputOptions | undefined): PidSubject => output?.subject ?? fail('the test case names no subject to compare with');
const requireAttestationSubject = (output: IssuedOutputOptions | undefined): AttestationSubject => output?.attestationSubject ?? fail('the test case names no subject to compare with');
const isObject = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);

/** Issue 27: `holder-binding` of a configuration that is not device-bound (ICS-04 `P-NDB`): the credential names no key. */
function checkNotBound(bound: boolean, where: string): string {
  if (bound) fail(`the configuration is not device-bound, but the credential carries ${where}`);
  return `not device-bound: no ${where}, as the configuration declares no cryptographic binding`;
}

/** The validity period of an SD-JWT VC, `exp` minus `nbf` (or `iat`), seconds. */
const sdJwtPeriod = (payload: Record<string, unknown>) => {
  const start = typeof payload.nbf === 'number' ? payload.nbf : payload.iat;
  if (typeof start !== 'number' || typeof payload.exp !== 'number') return fail('the credential has no exp, or neither nbf nor iat');
  return payload.exp - start;
};

/**
 * `validity-period` of an SD-JWT VC (SD-JWT VC section 2.2.2, `SM_Validity_001`): `iat` and `exp` present as NumericDate,
 * `nbf` optional, the period not empty, and the credential valid at the time of issuance within `T_skew`. `payload` is
 * the issuer-signed payload, with `iat` from its Disclosure where the Provider made it selectively disclosable.
 */
export function checkSdJwtValidityPeriod(payload: Record<string, unknown>, nowSeconds: number, skew: number): string {
  for (const claim of ['iat', 'exp']) if (typeof payload[claim] !== 'number') fail(`${claim} is missing or not a NumericDate`);
  if (payload.nbf !== undefined && typeof payload.nbf !== 'number') fail('nbf is not a NumericDate');
  const [iat, exp] = [payload.iat as number, payload.exp as number];
  const start = typeof payload.nbf === 'number' ? payload.nbf : iat;
  if (exp <= start) fail(`exp ${exp} is not after ${typeof payload.nbf === 'number' ? 'nbf' : 'iat'} ${start}`);
  if (iat > nowSeconds + skew) fail(`iat ${iat} lies in the future at issuance (now ${nowSeconds}, T_skew ${skew} s)`);
  if (start > nowSeconds + skew) fail(`not valid at issuance: nbf ${start}, now ${nowSeconds}, T_skew ${skew} s`);
  if (exp < nowSeconds - skew) fail(`not valid at issuance: exp ${exp}, now ${nowSeconds}, T_skew ${skew} s`);
  return `iat ${iat}${typeof payload.nbf === 'number' ? `, nbf ${payload.nbf}` : ''}, exp ${exp}: ${exp - start} s, valid at issuance`;
}

/** `validity-declared` (`SM_Validity_004`, ISSU_38): the period equals the declared one within the declared precision. */
export function checkDeclaredValidity(periodSeconds: number, output: IssuedOutputOptions): string {
  const declared = output.declaredValiditySeconds;
  if (declared === undefined) return fail('the ICS declares no validity period for the configuration');
  // Issuance time rounded down and expiry rounded up to the precision (ICS-16) widen the period by up to two steps.
  const tolerance = 2 * (output.precisionSeconds ?? 0);
  if (Math.abs(periodSeconds - declared) > tolerance) fail(`the validity period is ${periodSeconds} s, the ICS declares ${declared} s (tolerance ${tolerance} s)`);
  return `${periodSeconds} s, declared ${declared} s (tolerance ${tolerance} s)`;
}

/**
 * The URL the Type Metadata of an https `vct` is retrieved from: the `vct` itself (SD-JWT VC section 5.3.1, draft 28:
 * "If the type is a URL using the HTTPS scheme, Type Metadata might be retrievable from that URL", and "The Type
 * Metadata is retrieved from that URL using an HTTP GET request"). The `/.well-known/vct` path of the first drafts is
 * not part of the specification (its document history, -07: "Remove the requirement to insert a .well-known part for
 * vct URLs").
 */
export function typeMetadataUrl(vct: string): string {
  if (new URL(vct).protocol !== 'https:') fail(`vct ${vct} is not an https URL`);
  return vct;
}

/** A hash expression of an "integrity metadata" string (W3C Subresource Integrity section 3.1), with its options. */
const SRI_HASH = /^(sha256|sha384|sha512)-([A-Za-z0-9+/_-]+={0,2})(?:\?[\x21-\x7E]*)?$/;

/**
 * The hash expressions of a `vct#integrity` value. SD-JWT VC section 5.3 (draft 28): "If the claim vct#integrity is
 * present in the SD-JWT VC, its value MUST be an "integrity metadata" string as defined in Section 6", whatever the
 * `vct` is: one or more `sha256-`, `sha384-` or `sha512-` hash expressions separated by white space (section 6 takes
 * the syntax from Section 3 of W3C Subresource Integrity). A value without any is no hash of the Type Metadata document.
 */
export function integrityMetadata(value: unknown, claim = 'vct#integrity'): { algorithm: string; digest: string }[] {
  if (typeof value !== 'string') return fail(`${claim} is not a string`);
  const entries = value.trim().split(/\s+/).filter(Boolean);
  if (entries.length === 0) fail(`${claim} is empty: no hash expression`);
  return entries.map((entry) => {
    const match = SRI_HASH.exec(entry);
    if (!match) return fail(`${claim} is no integrity metadata string: ${JSON.stringify(entry)} is not sha256-, sha384- or sha512- followed by a base64 value`);
    return { algorithm: match[1], digest: match[2] };
  });
}

/** A base64 or base64url value without padding, for comparing digests whichever alphabet the issuer used. */
const unpadded = (value: string) => value.replace(/=+$/, '').replace(/-/g, '+').replace(/_/g, '/');

/**
 * `type-metadata` (`DM_PidSdJwt_006`, `AP_WS_DM_Rulebook_103`; SD-JWT VC draft 28, sections 5.3, 5.3.1 and 6):
 * `vct#integrity`, when present, is an integrity metadata string, for a URN `vct` too; for an https `vct`, the Type
 * Metadata the URL serves is a JSON object that names the same `vct` (section 5.3: "the vct value in the retrieved
 * document is identical to the reference used to retrieve it") and matches `vct#integrity` (section 6). A URN `vct` has
 * no retrieval the specification defines; the check records that. It also records an https `vct` that does not serve
 * the document: section 5.3.1 says the Type Metadata "might be retrievable from that URL" and sections 5.3.2 to 5.3.4
 * name other ways (a registry, a defined retrieval method, a local cache), so no MUST has the issuer publish it there.
 * What it does serve with HTTP 200 must be right ("A successful response carries a JSON object as defined in Section
 * 5.2 as its content").
 */
export async function checkTypeMetadata(payload: Record<string, unknown>, fetchTypeMetadata?: (url: string) => Promise<FetchedDocument>, declaredUrl?: string): Promise<string> {
  const vct = payload.vct;
  if (typeof vct !== 'string') return fail('vct is not a string');
  const integrity = payload['vct#integrity'] === undefined ? undefined : integrityMetadata(payload['vct#integrity']);
  // Issuer catalogue section 8.7: a type that is no https URL, whose Type Metadata the Provider publishes at the URL its
  // ICS declares (SD-JWT VC section 5.3.3, "Using a Defined Retrieval Method"). The Provider said the document is there,
  // so a URL that does not serve it fails; what it serves names the `vct` and matches `vct#integrity`.
  if (!/^https:\/\//.test(vct) && declaredUrl) {
    if (!fetchTypeMetadata) return fail('the harness cannot fetch Type Metadata');
    const response = await fetchTypeMetadata(declaredUrl).catch((error: unknown) => (error instanceof Error ? error.message : String(error)));
    if (typeof response === 'string' || response.status !== 200) return fail(`the URL ${declaredUrl} the ICS declares for the Type Metadata of ${vct} does not serve it (${typeof response === 'string' ? response : `HTTP ${response.status}`})`);
    const metadata = attempt(() => JSON.parse(Buffer.from(response.body).toString('utf8')) as unknown, `the Type Metadata at ${declaredUrl} is not JSON`);
    if (typeof metadata !== 'object' || metadata === null || Array.isArray(metadata)) return fail(`the Type Metadata at ${declaredUrl} is not a JSON object`);
    if ((metadata as Record<string, unknown>).vct !== vct) fail(`the Type Metadata at ${declaredUrl} names vct ${JSON.stringify((metadata as Record<string, unknown>).vct)}`);
    if (integrity && !matchesIntegrity(integrity, response.body)) fail(`vct#integrity ${String(payload['vct#integrity'])} does not match the Type Metadata at ${declaredUrl}`);
    return `Type Metadata of ${vct} retrieved from the declared URL ${declaredUrl}${integrity ? ', vct#integrity matches' : ''}`;
  }
  if (!/^https:\/\//.test(vct)) {
    return `vct ${vct} is not an https URL, so SD-JWT VC defines no retrieval of its Type Metadata${integrity ? `; vct#integrity is an integrity metadata string (${integrity.map((e) => e.algorithm).join(', ')}) and cannot be matched` : ''} (recorded)`;
  }
  if (!fetchTypeMetadata) return fail('the harness cannot fetch Type Metadata');
  const url = typeMetadataUrl(vct);
  const noted = integrity ? '; vct#integrity is an integrity metadata string and cannot be matched' : '';
  const response = await fetchTypeMetadata(url).catch((error: unknown) => (error instanceof Error ? error.message : String(error)));
  if (typeof response === 'string') return `the Type Metadata is not retrievable from ${url} (${response}), which SD-JWT VC section 5.3.1 does not require${noted} (recorded)`;
  if (response.status !== 200) return `the Type Metadata is not retrievable from ${url} (HTTP ${response.status}), which SD-JWT VC section 5.3.1 does not require${noted} (recorded)`;
  const metadata = attempt(() => JSON.parse(Buffer.from(response.body).toString('utf8')) as unknown, `the Type Metadata at ${url} is not JSON`);
  if (typeof metadata !== 'object' || metadata === null || Array.isArray(metadata)) return fail(`the Type Metadata at ${url} is not a JSON object`);
  if ((metadata as Record<string, unknown>).vct !== vct) fail(`the Type Metadata at ${url} names vct ${JSON.stringify((metadata as Record<string, unknown>).vct)}`);
  if (integrity) {
    // SD-JWT VC section 6 (draft 28): "the Consumer MUST use the hash expressions with the strongest hash algorithm it
    // supports; verification succeeds if the computed digest matches the digest value of any of those hash expressions".
    const strongest = ['sha512', 'sha384', 'sha256'].find((algorithm) => integrity.some((e) => e.algorithm === algorithm));
    const matches = integrity.some(({ algorithm, digest }) => algorithm === strongest && unpadded(createHash(algorithm).update(response.body).digest('base64')) === unpadded(digest));
    if (!matches) fail(`vct#integrity ${String(payload['vct#integrity'])} does not match the Type Metadata at ${url}`);
  }
  return `Type Metadata retrieved from ${url}${integrity ? ', vct#integrity matches' : ''}`;
}

// ---------------------------------------------------------------------------------------------------------------------
// mdoc

/** The checks of an issued mdoc, in the order the reference validator runs them. */
export const ISSUED_MDOC_CHECKS: CheckId[] = [...ISSUED_CREDENTIAL_CHECKS, ...STATUS_LIST_CHECKS];

export interface IssuedMdocValidation extends ValidationResult {
  /** The issuer-signed elements by namespace, as JSON values, when the disclosures check passed. */
  claims?: Record<string, Record<string, unknown>>;
  /** The PID attributes of namespace `eu.europa.ec.eudi.pid.1` under their mdoc identifiers, for `pid-formats`. */
  pidClaims?: Record<string, unknown>;
  issuer?: string;
  statusListFetched: boolean;
}

export interface IssuedMdocValidationOptions extends Omit<IssuedSdJwtVcValidationOptions, 'expectedVct' | 'output'> {
  /** The doctype of the credential configuration the Conformance Wallet requested. */
  expectedDocType: string;
  output?: IssuedOutputOptions;
}

/**
 * The reference validator for an mdoc as a Provider issued it over OpenID4VCI (Appendix A.2.4: base64url of the
 * `IssuerSigned` structure): the checks of an mdoc presentation (ISO/IEC 18013-5 section 9.3.1), from the same helpers,
 * with `holder-binding` (the MSO's `deviceKeyInfo` is a proof key and attested) instead of `key-binding`, since there is no
 * DeviceAuth; then the status list the MSO references, as a Status List Token in CWT format.
 */
export async function validateIssuedMdoc(credential: string, options: IssuedMdocValidationOptions): Promise<IssuedMdocValidation> {
  const recorder = new CheckRecorder(options.mode ?? 'all');
  const now = options.now ?? new Date();
  const skew = options.skewSeconds;
  let parsed: ReturnType<typeof readIssuerSigned> | undefined;
  let issuer: MatchedIssuer | undefined;
  let claims: Record<string, Record<string, unknown>> | undefined;
  let elements: IssuerSignedElement[] = [];
  let reference: { idx: number; uri: string } | undefined;
  let statusListFetched = false;
  let matched: { service: { type: string; status?: string }; list: string } | undefined;
  const mso = () => (parsed as ReturnType<typeof readIssuerSigned>).mso;

  const result = await recorder.collect(async () => {
    await recorder.run('format', [], () => {
      if (!/^[A-Za-z0-9_-]+$/.test(credential)) fail('the credential is not base64url');
      const issuerSigned = asMap(attempt(() => decodeCbor(base64url.decode(credential)), 'the credential is not CBOR'), 'IssuerSigned');
      parsed = readIssuerSigned(issuerSigned);
      if (parsed.mso.get('docType') !== options.expectedDocType) fail(`MSO docType ${String(parsed.mso.get('docType'))} is not the requested ${options.expectedDocType}`);
    });

    await recorder.run('issuer-trust', ['format'], async () => {
      const match = await checkDocumentSignerTrust(options.trust, options.trustRule, (parsed as ReturnType<typeof readIssuerSigned>).x5chain, mso(), now);
      if (options.issuerEntity && match.entity.name !== options.issuerEntity) {
        fail(`the chain ends in an anchor of ${match.entity.name} (${match.list.id}), not of the enrolled ${options.issuerEntity}`);
      }
      issuer = { name: match.entity.name, statusAnchors: options.trustRule.statusAnchors(match.entity, match.service) };
      matched = { service: match.service, list: match.list.id };
      return `${match.entity.name} under ${match.anchor.subject.commonName} (${match.list.id})`;
    });

    await recorder.run('issuer-signature', ['format'], () => verifyIssuerAuth((parsed as ReturnType<typeof readIssuerSigned>).issuerAuth, (parsed as ReturnType<typeof readIssuerSigned>).x5chain));

    await recorder.run('disclosures', ['format'], () => {
      const digests = checkValueDigests((parsed as ReturnType<typeof readIssuerSigned>).issuerSigned, mso(), { rejectDuplicates: false });
      claims = digests.claims;
      elements = digests.elements;
      return `${elements.length} elements`;
    });

    await recorder.run('validity', ['format'], () => checkMdocValidity(mso(), now, skew));

    await recorder.run('holder-binding', ['format'], () => checkHolderBinding({ cnf: { jwk: deviceKeyOfMso(mso()) } }, options.proofKeys, options.keyAttestations).replaceAll('cnf.jwk', 'deviceKeyInfo'));

    await recorder.run('status-reference', ['format'], () => {
      const read = readMsoStatus(mso(), options.requireStatus);
      if (read.identifierList && !read.statusList) fail('the MSO references an identifier list, which the reference validator does not check for an issued mdoc yet');
      reference = read.statusList;
      return read.detail;
    });

    await evaluateStatusList(recorder, {
      format: 'cwt',
      reference,
      issuer,
      fetchStatusList: options.fetchStatusList,
      maxStatusListBytes: options.maxStatusListBytes,
      skewSeconds: skew,
      now,
      onFetched: () => {
        statusListFetched = true;
      },
    });

    const output = options.output;
    const nowSeconds = Math.floor(now.getTime() / 1000);
    if (wants(output, 'validity-period')) await recorder.run('validity-period', ['format'], () => checkMdocValidityPeriod(mso(), nowSeconds, skew));
    if (wants(output, 'validity-declared')) {
      await recorder.run('validity-declared', ['format'], () => {
        const { validFrom, validUntil } = validityOf(mso());
        return checkDeclaredValidity((validUntil.getTime() - validFrom.getTime()) / 1000, output as IssuedOutputOptions);
      });
    }
    if (wants(output, 'pid-type')) await recorder.run('pid-type', ['disclosures'], () => checkPidDocType(options.expectedDocType, mso().get('docType'), elements));
    if (wants(output, 'pid-attributes')) await recorder.run('pid-attributes', ['disclosures'], () => checkPidMdocAttributes(elements));
    if (wants(output, 'pid-unique')) await recorder.run('pid-unique', ['disclosures'], () => checkPidUnique(elements));
    if (wants(output, 'pid-values')) await recorder.run('pid-values', ['disclosures'], () => checkPidMdocValues(elements, requireSubject(output), validityOf(mso()).validFrom));
    if (wants(output, 'pid-dates')) {
      await recorder.run('pid-dates', ['disclosures'], () => {
        const { validFrom, validUntil } = validityOf(mso());
        return checkPidMdocDates(elements, validFrom, validUntil, skew);
      });
    }
    if (wants(output, 'pid-portrait')) await recorder.run('pid-portrait', ['disclosures'], () => checkPidMdocPortraitOptOut(elements));
    if (wants(output, 'pid-picture')) {
      await recorder.run('pid-picture', ['disclosures'], () => {
        const portrait = elements.find((element) => element.identifier === 'portrait');
        return checkPidMdocPicture(portrait?.value, portrait !== undefined);
      });
    }
    if (wants(output, 'validity-signer')) {
      await recorder.run('validity-signer', ['format'], () => {
        const { signed, validUntil } = validityOf(mso());
        return checkValiditySigner((parsed as ReturnType<typeof readIssuerSigned>).x5chain[0], Math.floor(signed.getTime() / 1000), Math.floor(validUntil.getTime() / 1000), { issued: 'signed', until: 'validUntil', signedMustBeWithin: true });
      });
    }
    // Issue 27: the rulebook of `default_credential_A`, the revocation method and the qualified service.
    if (wants(output, 'attestation-type')) await recorder.run('attestation-type', ['disclosures'], () => checkAttestationType('mso_mdoc', mso().get('docType'), elements));
    if (wants(output, 'attestation-attributes')) await recorder.run('attestation-attributes', ['disclosures'], () => checkAttestationAttributes(elements, now));
    if (wants(output, 'attestation-values')) await recorder.run('attestation-values', ['disclosures'], () => checkAttestationValues(elements, requireAttestationSubject(output)));
    if (wants(output, 'revocation-method')) {
      await recorder.run('revocation-method', ['format'], () => {
        const { validFrom, validUntil } = validityOf(mso());
        return checkRevocationMethod(readMsoStatus(mso(), false).statusList !== undefined, (validUntil.getTime() - validFrom.getTime()) / 1000);
      });
    }
    if (wants(output, 'qualified-service')) await recorder.run('qualified-service', ['issuer-trust'], () => checkQualifiedService(matched?.service, matched?.list));
  });
  const disclosed = !result.failures.includes('disclosures') && claims !== undefined;
  return {
    ...result,
    claims: disclosed ? claims : undefined,
    pidClaims: disclosed ? pidMdocClaims(elements) : undefined,
    issuer: issuer?.name,
    statusListFetched,
  };
}

/**
 * `validity-period` of an mdoc (ISO/IEC 18013-5 section 9.1.2.4, `SM_Validity_001`): `validFrom` not after `validUntil`,
 * `signed` and `validFrom` not in the future and `validUntil` not past at the time of issuance within `T_skew`: the mdoc valid at the time of issuance.
 */
export function checkMdocValidityPeriod(mso: CborMap, nowSeconds: number, skew: number): string {
  const { signed, validFrom, validUntil } = validityOf(mso);
  const [from, until, at] = [validFrom.getTime() / 1000, validUntil.getTime() / 1000, signed.getTime() / 1000];
  if (until <= from) fail(`validUntil ${validUntil.toISOString()} is not after validFrom ${validFrom.toISOString()}`);
  if (at > nowSeconds + skew) fail(`signed ${signed.toISOString()} lies in the future at issuance`);
  if (from > nowSeconds + skew) fail(`not valid at issuance: validFrom ${validFrom.toISOString()}`);
  if (until < nowSeconds - skew) fail(`not valid at issuance: validUntil ${validUntil.toISOString()}`);
  return `signed ${signed.toISOString()}, validFrom ${validFrom.toISOString()}, validUntil ${validUntil.toISOString()}: ${until - from} s, valid at issuance`;
}

/**
 * `pid-formats` (`DM_PidMdoc_006`): compares the SD-JWT VC and the mdoc a step received for the same subject, as the
 * reference validator disclosed them. A step check: it belongs to the issuance, not to one credential.
 */
export function comparePidFormats(sdJwtClaims: Record<string, unknown> | undefined, mdocPidClaims: Record<string, unknown> | undefined): CheckResult {
  if (!sdJwtClaims || !mdocPidClaims) {
    return { check: 'pid-formats', status: 'skip', detail: `the step has no ${!sdJwtClaims ? 'SD-JWT VC' : 'mdoc'} whose disclosures passed` };
  }
  try {
    return { check: 'pid-formats', status: 'pass', detail: checkPidFormats(sdJwtClaims, mdocPidClaims) };
  } catch (error) {
    return { check: 'pid-formats', status: 'fail', detail: (error as Error).message };
  }
}
