// The request-side checks of the reference validator (catalogue scenario SCN-Q: `RP_WS_MS_*` and
// `RP_WS_SM_RpIntegrity`): one named check per property of the requests a Relying Party sends, evaluated over every
// request a step captured, so a request fault can be shown to fail exactly one of them.
import { createHash } from 'node:crypto';
import { type CapturedRequest, type CheckResult, type Flow, REQUEST_CHECKS, type RequestCheck } from '@eudi-pcaf/core';
import { base64url, PID_DOCTYPE, PID_VCT } from '@eudi-pcaf/forge';
import { parseAccessCertificate, validateAccessCertificate } from '@owf/eudi-access-certificate';
import { checkOverAsking, parseWRPRC, validateWRPRCPayload } from '@owf/eudi-registration-certificate';
import { type Certificate, parseCertificate } from '@owf/x509';
import { compactDecrypt, importJWK } from 'jose';
import { CheckRecorder, NotApplicable, type ValidationResult } from './checks';
import { fail } from './status-list';
import { validatePath } from './x509-path';
import { ECDSA_JWS_ALGORITHMS, verifyEcdsaJws } from './jws-verify';

export interface RequestCheckOptions {
  /** Anchors of `TL-AC`, for the access certificate. */
  accessCertificateAnchors: Certificate[];
  /** Anchors of `TL-RC`, for the registration certificate. */
  registrationCertificateAnchors: Certificate[];
  /**
   * The key identifiers (base64url) a `trusted_authorities` entry of type `aki` may name: those of the anchors of the
   * list that is the root of trust of the requested category.
   */
  trustedAuthorityKeyIds: string[];
  /** The step requests the variant of its query with `trusted_authorities` (ICS RP.P.3), so the request must carry it. */
  requireTrustedAuthorities?: boolean;
  /** Accept `http` URLs on loopback hosts, for runs on one machine. */
  allowLoopbackHttp?: boolean;
  /**
   * The `scope` values that represent a DCQL query in the test environment (OpenID4VP 1.0 section 5.5): a request object
   * with one of them besides `dcql_query` fails `request-parameters`. Default none: the Conformance Wallet defines no
   * such alias, so a `scope` besides `dcql_query` is reported and not judged.
   */
  dcqlScopeAliases?: string[];
  /** The step starts the query whose request carries `transaction_data` (ICS RP.P.19), so the request must carry it. */
  requireTransactionData?: boolean;
  now?: Date;
}

/** One request, decoded. */
interface Decoded {
  captured: CapturedRequest;
  /** The protected header of the request object (signed) or of its signature by the access certificate (multi-signed). */
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
  /** Signing inputs and signatures of the request object, one per signature. */
  signatures: { header: Record<string, unknown>; input: string; signature: string }[];
  signed: boolean;
  /** A multi-signed request: the payload as it is, before `client_id` and `verifier_info` of the protected header are added. */
  multiSignedPayload?: Record<string, unknown>;
}

/** The request parameters of OpenID4VP 1.0 that belong in the payload of a multi-signed request (Appendix A.3.2.2). */
const PAYLOAD_PARAMETERS = ['response_type', 'response_mode', 'nonce', 'client_metadata', 'dcql_query', 'transaction_data', 'expected_origins', 'state', 'scope'];
/** The Verifier metadata of OpenID4VP 1.0 section 5.1 and 11.1, which belongs inside `client_metadata`. */
const METADATA_MEMBERS = ['jwks', 'encrypted_response_enc_values_supported', 'vp_formats_supported'];
const isPlainObject = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === 'object' && !Array.isArray(value);
const isIdentifier = (value: unknown): value is string => typeof value === 'string' && /^[A-Za-z0-9_-]+$/.test(value);
const isNonEmptyArray = (value: unknown): value is unknown[] => Array.isArray(value) && value.length > 0;

/** Algorithms of the ECCG agreed cryptographic mechanisms that a request may name: JOSE names and COSE identifiers. */
// ECDSA on P-256, P-384 and P-521 with SHA-2, also as the fully-specified algorithms of RFC 9864 (ESP256, ESP384,
// ESP512), and RSASSA-PSS.
const ECCG_JOSE = new Set(['ES256', 'ES384', 'ES512', 'ESP256', 'ESP384', 'ESP512', 'PS256', 'PS384', 'PS512']);
const ECCG_COSE = new Set([-7, -35, -36, -9, -51, -52, -37, -38, -39]);
const PRIVATE_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'k', 'oth'];
const ALLOWED_INVOCATION = new Set(['client_id', 'request_uri', 'request_uri_method']);
const SIGNED_PROTOCOLS = ['openid4vp-v1-signed', 'openid4vp-v1-multisigned'];
/**
 * Same-device invocation schemes: `haip-vp://` (HAIP section 5.1), `openid4vp://` (OpenID4VP section 9), `eu-eaap://`
 * (CIR 2024/2982 amended Annex II and ETSI TS 119 472-2 section 6.4.1, OIDFVP-HAIP-REDIRECTS-03: the scheme every
 * Wallet Unit supports, FCAF WS_RP_IA_Engagement_001b), or a claimed https URL.
 */
const INVOCATION_SCHEMES = ['haip-vp:', 'openid4vp:', 'eu-eaap:', 'https:'];
const REQUEST_OBJECT_TYPE = 'application/oauth-authz-req+jwt';
const mediaTypeOf = (contentType: string | null | undefined) => contentType?.split(';')[0]?.trim().toLowerCase();

const decodeJson = (segment: unknown, what: string): Record<string, unknown> => {
  try {
    const value = base64url.decodeJson<unknown>(String(segment ?? ''));
    if (value && typeof value === 'object' && !Array.isArray(value)) return value as Record<string, unknown>;
  } catch {
    // falls through
  }
  return fail(`${what} cannot be decoded`);
};

/** Decodes a captured request: the request object of the redirect flow, or the DC API request in its protocol. */
function decode(captured: CapturedRequest): Decoded {
  const compact = (jws: string) => {
    const [h, p, s] = jws.split('.');
    const header = decodeJson(h, 'the request object header');
    return { header, payload: decodeJson(p, 'the request object payload'), signatures: [{ header, input: `${h}.${p}`, signature: s ?? '' }] };
  };
  const signedOf = (signatures: Decoded['signatures']) => signatures.some((s) => s.header.alg !== 'none' && s.signature.length > 0);
  if (captured.flow === 'redirect') {
    const body = captured.requestUri?.body;
    if (!body) fail('no request object was retrieved from request_uri');
    const parts = compact(body as string);
    return { captured, ...parts, signed: signedOf(parts.signatures) };
  }
  const data = (captured.data ?? {}) as Record<string, unknown>;
  if (captured.protocol === 'openid4vp-v1-signed') {
    if (typeof data.request !== 'string') fail('data.request is not a request object');
    const parts = compact(data.request as string);
    return { captured, ...parts, signed: signedOf(parts.signatures) };
  }
  if (captured.protocol === 'openid4vp-v1-multisigned') {
    const jws = (data.request && typeof data.request === 'object' ? data.request : data) as { payload?: string; signatures?: { protected?: string; signature?: string }[] };
    const payload = decodeJson(jws.payload, 'the request object payload');
    const signatures = (jws.signatures ?? []).map((s) => ({ header: decodeJson(s.protected, 'a signature header'), input: `${s.protected}.${jws.payload}`, signature: s.signature ?? '' }));
    // client_id and verifier_info of a multi-signed request are in the protected header of their signature (A.3.2.2).
    const own = signatures.find((s) => Array.isArray(s.header.x5c)) ?? signatures[0];
    return {
      captured,
      header: own?.header ?? {},
      payload: { ...payload, ...(own?.header.client_id ? { client_id: own.header.client_id } : {}), ...(own?.header.verifier_info ? { verifier_info: own.header.verifier_info } : {}) },
      signatures,
      signed: signedOf(signatures),
      multiSignedPayload: payload,
    };
  }
  return { captured, header: {}, payload: data, signatures: [], signed: false };
}

const isHttpsOrLoopback = (value: unknown, allowLoopbackHttp: boolean) => {
  if (typeof value !== 'string') return false;
  try {
    const url = new URL(value);
    return url.protocol === 'https:' || (allowLoopbackHttp && url.protocol === 'http:' && ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname));
  } catch {
    return false;
  }
};

/** At least 128 bits from a base64url alphabet: 22 characters or more of the unreserved URL characters. */
const strongRandom = (value: unknown) => typeof value === 'string' && /^[A-Za-z0-9_.~-]{22,}$/.test(value);

type CredentialQuery = {
  id?: unknown;
  format?: unknown;
  meta?: Record<string, unknown>;
  claims?: { id?: unknown; path?: unknown; values?: unknown }[];
  claim_sets?: unknown;
  multiple?: unknown;
  trusted_authorities?: { type?: unknown; values?: unknown }[];
  require_cryptographic_holder_binding?: unknown;
};
const credentialQueries = (payload: Record<string, unknown>): CredentialQuery[] => {
  const credentials = (payload.dcql_query as { credentials?: unknown } | undefined)?.credentials;
  return Array.isArray(credentials) ? (credentials.filter(isPlainObject) as CredentialQuery[]) : [];
};

/** Whether `dcql_query.credentials` is an array of objects, so that `credentialQueries` returns every entry of it. */
const credentialQueriesReadable = (payload: Record<string, unknown>): boolean => {
  const credentials = (payload.dcql_query as { credentials?: unknown } | undefined)?.credentials;
  return Array.isArray(credentials) && credentials.every(isPlainObject);
};

/**
 * The syntax of a DCQL query (OpenID4VP 1.0 sections 6, 6.1, 6.1.1, 6.2, 6.3 and 7, Appendix B.2.3 and B.3.5): fails
 * with the first rule the query breaks.
 */
function checkDcqlSyntax(query: unknown) {
  if (!isPlainObject(query)) fail('dcql_query is not a JSON object');
  const dcql = query as Record<string, unknown>;
  if (!isNonEmptyArray(dcql.credentials)) fail('the DCQL query has no credential queries');
  const credentials = dcql.credentials as unknown[];
  if (!credentials.every(isPlainObject)) fail('a credential query of the DCQL query is not an object');
  const queries = credentials as CredentialQuery[];
  const ids = queries.map((q) => q.id);
  if (new Set(ids).size !== ids.length) fail('two credential queries of the DCQL query have the same id');
  for (const q of queries) {
    const name = `credential query ${String(q.id)}`;
    if (!isIdentifier(q.id)) fail(`credential query id ${JSON.stringify(q.id)} is not valid`);
    if (q.meta === undefined) fail(`${name} has no meta`);
    if (!isPlainObject(q.meta)) fail(`the meta of ${name} is not an object`);
    if (q.format === 'dc+sd-jwt') {
      const types = q.meta?.vct_values;
      if (!Array.isArray(types)) fail(`${name} has no meta.vct_values`);
      if (!isNonEmptyArray(types) || !types.every((t) => typeof t === 'string' && t.length > 0)) fail(`the vct_values of ${name} is not a non-empty array of strings: ${JSON.stringify(types)}`);
    } else if (q.format === 'mso_mdoc') {
      if (typeof q.meta?.doctype_value !== 'string') fail(`${name} has no meta.doctype_value`);
    } else fail(`${name} has the format ${String(q.format)}`);
    for (const member of ['multiple', 'require_cryptographic_holder_binding'] as const) {
      if (q[member] !== undefined && typeof q[member] !== 'boolean') fail(`${member} of ${name} is ${JSON.stringify(q[member])}, not a boolean`);
    }
    if (q.trusted_authorities !== undefined) {
      if (!isNonEmptyArray(q.trusted_authorities)) fail(`the trusted_authorities of ${name} is not a non-empty array`);
      for (const authority of q.trusted_authorities as unknown[]) {
        if (!isPlainObject(authority) || typeof authority.type !== 'string' || !authority.type) fail(`a trusted_authorities entry of ${name} has no type`);
        const values = (authority as { values?: unknown }).values;
        if (!isNonEmptyArray(values) || !values.every((v) => typeof v === 'string')) fail(`the values of a trusted_authorities entry of ${name} is not a non-empty array of strings`);
      }
    }
    if (q.claims !== undefined && !isNonEmptyArray(q.claims)) fail(`the claims of ${name} is not a non-empty array`);
    if (q.claim_sets !== undefined && q.claims === undefined) fail(`${name} has claim_sets without claims`);
    const claims = (q.claims ?? []) as unknown[];
    const claimIds: unknown[] = [];
    const paths = new Set<string>();
    for (const entry of claims) {
      if (!isPlainObject(entry)) fail(`a claim of ${name} is not an object`);
      const claim = entry as { id?: unknown; path?: unknown; values?: unknown };
      const path = claim.path;
      if (!Array.isArray(path) || path.length === 0 || path.some((s) => s !== null && typeof s !== 'string' && !(Number.isInteger(s) && (s as number) >= 0))) {
        fail(`${name} has an invalid claims path ${JSON.stringify(path)}`);
      }
      if (q.format === 'mso_mdoc' && ((path as unknown[]).length !== 2 || (path as unknown[]).some((s) => typeof s !== 'string'))) {
        fail(`${name} has an mdoc claims path ${JSON.stringify(path)} other than [namespace, element]`);
      }
      const key = JSON.stringify(path);
      if (paths.has(key)) fail(`${name} points to the claim ${key} more than once`);
      paths.add(key);
      if (claim.id !== undefined) {
        if (!isIdentifier(claim.id)) fail(`the claim id ${JSON.stringify(claim.id)} of ${name} is not valid`);
        if (claimIds.includes(claim.id)) fail(`two claims of ${name} have the id ${String(claim.id)}`);
        claimIds.push(claim.id);
      } else if (q.claim_sets !== undefined) fail(`${name} has claim_sets, and its claim ${key} has no id`);
      if (claim.values !== undefined) {
        if (!isNonEmptyArray(claim.values) || !claim.values.every((v) => typeof v === 'string' || typeof v === 'boolean' || Number.isInteger(v))) {
          fail(`the values of the claim ${key} of ${name} is not a non-empty array of strings, integers or booleans`);
        }
      }
    }
    if (q.claim_sets !== undefined) {
      if (!isNonEmptyArray(q.claim_sets)) fail(`the claim_sets of ${name} is not a non-empty array`);
      for (const option of q.claim_sets as unknown[]) {
        if (!Array.isArray(option)) fail(`an option of the claim_sets of ${name} is not an array`);
        const unknown = (option as unknown[]).filter((id) => !claimIds.includes(id));
        if (unknown.length) fail(`the claim_sets of ${name} names ${unknown.map((id) => JSON.stringify(id)).join(', ')}, the id of none of its claims`);
      }
    }
  }
  if (dcql.credential_sets !== undefined) {
    if (!isNonEmptyArray(dcql.credential_sets)) fail('credential_sets is not a non-empty array');
    for (const set of dcql.credential_sets as unknown[]) {
      if (!isPlainObject(set)) fail('a credential set is not an object');
      const { options, required } = set as { options?: unknown; required?: unknown };
      if (!isNonEmptyArray(options)) fail('the options of a credential set is not a non-empty array');
      for (const option of options as unknown[]) {
        if (!isNonEmptyArray(option)) fail('an option of a credential set is not a non-empty array');
        const unknown = (option as unknown[]).filter((id) => !ids.includes(id));
        if (unknown.length) fail(`an option of a credential set names ${unknown.map((id) => JSON.stringify(id)).join(', ')}, the id of no credential query`);
      }
      if (required !== undefined && typeof required !== 'boolean') fail(`required of a credential set is ${JSON.stringify(required)}, not a boolean`);
    }
  }
}

/**
 * Decrypts the answer at `request_uri` with the key the Conformance Wallet offered in its `wallet_metadata` (OpenID4VP
 * 1.0 section 5.10): the signed request object inside, when there is one, and the first rule the answer breaks.
 */
async function decryptRequestObject(body: string, offered: NonNullable<CapturedRequest['requestObjectEncryption']>): Promise<{ inner?: string; problem?: string }> {
  const segments = body.split('.');
  // Signed and not encrypted: the other checks still apply to it.
  if (segments.length !== 5) return { inner: body, problem: 'the answer at request_uri is not a JWE: the request object is not encrypted, although the wallet metadata carried an encryption key' };
  let header: Record<string, unknown>;
  try {
    header = decodeJson(segments[0], 'the JWE header');
  } catch (error) {
    return { problem: (error as Error).message };
  }
  let plaintext: string;
  try {
    const key = await importJWK(offered.privateJwk as never, 'ECDH-ES');
    plaintext = new TextDecoder().decode((await compactDecrypt(body, key)).plaintext);
  } catch (error) {
    return { problem: `the encrypted request object cannot be decrypted with the key of the wallet metadata: ${(error as Error).message}` };
  }
  const jws = plaintext.split('.');
  const signedInside = jws.length === 3 && jws[2].length > 0;
  const inner = signedInside ? plaintext : undefined;
  if (!offered.algValues.includes(String(header.alg))) return { inner, problem: `the JWE uses alg ${String(header.alg)}, which request_object_encryption_alg_values_supported (${offered.algValues.join(', ')}) does not list` };
  if (!offered.encValues.includes(String(header.enc))) return { inner, problem: `the JWE uses enc ${String(header.enc)}, which request_object_encryption_enc_values_supported (${offered.encValues.join(', ')}) does not list` };
  // RFC 9101 section 4: "the JWT MUST be signed, then encrypted"; OpenID4VP 1.0 section 5.10.1: "a signed, optionally encrypted, request object".
  if (!signedInside) return { problem: 'the plaintext of the JWE is not a signed request object (a JWS in compact serialization)' };
  // RFC 7519 section 5.2: for a Nested JWT `cty` "MUST be present; in this case, the value MUST be "JWT"".
  if (typeof header.cty !== 'string' || header.cty.toUpperCase() !== 'JWT') return { inner, problem: `the cty header of the JWE is ${JSON.stringify(header.cty)}, not JWT` };
  return { inner };
}

const encryptionKeyOf = (payload: Record<string, unknown>) => {
  const keys = ((payload.client_metadata as { jwks?: { keys?: unknown } } | undefined)?.jwks?.keys ?? []) as Record<string, unknown>[];
  return { keys, key: keys.find((k) => k.use === undefined || k.use === 'enc') };
};

const thumbprintOf = (jwk: Record<string, unknown>) => createHash('sha256').update(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y })).digest('base64url');

const certificateOf = (entry: unknown) => parseCertificate(String(entry));
const selfSigned = (certificate: Certificate) => Buffer.from(certificate.subject.rfc4514).equals(Buffer.from(certificate.issuer.rfc4514));

/** The result of the request-side checks over every captured request. */
export interface RequestValidation extends ValidationResult {
  /** The checks of each request, in the order captured. */
  perRequest: CheckResult[][];
}

/**
 * Checks the captured requests of a step. Each check passes only if it passes for every request; `nonce`, `state` and
 * `ephemeral-key` also fail when two requests share their value. Checks for the other flow, or for a condition the
 * request does not have (no `state`), are skipped.
 */
export async function validateRequests(captured: CapturedRequest[], options: RequestCheckOptions): Promise<RequestValidation> {
  const now = options.now ?? new Date();
  const perRequest: CheckResult[][] = [];
  const decoded: (Decoded | undefined)[] = [];
  for (const request of captured) {
    const recorder = new CheckRecorder('all');
    let d: Decoded | undefined;
    const flowOnly = (flow: Flow) => (request.flow !== flow ? new NotApplicable(`only via ${flow === 'redirect' ? 'redirects' : 'the DC API'}`) : undefined);
    await recorder.collect(async () => {
      // A request object the Relying Party encrypted to the key of the wallet metadata is decrypted first; the other
      // checks then apply to the signed request object inside.
      let inner: string | undefined = request.requestUri?.body;
      await recorder.run('request-object-encryption', [], async () => {
        const skip = flowOnly('redirect');
        if (skip) return skip;
        const offered = request.requestObjectEncryption;
        if (!offered) return new NotApplicable('the Conformance Wallet offered no encryption key in wallet_metadata');
        const result = await decryptRequestObject(request.requestUri?.body ?? '', offered);
        inner = result.inner;
        if (result.problem) fail(result.problem);
        return 'a JWE to the key of the wallet metadata, with a signed request object inside';
      });
      await recorder.run('signed-request', [], () => {
        if (request.requestObjectEncryption && inner === undefined) return new NotApplicable('the request object could not be decrypted');
        d = decode(request.requestObjectEncryption ? { ...request, requestUri: { ...request.requestUri, body: inner } } : request);
        if (request.flow === 'dc-api' && !SIGNED_PROTOCOLS.includes(String(request.protocol))) fail(`the DC API request uses protocol ${String(request.protocol)}, not a signed one`);
        if (!d.signed) fail('the request object is not signed');
      });
      const payload = () => (d as Decoded).payload;
      await recorder.run('request-by-reference', [], () => {
        const skip = flowOnly('redirect');
        if (skip) return skip;
        const params = [...new URL(String(request.invocationUri)).searchParams.keys()];
        const extra = params.filter((p) => !ALLOWED_INVOCATION.has(p));
        if (!params.includes('request_uri')) fail('the invocation URI carries no request_uri');
        if (extra.length) fail(`the invocation URI carries the request parameter(s) ${extra.join(', ')} besides client_id and request_uri`);
        // RFC 9101 section 5.2: a `request_uri` the Wallet dereferences "MUST be an "https" URI".
        const requestUri = new URL(String(request.invocationUri)).searchParams.get('request_uri');
        if (!isHttpsOrLoopback(requestUri, options.allowLoopbackHttp ?? false)) fail(`request_uri ${String(requestUri)} is not an https URL`);
        // OpenID4VP 1.0 section 5.1: "Two case-sensitive valid values are defined in this specification: get and post".
        const method = new URL(String(request.invocationUri)).searchParams.get('request_uri_method');
        if (method !== null && method !== 'get' && method !== 'post') fail(`request_uri_method is ${JSON.stringify(method)}, neither get nor post`);
      });
      await recorder.run('request-parameters', ['signed-request'], () => {
        const p = payload();
        // RFC 9101 section 4: "request and request_uri parameters MUST NOT be included in Request Objects".
        const nested = ['request', 'request_uri'].filter((name) => name in p);
        if (nested.length) fail(`the request object itself carries the parameter(s) ${nested.join(', ')}`);
        // OpenID4VP 1.0 section 5.1: "Either a dcql_query or a scope parameter representing a DCQL Query MUST be present
        // in the Authorization Request, but not both."
        // The clause forbids a `scope` only where it represents a DCQL query. Which scope values do is agreed outside the
        // request (section 5.5: "an alias for a well-defined DCQL query"), so only a value the test environment defines
        // as such an alias (`dcqlScopeAliases`) fails. Any other value (`openid`, a scope of the Relying Party's own)
        // is reported in the detail and not judged.
        if (p.dcql_query === undefined || p.scope === undefined) return;
        const scopes = typeof p.scope === 'string' ? p.scope.split(' ').filter(Boolean) : [JSON.stringify(p.scope)];
        const aliases = scopes.filter((value) => (options.dcqlScopeAliases ?? []).includes(value));
        if (aliases.length) fail(`the request object carries the scope ${aliases.join(' ')}, which represents a DCQL query, besides the dcql_query`);
        return `scope ${scopes.join(' ')} besides the dcql_query: no value is a known alias of a DCQL query, not judged`;
      });
      await recorder.run('request-object', ['signed-request'], () => {
        const skip = flowOnly('redirect');
        if (skip) return skip;
        const p = payload();
        if (p.response_type !== 'vp_token') fail(`response_type is ${String(p.response_type)}`);
        if (p.response_mode !== 'direct_post.jwt') fail(`response_mode is ${String(p.response_mode)}, not direct_post.jwt`);
        if (!isHttpsOrLoopback(p.response_uri, options.allowLoopbackHttp ?? false)) fail(`response_uri ${String(p.response_uri)} is not an https URL`);
        if (p.redirect_uri !== undefined) fail('the request object carries a redirect_uri');
        const outer = new URL(String(request.invocationUri)).searchParams.get('client_id');
        if (p.client_id !== outer) fail('the client_id of the request object differs from that of the invocation URI');
        if (typeof p.nonce !== 'string' || !p.dcql_query) fail('the request object lacks nonce or dcql_query');
        if (p.aud !== 'https://self-issued.me/v2') fail(`aud is ${String(p.aud)}, not https://self-issued.me/v2`);
      });
      await recorder.run('nonce', ['signed-request'], () => {
        if (!strongRandom(payload().nonce)) fail(`nonce ${JSON.stringify(payload().nonce)} is not a random value of at least 128 bits`);
      });
      await recorder.run('state', ['signed-request'], () => {
        const skip = flowOnly('redirect');
        if (skip) return skip;
        if (payload().state === undefined) {
          // OpenID4VP 1.0 section 5.3: the Verifier MUST include a state "if at least one Presentation without Holder
          // Binding is requested and unless the Digital Credentials API is used".
          // `dcql` runs later; a `dcql_query` whose credential queries cannot be read shows no bound presentation.
          if (!credentialQueriesReadable(payload())) return new NotApplicable('requires dcql');
          const unbound = credentialQueries(payload()).filter((q) => q.require_cryptographic_holder_binding === false);
          if (unbound.length) fail(`the request carries no state, while its credential query ${String(unbound[0].id)} sets require_cryptographic_holder_binding to false`);
          return new NotApplicable('the request carries no state');
        }
        if (!strongRandom(payload().state)) fail(`state ${JSON.stringify(payload().state)} is not a random value of at least 128 bits`);
      });
      await recorder.run('dc-api-request', ['signed-request'], () => {
        const skip = flowOnly('dc-api');
        if (skip) return skip;
        const p = payload();
        if (p.response_type !== 'vp_token') fail(`response_type is ${String(p.response_type)}`);
        if (p.response_mode !== 'dc_api.jwt') fail(`response_mode is ${String(p.response_mode)}, not dc_api.jwt`);
        if (!Array.isArray(p.expected_origins) || p.expected_origins.length === 0) fail('the request carries no expected_origins');
        // A multi-signed request (OpenID4VP 1.0 Appendix A.3.2.2): client_id and verifier_info "MUST be present only in
        // the protected header of the respective signature object", and "All other request parameters MUST be present
        // in the payload element of the JWS object".
        const raw = (d as Decoded).multiSignedPayload;
        if (raw) {
          const misplaced = ['client_id', 'verifier_info'].filter((name) => name in raw);
          if (misplaced.length) fail(`the payload of the multi-signed request carries ${misplaced.join(', ')}, which belong in the protected header of a signature`);
          for (const [index, signature] of (d as Decoded).signatures.entries()) {
            if (typeof signature.header.client_id !== 'string' || !signature.header.client_id) fail(`the protected header of signature ${index + 1} of the multi-signed request carries no client_id`);
            const inHeader = PAYLOAD_PARAMETERS.filter((name) => name in signature.header);
            if (inHeader.length) fail(`the protected header of signature ${index + 1} of the multi-signed request carries ${inHeader.join(', ')}, which belong in the payload`);
          }
        }
        // OpenID4VP 1.0 Appendix A.2: "Additional request parameters MAY be defined and used" and "The Wallet MUST ignore
        // any unrecognized parameters"; a response_uri is recorded, not failed (spec review 2026-11-20).
        if (p.response_uri !== undefined) return 'dc_api.jwt with expected_origins; also carries a response_uri, which a Wallet ignores over the DC API (recorded)';
      });
      await recorder.run('expected-origins', ['signed-request'], () => {
        const skip = flowOnly('dc-api');
        if (skip) return skip;
        const origins = payload().expected_origins;
        if (!Array.isArray(origins) || origins.length === 0) fail('the request carries no expected_origins');
        const other = (origins as unknown[]).filter((o) => o !== request.origin);
        if (other.length) fail(`expected_origins names ${other.join(', ')} besides the Relying Party's own Origin ${String(request.origin)}`);
      });
      await recorder.run('client-metadata', ['signed-request'], () => {
        // OpenID4VP 1.0 section 5.1: client_metadata is "A JSON object containing the Verifier metadata values"; in a
        // request object it is that object, not its JSON serialisation.
        const p = payload();
        const outside = METADATA_MEMBERS.filter((name) => name in p);
        const misplaced = outside.length ? `; the request object itself carries ${outside.join(', ')}, where a Wallet ignores them` : '';
        if (p.client_metadata === undefined) fail(`the request carries no client_metadata${misplaced}`);
        if (!isPlainObject(p.client_metadata)) fail(`client_metadata is ${Array.isArray(p.client_metadata) ? 'an array' : `a ${typeof p.client_metadata}`}, not a JSON object`);
        if (outside.length) return `a JSON object${misplaced} (recorded)`;
      });
      await recorder.run('encryption-key', ['signed-request', 'client-metadata'], () => {
        const { keys, key } = encryptionKeyOf(payload());
        if (!key) fail('client_metadata.jwks holds no encryption key');
        const k = key as Record<string, unknown>;
        if (k.kty !== 'EC' || k.crv !== 'P-256') fail(`the encryption key is not an EC key on P-256 (${String(k.kty)} ${String(k.crv)})`);
        if (k.alg !== 'ECDH-ES') fail(`the encryption key names alg ${String(k.alg)}, not ECDH-ES`);
        if (typeof k.kid !== 'string' || !k.kid) fail('the encryption key has no kid');
        const leaked = keys.flatMap((entry) => PRIVATE_MEMBERS.filter((m) => m in entry));
        if (leaked.length) fail(`client_metadata.jwks carries the private key member(s) ${leaked.join(', ')}`);
      });
      await recorder.run('enc-values', ['signed-request', 'client-metadata'], () => {
        const values = (payload().client_metadata as { encrypted_response_enc_values_supported?: unknown } | undefined)?.encrypted_response_enc_values_supported;
        if (!Array.isArray(values) || !values.includes('A128GCM') || !values.includes('A256GCM')) {
          fail(`encrypted_response_enc_values_supported ${JSON.stringify(values)} does not list both A128GCM and A256GCM`);
        }
      });
      await recorder.run('ephemeral-key', ['signed-request', 'client-metadata'], () => {
        if (!encryptionKeyOf(payload()).key) fail('client_metadata.jwks holds no encryption key');
      });
      await recorder.run('vp-formats', ['signed-request', 'client-metadata'], () => {
        const formats = (payload().client_metadata as { vp_formats_supported?: Record<string, Record<string, unknown>> } | undefined)?.vp_formats_supported;
        if (!formats) fail('client_metadata has no vp_formats_supported');
        // `dcql` runs later; without readable credential queries no requested format can be compared.
        if (!credentialQueriesReadable(payload())) return new NotApplicable('requires dcql');
        for (const query of credentialQueries(payload())) {
          const entry = formats?.[String(query.format)];
          if (!entry) fail(`vp_formats_supported has no entry for the requested format ${String(query.format)}`);
          for (const [name, values] of Object.entries(entry ?? {})) {
            if (!Array.isArray(values)) continue;
            const other = values.filter((v) => (typeof v === 'number' ? !ECCG_COSE.has(v) : !ECCG_JOSE.has(String(v))));
            if (other.length) fail(`vp_formats_supported ${String(query.format)} ${name} lists ${other.join(', ')}, outside the agreed cryptographic mechanisms`);
          }
        }
      });
      await recorder.run('dcql', ['signed-request'], () => {
        checkDcqlSyntax(payload().dcql_query);
      });
      // `dcql` is required: with a `dcql_query` whose credential queries cannot be read, "asks for no PID" would be a
      // skip that a `CONF` step counts as met.
      await recorder.run('holder-binding', ['signed-request', 'dcql'], () => {
        const pid = credentialQueries(payload()).filter(
          (q) => (q.meta?.vct_values as unknown[] | undefined)?.includes(PID_VCT) || q.meta?.doctype_value === PID_DOCTYPE,
        );
        if (!pid.length) return new NotApplicable('the request asks for no PID');
        const unbound = pid.filter((q) => q.require_cryptographic_holder_binding === false);
        if (unbound.length) fail(`the credential query ${String(unbound[0].id)} for a PID sets require_cryptographic_holder_binding to false`);
      });
      await recorder.run('trusted-authorities', ['signed-request', 'dcql'], () => {
        const authorities = credentialQueries(payload()).flatMap((q) => q.trusted_authorities ?? []);
        if (!authorities.length) {
          if (options.requireTrustedAuthorities) fail('the request carries no trusted_authorities');
          return new NotApplicable('the request carries no trusted_authorities');
        }
        for (const authority of authorities) {
          if (authority.type !== 'aki') fail(`trusted_authorities type ${String(authority.type)} is not aki`);
          const values = Array.isArray(authority.values) ? authority.values : [];
          const unknown = values.filter((v) => !options.trustedAuthorityKeyIds.includes(String(v)));
          if (!values.length || unknown.length) fail(`trusted_authorities names key identifier(s) ${unknown.join(', ') || '(none)'} of no anchor of the list`);
        }
      });
      await recorder.run('request-signature', ['signed-request'], async () => {
        const decodedRequest = d as Decoded;
        const own = decodedRequest.signatures.find((s) => Array.isArray(s.header.x5c));
        if (!own) fail('the request object carries no x5c');
        const header = (own as Decoded['signatures'][number]).header;
        // OpenID4VP section 5: "Verifiers MUST include the typ Header Parameter in Request Objects with the value
        // oauth-authz-req+jwt", and a Wallet must not process a request object whose `typ` "does not have the value
        // oauth-authz-req+jwt". The long form `application/oauth-authz-req+jwt` names the same media type (RFC 7515
        // section 4.1.9), but it is not that value, and a Wallet that compares the value refuses it: it fails, with a
        // reason of its own (catalogue section 8.5).
        if (header.typ === REQUEST_OBJECT_TYPE) fail(`typ is ${REQUEST_OBJECT_TYPE}: OpenID4VP section 5 requires the value oauth-authz-req+jwt, without the application/ prefix`);
        if (header.typ !== 'oauth-authz-req+jwt') fail(`typ is ${String(header.typ)}, not oauth-authz-req+jwt`);
        if (!ECDSA_JWS_ALGORITHMS.includes(String(header.alg))) fail(`alg ${String(header.alg)} is not an agreed algorithm`);
        // ES256, ES384 and ES512 are each verified with the curve and hash RFC 7518 section 3.4 gives them.
        const problem = verifyEcdsaJws(header.alg, (header.x5c as string[])[0], own?.input ?? '', base64url.decode(own?.signature ?? ''));
        if (problem) fail(`the request signature does not verify with the leaf certificate in x5c: ${problem}`);
        // A multi-signed request (OpenID4VP 1.0 Appendix A.3.2.2): every signature that carries x5c is verified with
        // its own leaf certificate; one for another Client Identifier Prefix, without x5c, is recorded.
        if (decodedRequest.signatures.length > 1) {
          let unverified = 0;
          for (const [index, other] of decodedRequest.signatures.entries()) {
            if (other === own) continue;
            if (!Array.isArray(other.header.x5c)) {
              unverified += 1;
              continue;
            }
            const failure = verifyEcdsaJws(other.header.alg, (other.header.x5c as string[])[0], other.input, base64url.decode(other.signature));
            if (failure) fail(`signature ${index + 1} of the multi-signed request does not verify with the leaf certificate in its x5c: ${failure}`);
          }
          return `${decodedRequest.signatures.length - unverified} signature(s) verified${unverified ? `, ${unverified} without x5c not verified (recorded)` : ''}`;
        }
      });
      const x5c = () => (((d as Decoded).signatures.find((s) => Array.isArray(s.header.x5c))?.header.x5c ?? []) as string[]);
      await recorder.run('client-id', ['signed-request'], () => {
        const leaf = x5c()[0];
        if (!leaf) fail('the request object carries no x5c');
        const expected = `x509_hash:${createHash('sha256').update(Buffer.from(leaf, 'base64')).digest('base64url')}`;
        if (payload().client_id !== expected) fail(`client_id ${String(payload().client_id)} is not the x509_hash of the leaf certificate`);
      });
      await recorder.run('access-certificate-chain', ['signed-request'], async () => {
        const chain = x5c().map(certificateOf);
        if (!chain.length) fail('the request object carries no x5c');
        const anchors = options.accessCertificateAnchors;
        if (chain.some((c) => anchors.some((a) => Buffer.from(a.der).equals(Buffer.from(c.der))))) fail('x5c carries a trust anchor of TL-AC');
        if (chain.some(selfSigned)) fail('x5c carries a self-signed certificate');
        // The validity period of the access certificate itself is the subject of `access-certificate`, which reports
        // it once. The path above it is validated at the current time, or, for an access certificate outside its
        // validity period, at the time within that period that is nearest to it.
        const leaf = chain[0];
        const at = new Date(Math.min(Math.max(now.getTime(), leaf.notBefore.getTime()), leaf.notAfter.getTime()));
        const path = await validatePath(x5c(), anchors, at);
        if (!path.ok) fail(`the access certificate does not validate to an anchor of TL-AC: ${path.reason}`);
      });
      await recorder.run('access-certificate', ['signed-request'], () => {
        const leaf = x5c()[0];
        if (!leaf) fail('the request object carries no x5c');
        const parsed = parseAccessCertificate(new Uint8Array(Buffer.from(leaf, 'base64')));
        const validation = validateAccessCertificate(parsed, { now });
        const errors = validation.issues.filter((i: { severity: string }) => i.severity === 'error');
        if (errors.length) fail(`not an access certificate per ETSI TS 119 411-8: ${errors.map((i: { code: string }) => i.code).join(', ')}`);
        if (!parsed.subjectIdentifier) fail('the access certificate carries no entity identifier');
      });
      await recorder.run('verifier-info', ['signed-request'], () => {
        // OpenID4VP 1.0 section 5.1: verifier_info is "A non-empty array of attestations", each with a string `format`,
        // `data` ("An object or string") and, optionally, `credential_ids`: "A non-empty array of strings each
        // referencing a Credential requested by the Verifier ... Each string matches the id field in a DCQL Credential
        // Query."
        const info = payload().verifier_info;
        if (info === undefined) return 'the request carries no verifier_info';
        if (!isNonEmptyArray(info)) fail('verifier_info is not a non-empty array');
        const ids = credentialQueries(payload()).map((q) => q.id);
        for (const [index, entry] of (info as unknown[]).entries()) {
          const name = `entry ${index + 1} of verifier_info`;
          if (!isPlainObject(entry)) fail(`${name} is not an object`);
          const { format, data, credential_ids: credentialIds } = entry as { format?: unknown; data?: unknown; credential_ids?: unknown };
          if (typeof format !== 'string' || !format) fail(`${name} has no format`);
          if (typeof data !== 'string' && !isPlainObject(data)) fail(`the data of ${name} is neither a string nor an object`);
          if (credentialIds === undefined) continue;
          if (!isNonEmptyArray(credentialIds) || !credentialIds.every((id) => typeof id === 'string')) fail(`the credential_ids of ${name} is not a non-empty array of strings`);
          const unknown = (credentialIds as string[]).filter((id) => !ids.includes(id));
          if (unknown.length) fail(`the credential_ids of ${name} names ${unknown.join(', ')}, the id of no credential query`);
        }
      });
      await recorder.run('transaction-data', ['signed-request'], () => {
        // OpenID4VP 1.0 section 5.1: transaction_data is a "Non-empty array of strings, where each string is a
        // base64url-encoded JSON object" with `type` ("REQUIRED. String") and `credential_ids` ("REQUIRED. Non-empty
        // array of strings each referencing a Credential requested by the Verifier"); Appendix B.3.3.1:
        // transaction_data_hashes_alg is a "Non-empty array of strings".
        const data = payload().transaction_data;
        if (data === undefined) {
          if (options.requireTransactionData) fail('the request carries no transaction_data');
          return new NotApplicable('the request carries no transaction_data');
        }
        if (!isNonEmptyArray(data)) fail('transaction_data is not a non-empty array');
        const ids = credentialQueries(payload()).map((q) => q.id);
        for (const [index, entry] of (data as unknown[]).entries()) {
          const name = `entry ${index + 1} of transaction_data`;
          if (typeof entry !== 'string') fail(`${name} is not a string`);
          if (!/^[A-Za-z0-9_-]+$/.test(entry as string)) fail(`${name} is not base64url`);
          let object: Record<string, unknown>;
          try {
            object = decodeJson(entry, name);
          } catch {
            return fail(`${name} is not the base64url encoding of a JSON object`);
          }
          if (typeof object.type !== 'string' || !object.type) fail(`${name} has no type`);
          if (!isNonEmptyArray(object.credential_ids) || !object.credential_ids.every((id) => typeof id === 'string')) fail(`the credential_ids of ${name} is not a non-empty array of strings`);
          const unknown = (object.credential_ids as string[]).filter((id) => !ids.includes(id));
          if (unknown.length) fail(`the credential_ids of ${name} names ${unknown.join(', ')}, the id of no credential query`);
          const algorithms = object.transaction_data_hashes_alg;
          if (algorithms !== undefined && (!isNonEmptyArray(algorithms) || !algorithms.every((a) => typeof a === 'string' && a.length > 0))) {
            fail(`the transaction_data_hashes_alg of ${name} is not a non-empty array of strings`);
          }
        }
        return `${(data as unknown[]).length} transaction data object(s)`;
      });
      await recorder.run('registration-certificate', ['signed-request', 'access-certificate', 'verifier-info'], async () => {
        const entries = (payload().verifier_info as { format?: unknown; data?: unknown }[] | undefined)?.filter((e) => e.format === 'registration_cert') ?? [];
        if (entries.length !== 1) fail(`verifier_info carries ${entries.length} registration certificates, not one`);
        const jws = entries[0]?.data;
        if (typeof jws !== 'string') fail('the registration certificate is not given by value');
        const { header, payload: wrprc } = parseWRPRC(jws as string) as { header: { x5c?: string[]; alg?: string }; payload: unknown };
        const path = await validatePath(header.x5c ?? [], options.registrationCertificateAnchors, now);
        if (!path.ok) fail(`the registration certificate is not issued under TL-RC: ${path.reason}`);
        const [h, p, s] = (jws as string).split('.');
        const problem = path.ok ? verifyEcdsaJws(header.alg, path.leaf.der, `${h}.${p}`, base64url.decode(s ?? '')) : 'no path';
        if (problem) fail(`the registration certificate signature does not verify: ${problem}`);
        const subject = parseAccessCertificate(new Uint8Array(Buffer.from(x5c()[0], 'base64'))).subjectIdentifier?.value ?? '';
        const validation = validateWRPRCPayload(wrprc, subject);
        const errors = validation.issues.filter((i: { severity: string }) => i.severity === 'error');
        if (errors.length) fail(`the registration certificate is not valid for the access certificate: ${errors.map((i: { code: string }) => i.code).join(', ')}`);
        const exp = (wrprc as { exp?: number }).exp;
        if (typeof exp === 'number' && exp * 1000 < now.getTime()) fail('the registration certificate has expired');
      });
      await recorder.run('registered-attributes', ['signed-request', 'registration-certificate', 'dcql'], () => {
        const jws = (payload().verifier_info as { format?: unknown; data?: string }[]).find((e) => e.format === 'registration_cert')?.data as string;
        const registered = ((parseWRPRC(jws).payload as { credentials?: unknown[] }).credentials ?? []) as Parameters<typeof checkOverAsking>[1];
        const result = checkOverAsking(payload().dcql_query, registered);
        const errors = result.issues.filter((i: { severity: string }) => i.severity === 'error');
        if (errors.length) fail(`the request asks for more than the registration certificate lists: ${errors.map((i: { code: string; path: (string | number)[] }) => `${i.code} at ${i.path.join('.')}`).join('; ')}`);
      });
      // RP_WS_IA_Engagement and RP_WS_IA_ProtocolFlow: the invocation and the answers at request_uri.
      await recorder.run('invocation-scheme', [], () => {
        const skip = flowOnly('redirect');
        if (skip) return skip;
        let scheme: string;
        try {
          scheme = new URL(String(request.invocationUri)).protocol;
        } catch {
          return fail(`the invocation URI ${String(request.invocationUri)} is not a URI`);
        }
        if (!INVOCATION_SCHEMES.includes(scheme)) fail(`the invocation URI uses the scheme ${scheme}//, not haip-vp://, openid4vp:// or an https URL`);
      });
      await recorder.run('request-uri-content-type', [], () => {
        const skip = flowOnly('redirect');
        if (skip) return skip;
        const contentType = request.requestUri?.contentType;
        if (mediaTypeOf(contentType) !== REQUEST_OBJECT_TYPE) fail(`request_uri answers with Content-Type ${String(contentType)}, not ${REQUEST_OBJECT_TYPE}`);
      });
      await recorder.run('request-uri-refetch', ['signed-request'], () => {
        const skip = flowOnly('redirect');
        if (skip) return skip;
        const refetch = request.refetch;
        if (!refetch) return new NotApplicable('the request_uri was retrieved once');
        if (refetch.status !== 200) fail(`request_uri answers a second retrieval with HTTP ${String(refetch.status)}`);
        let again: Record<string, unknown> | undefined;
        try {
          again = decode({ ...request, requestUri: refetch }).payload;
        } catch {
          again = undefined;
        }
        if (!again) fail('request_uri answers a second retrieval without a request object');
        if (again?.client_id !== payload().client_id) fail('the request object of the second retrieval carries another client_id');
      });
      await recorder.run('wallet-nonce', ['signed-request'], () => {
        const skip = flowOnly('redirect');
        if (skip) return skip;
        if (request.walletNonce === undefined) return new NotApplicable('the request object was not retrieved with POST');
        const method = new URL(String(request.invocationUri)).searchParams.get('request_uri_method');
        if (method !== 'post') fail(`the invocation URI carries request_uri_method ${String(method)}, not post`);
        if (payload().wallet_nonce !== request.walletNonce) fail(`the request object carries wallet_nonce ${JSON.stringify(payload().wallet_nonce)}, not the one the Conformance Wallet posted`);
      });
    });
    perRequest.push(recorder.results);
    decoded.push(d);
  }
  // Freshness across the requests: no two share their nonce, state or encryption key.
  const shared = (values: unknown[]) => values.filter((v, i) => v !== undefined && values.indexOf(v) !== i);
  const across: Partial<Record<RequestCheck, string>> = {};
  const nonces = shared(decoded.map((d) => d?.payload.nonce));
  if (nonces.length) across.nonce = `${nonces.length} request(s) repeat the nonce of an earlier one`;
  const states = shared(decoded.map((d) => d?.payload.state));
  if (states.length) across.state = `${states.length} request(s) repeat the state of an earlier one`;
  const keys = shared(decoded.map((d) => (d && encryptionKeyOf(d.payload).key ? thumbprintOf(encryptionKeyOf(d.payload).key as Record<string, unknown>) : undefined)));
  if (keys.length) across['ephemeral-key'] = `${keys.length} request(s) repeat the encryption key of an earlier one`;

  // A check fails if it failed for any request or across them, passes if it passed for every request it applied to.
  const checks: CheckResult[] = REQUEST_CHECKS.map((check) => {
    const results = perRequest.map((r) => r.find((c) => c.check === check)).filter((r): r is CheckResult => Boolean(r));
    const failed = results.find((r) => r.status === 'fail');
    if (failed) return { check, status: 'fail', detail: failed.detail };
    if (across[check]) return { check, status: 'fail', detail: across[check] };
    if (results.some((r) => r.status === 'pass')) return { check, status: 'pass', detail: results.find((r) => r.status === 'pass')?.detail };
    return { check, status: 'skip', detail: results[0]?.detail };
  });
  const failures = checks.filter((c) => c.status === 'fail').map((c) => c.check);
  return { valid: failures.length === 0, checks, failed: failures[0], failures, perRequest };
}
