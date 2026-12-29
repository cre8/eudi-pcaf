// The test cases of issuer catalogue section 8.6 (tokens, DPoP and grants) end to end through the issuer runner, against
// a Provider on 127.0.0.1 that decides with the reference validator: the DPoP proof and the binding of every request
// with `validateSessionRequest`, the client authentication with the WIA checks of `validateIssuerRequest`, PKCE and what
// is requested with `validateGrantFlow`; codes, `request_uri` values, access tokens, refresh tokens and `c_nonce` values
// it keeps itself, each with a lifetime. It issues a real SD-JWT VC with the key the Test Registrar generated for it.
//
// The suite has no reference issuer of its own (issuer harness design, decision 2). This Provider is none either: it
// validates no KA and no key proof (issuer-attestation-run.test.ts does), and has no status management. What it shows is
// that the runner, the fault layer and the evaluators agree with the reference validator for every step of these test
// cases: a Provider that checks what the validator checks passes them all, each rejection at the request that carried
// the fault, and a Provider that leaves a check out fails the test case that is about it.
//
// Lifetimes are waited out on a clock the test controls (`IssuerRunOptions.sleep`): the Provider measures the age of a
// code, token or nonce on that clock, so a step that waits minutes takes no time here. The freshness of a DPoP proof and
// of a WIA PoP is measured on the real clock, as the wallet writes their `iat` from it.
import { createHash, createPublicKey, randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { AuthorizationEndpointError, type IssuerAdapter, type IssuerIcs, type IssuerTestEnvironment, type RunningServer, sendJson, startServer } from '@eudi-pcaf/core';
import { decodeJws, issueSdJwtVc, PID_VCT } from '@eudi-pcaf/forge';
import { issuerDefinitions } from '@eudi-pcaf/issuer-definitions';
import { decryptJwe, encryptJwe, generateEncryptionKey } from '@eudi-pcaf/issuer-wallet';
import { checkLote, type LoadedList, type SessionRequestKind, validateGrantFlow, validateIssuerRequest, validateSessionRequest } from '@eudi-pcaf/validator';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { type IssuerRunReport, type IssuerTestCaseRecord, runIssuerConformance } from '../src/issuer/runner';

const CONFIGURATION = 'validating-pid-sd-jwt-vc';
const SCOPE = 'eu.europa.ec.eudi.pid.1';
const PRE_AUTHORIZED = 'urn:ietf:params:oauth:grant-type:pre-authorized_code';
const SKEW = 5;
/** Lifetimes of this Provider, seconds; the ICS below declares them. */
const LIFETIME = { requestUri: 60, authorizationCode: 30, preAuthorizedCode: 300, accessToken: 60, refreshToken: 300, cNonce: 120 };

/** What the Provider checks; every switch defaults to the behaviour the test cases expect. */
interface Behaviour {
  /** The DPoP proof of a token, refresh or pushed authorization request is checked (RFC 9449 sections 4.3, 5 and 10.1). */
  checksDpopAtAuthorizationServer?: boolean;
  /** A token request without a DPoP proof is refused: only sender-constrained access tokens (FAPI 2.0 Security Profile). */
  requiresDpop?: boolean;
  /** The deferred credential endpoint and the notification endpoint check the DPoP proof as the credential endpoint does. */
  checksDpopAtEveryResource?: boolean;
  /** The authorization code is bound to the DPoP key of the pushed authorization request (RFC 9449 section 10.1). */
  bindsCodeToDpopKey?: boolean;
  /** The `request_uri` is bound to the client that pushed the request (RFC 9126 section 2.2). */
  bindsRequestUriToClient?: boolean;
  /** Codes, tokens and `request_uri` values expire. */
  expires?: boolean;
  /** The refresh request needs client authentication (RFC 6749 section 6). */
  authenticatesRefresh?: boolean;
  /** A refresh returns another refresh token, and the one it replaced is refused. */
  rotatesRefreshTokens?: boolean;
  /** A DPoP proof whose `jti` was seen before is refused. */
  tracksJti?: boolean;
  /** The metadata gives every configuration a `scope`, and a request by `scope` alone is served. */
  scope?: 'served' | 'advertised-only' | 'absent';
  /** `credential_request_encryption.encryption_required`. */
  encryptionRequired?: boolean;
  /**
   * The credential endpoint checks that the DPoP proof is of the key the access token is bound to (RFC 9449 section 7.1);
   * `false` compares nothing, any validly signed proof serves.
   */
  bindsAccessTokenToKey?: boolean;
  /** An access token serves one credential request; presented again, it is refused (`invalid_token`). Default false. */
  oneCredentialPerAccessToken?: boolean;
  /**
   * A pushed authorization request with a `code_challenge` and no `code_challenge_method` is taken as the method `plain`
   * (RFC 7636 section 4.3), which HAIP 1.0 section 4 does not allow. Default false: the request is refused.
   */
  pkceDefaultsToPlain?: boolean;
  /**
   * Catalogue section 8.7: what the Provider emits, changed. `rewrite` changes the answer on a path before it is sent
   * (the token response, an error response, the nonce response); `redirect` changes the redirect of the authorization
   * response; `typeMetadata` is the Type Metadata document served at `/type-metadata`, for an ICS that declares it.
   */
  rewrite?: (path: string, answer: Answer) => Answer;
  redirect?: (url: string) => string;
  typeMetadata?: unknown;
  /**
   * Catalogue section 8.8. `acceptsAccessTokenInQuery`: a request to a resource without an `Authorization` header is
   * served with the `access_token` of its query (RFC 6750 section 2.3), which FAPI 2.0 Security Profile section 5.3.4
   * forbids. `ignoresResponseType`: a pushed authorization request with another `response_type` than `code` is taken as
   * one for `code`. Both default to false.
   */
  acceptsAccessTokenInQuery?: boolean;
  ignoresResponseType?: boolean;
  /**
   * Deferred issuance, review of 2026-12-18. `pending: 'legacy'`: a poll of a pending transaction is answered with the
   * HTTP 400 `issuance_pending` of the drafts before OpenID4VCI 1.0, not with HTTP 202. `bindsTransactionToToken: false`:
   * any valid access token redeems a `transaction_id`. `defers: false`: the credential request of an offer the adapter
   * asked to defer is answered with the credential at once.
   */
  pending?: 'legacy';
  bindsTransactionToToken?: boolean;
  defers?: boolean;
  /**
   * Batch issuance (`batch_size` 3): a credential for each key proof, bound to the key of its proof (`per-proof`), or
   * every credential bound to the key of the first proof (`first-key`). Default: one credential, for the first proof.
   */
  batch?: 'per-proof' | 'first-key';
  /**
   * The WIA's PoP has to carry a challenge of the Provider, each of which serves once (Attestation-Based Client
   * Authentication draft 12 section 6). `endpoint`: the metadata names a `challenge_endpoint`; `header`: the Provider has
   * none and gives the challenge with the error `use_attestation_challenge` only.
   */
  challenge?: 'endpoint' | 'header';
  /**
   * The token response to a request by `authorization_details` carries them with a `credential_identifier`: a new one for
   * each session, or the ID of the configuration in every session. Default: none.
   */
  identifiers?: 'per-session' | 'configuration-id';
}

/** An answer of the Provider before it is sent. */
interface Answer {
  status: number;
  headers: Record<string, string>;
  body: string;
}

const header = (headers: Record<string, string | string[] | undefined>, name: string) => {
  const value = headers[name.toLowerCase()];
  return Array.isArray(value) ? value[0] : value;
};

const tryDecode = (jwt: unknown) => {
  try {
    return decodeJws(String(jwt));
  } catch {
    return undefined;
  }
};

/** A Provider whose decisions are the reference validator's, and its adapter. */
async function startValidatingProvider(behaviour: Behaviour) {
  const on = (value: boolean | undefined) => value !== false;
  let base = '';
  let signer: Parameters<typeof issueSdJwtVc>[0]['signer'] | undefined;
  let walletProviders: LoadedList | undefined;
  const requestKey = generateEncryptionKey();
  /** The clock lifetimes are measured on: the real one, moved ahead by what the test "slept". */
  let slept = 0;
  const clock = () => Date.now() + slept;
  const expired = (since: number, lifetimeSeconds: number) => on(behaviour.expires) && clock() > since + (lifetimeSeconds + SKEW) * 1000;

  const preAuthorizedCodes = new Map<string, { at: number; deferred: boolean; redeemed: boolean }>();
  const offers = new Map<string, object>();
  const pushed = new Map<string, { parameters: Record<string, string>; clientId: string; dpopJwk?: JsonWebKey; at: number; used: boolean; deferred: boolean }>();
  const issuerStates = new Map<string, { deferred: boolean }>();
  const authorizationCodes = new Map<string, { request: NonNullable<ReturnType<(typeof pushed)['get']>>; at: number; redeemed: boolean }>();
  const accessTokens = new Map<string, { jwk: JsonWebKey; at: number; deferred: boolean; clientId: string; served?: boolean; identifier?: string }>();
  const refreshTokens = new Map<string, { clientId: string; at: number; current: boolean; deferred: boolean }>();
  const nonces = new Map<string, number>();
  const notificationIds = new Map<string, string>();
  const transactions = new Map<string, { accessToken: string; holder: JsonWebKey; ready: boolean; redeemed: boolean }>();
  const jtis: string[] = [];
  const usedPopJtis: string[] = [];
  const challenges = new Set<string>();
  const newChallenge = () => {
    const challenge = randomUUID();
    challenges.add(challenge);
    return challenge;
  };

  const issue = async (holder: JsonWebKey) => {
    if (!signer) throw new Error('the Provider is not set up');
    // Twelve hours without a status reference: short-lived, as `status-reference` accepts (VCR_01).
    const issued = await issueSdJwtVc({ signer, issuer: base, holderPublicJwk: holder, vct: PID_VCT, claims: { given_name: 'Erika', family_name: 'Mustermann' }, validitySeconds: 12 * 3600 });
    return issued.compact;
  };

  type Response = Parameters<typeof sendJson>[0];
  const oauthError = (res: Response, status: number, error: string, description?: string) => sendJson(res, status, { error, ...(description ? { error_description: description } : {}) });
  const unauthorized = (res: Response, error: string, description: string) => {
    res.setHeader('WWW-Authenticate', `DPoP error="${error}", error_description="${description.replace(/"/g, "'")}"`);
    return sendJson(res, 401, { error, error_description: description });
  };

  /** Client authentication with WIA and PoP: undefined when every check of the WIA and its PoP passed, else the failure. */
  const clientAuthenticationFailure = async (headers: Record<string, string | string[] | undefined>, form: URLSearchParams): Promise<string | undefined> => {
    if (!walletProviders) throw new Error('the Provider has not loaded TL-WP');
    const clientAttestationPop = header(headers, 'OAuth-Client-Attestation-PoP');
    const result = await validateIssuerRequest(
      { clientAttestation: header(headers, 'OAuth-Client-Attestation'), clientAttestationPop, clientId: form.get('client_id') ?? undefined },
      { walletProviders, authorizationServer: base, credentialIssuer: base, cNonce: '', usedPopJtis: [...usedPopJtis], skewSeconds: SKEW, allowLoopbackHttp: true },
    );
    const failed = result.checks.find((c) => c.check.startsWith('wia') && c.status === 'fail');
    if (failed) return `${failed.check}: ${failed.detail}`;
    const jti = tryDecode(clientAttestationPop)?.payload.jti;
    if (typeof jti === 'string') usedPopJtis.push(jti);
    return undefined;
  };

  /** Refuses a request whose PoP carries no unused challenge of this Provider, with a fresh one; true when it did. */
  const asksForChallenge = (headers: Record<string, string | string[] | undefined>, res: Response): boolean => {
    if (!behaviour.challenge || challenges.delete(String(tryDecode(header(headers, 'OAuth-Client-Attestation-PoP'))?.payload.challenge))) return false;
    res.setHeader('OAuth-Client-Attestation-Challenge', newChallenge());
    oauthError(res, 400, 'use_attestation_challenge');
    return true;
  };

  /** The DPoP checks of the reference validator over a request, with what this Provider knows of it; remembers the `jti`. */
  const dpopFailure = async (req: { method?: string; url?: string; headers: Record<string, string | string[] | undefined> }, raw: string, kind: SessionRequestKind, bound?: { accessToken?: string; boundKey?: JsonWebKey }) => {
    const result = await validateSessionRequest(
      { method: req.method ?? 'POST', url: `${base}${req.url ?? '/'}`, headers: Object.fromEntries(Object.entries(req.headers).map(([k, v]) => [k, Array.isArray(v) ? (v[0] ?? '') : (v ?? '')])), body: raw },
      {
        kind,
        ...(bound?.accessToken ? { accessToken: bound.accessToken } : {}),
        ...(bound?.boundKey ? { boundKey: bound.boundKey } : {}),
        issuedAccessTokens: [...accessTokens.keys()],
        usedDpopJtis: behaviour.tracksJti === false ? [] : [...jtis],
        skewSeconds: SKEW,
      },
    );
    const failed = result.checks.find((c) => (c.check === 'dpop-proof' || c.check === 'dpop-binding') && c.status === 'fail');
    const jti = tryDecode(header(req.headers, 'DPoP'))?.payload.jti;
    if (!failed && typeof jti === 'string') jtis.push(jti);
    return failed;
  };

  /**
   * A request to a resource: the access token (RFC 6750 section 3) and its DPoP proof (RFC 9449 section 7.1). Answers
   * and returns undefined when it refuses; otherwise the access token and its session.
   */
  const authorize = async (req: Parameters<typeof dpopFailure>[0], res: Response, raw: string, kind: 'credential' | 'deferred' | 'notification') => {
    const inQuery = behaviour.acceptsAccessTokenInQuery ? new URL(req.url ?? '/', 'http://localhost').searchParams.get('access_token') : null;
    const authorization = header(req.headers, 'Authorization') ?? (inQuery ? `DPoP ${inQuery}` : undefined);
    if (!authorization) {
      // RFC 6750 section 3.1: no error code where the request carries no authentication information.
      res.setHeader('WWW-Authenticate', 'DPoP algs="ES256"');
      res.statusCode = 401;
      res.end();
      return undefined;
    }
    const accessToken = authorization.split(' ')[1] ?? '';
    const session = accessTokens.get(accessToken);
    if (!session) return void unauthorized(res, 'invalid_token', 'unknown access token');
    if (expired(session.at, LIFETIME.accessToken)) return void unauthorized(res, 'invalid_token', 'the access token has expired');
    if (kind === 'credential' && behaviour.oneCredentialPerAccessToken && session.served) return void unauthorized(res, 'invalid_token', 'the access token has served its credential request');
    if (kind === 'credential' || on(behaviour.checksDpopAtEveryResource)) {
      // A Provider that does not bind compares the proof's key with itself.
      const boundKey = kind === 'credential' && behaviour.bindsAccessTokenToKey === false ? ((tryDecode(header(req.headers, 'DPoP'))?.header.jwk as JsonWebKey | undefined) ?? session.jwk) : session.jwk;
      const failed = await dpopFailure(req, raw, kind, { accessToken, boundKey });
      if (failed) return void unauthorized(res, failed.check === 'dpop-proof' ? 'invalid_dpop_proof' : 'invalid_token', `${failed.check}: ${failed.detail}`);
    }
    return { accessToken, session };
  };

  const scopeOf = () => (behaviour.scope === 'absent' ? {} : { scope: SCOPE });

  const server: RunningServer = await startServer({ host: '127.0.0.1' }, async (req, res, buffered) => {
    const path = new URL(req.url ?? '/', 'http://localhost').pathname;
    const raw = buffered.toString('utf8');
    if (behaviour.rewrite) {
      // The answer is collected and handed to `rewrite` before it is sent.
      const [writeHead, end] = [res.writeHead.bind(res), res.end.bind(res)];
      let head: { status: number; headers: Record<string, string> } | undefined;
      res.writeHead = ((status: number, headers: Record<string, string> = {}) => {
        head = { status, headers };
        return res;
      }) as never;
      res.end = ((body?: string) => {
        const set = Object.fromEntries(Object.entries(res.getHeaders()).map(([name, value]) => [name, String(value)]));
        const answer = (behaviour.rewrite as NonNullable<Behaviour['rewrite']>)(path, { status: head?.status ?? res.statusCode, headers: { ...set, ...Object.fromEntries(Object.entries(head?.headers ?? {}).map(([n, v]) => [n.toLowerCase(), v])) }, body: body ?? '' });
        for (const name of res.getHeaderNames()) res.removeHeader(name);
        writeHead(answer.status, answer.headers);
        return end(answer.body);
      }) as never;
    }
    if (path === '/type-metadata' && behaviour.typeMetadata !== undefined) return sendJson(res, 200, behaviour.typeMetadata);
    if (path === '/.well-known/openid-credential-issuer') {
      return sendJson(res, 200, {
        credential_issuer: base,
        credential_endpoint: `${base}/credential`,
        nonce_endpoint: `${base}/nonce`,
        deferred_credential_endpoint: `${base}/deferred`,
        notification_endpoint: `${base}/notification`,
        ...(behaviour.batch ? { batch_credential_issuance: { batch_size: 3 } } : {}),
        credential_request_encryption: { jwks: { keys: [{ ...requestKey.publicJwk, kid: 'request-key', alg: 'ECDH-ES', use: 'enc' }] }, enc_values_supported: ['A128GCM'], encryption_required: behaviour.encryptionRequired === true },
        credential_response_encryption: { alg_values_supported: ['ECDH-ES'], enc_values_supported: ['A128GCM'], encryption_required: false },
        credential_configurations_supported: {
          [CONFIGURATION]: {
            format: 'dc+sd-jwt',
            ...scopeOf(),
            vct: PID_VCT,
            cryptographic_binding_methods_supported: ['jwk'],
            credential_signing_alg_values_supported: ['ES256'],
            proof_types_supported: { jwt: { proof_signing_alg_values_supported: ['ES256'] } },
          },
        },
      });
    }
    if (path === '/.well-known/oauth-authorization-server') {
      return sendJson(res, 200, {
        issuer: base,
        ...(behaviour.challenge === 'endpoint' ? { challenge_endpoint: `${base}/challenge` } : {}),
        token_endpoint: `${base}/token`,
        authorization_endpoint: `${base}/authorize`,
        pushed_authorization_request_endpoint: `${base}/par`,
        require_pushed_authorization_requests: true,
        code_challenge_methods_supported: ['S256'],
        response_types_supported: ['code'],
        grant_types_supported: [PRE_AUTHORIZED, 'authorization_code', 'refresh_token'],
        token_endpoint_auth_methods_supported: ['attest_jwt_client_auth'],
        dpop_signing_alg_values_supported: ['ES256'],
      });
    }
    if (path.startsWith('/offers/')) {
      const offer = offers.get(path.slice('/offers/'.length));
      return offer ? sendJson(res, 200, offer) : sendJson(res, 404, { error: 'not_found' });
    }
    if (path === '/challenge' && req.method === 'POST') return sendJson(res, 200, { attestation_challenge: newChallenge() });
    if (path === '/par') {
      const form = new URLSearchParams(raw);
      if (asksForChallenge(req.headers, res)) return;
      const failure = await clientAuthenticationFailure(req.headers, form);
      if (failure) return oauthError(res, 401, 'invalid_client', failure);
      // RFC 9449 section 10.1: a DPoP proof at the pushed authorization request is checked, and its key binds the code.
      let dpopJwk: JsonWebKey | undefined;
      if (header(req.headers, 'DPoP') !== undefined) {
        if (on(behaviour.checksDpopAtAuthorizationServer)) {
          const failed = await dpopFailure(req, raw, 'par');
          if (failed) return oauthError(res, 400, 'invalid_dpop_proof', `${failed.check}: ${failed.detail}`);
        }
        dpopJwk = tryDecode(header(req.headers, 'DPoP'))?.header.jwk as JsonWebKey | undefined;
      }
      // PKCE with S256, and a request for a configuration this Provider offers (by authorization_details or by scope).
      const parameters = Object.fromEntries(form);
      const grant = await validateGrantFlow(
        { grant: 'authorization_code', clientId: parameters.client_id ?? '', par: parameters, requestUri: 'urn:pending', authorizationRequest: { client_id: parameters.client_id, request_uri: 'urn:pending' } },
        { configurations: { [CONFIGURATION]: behaviour.scope === 'served' || behaviour.scope === undefined ? { scope: SCOPE } : {} } },
      );
      // RFC 7636 section 4.3: without `code_challenge_method` the method is `plain`; this Provider refuses it unless told not to.
      const plainByDefault = behaviour.pkceDefaultsToPlain === true && Boolean(parameters.code_challenge) && parameters.code_challenge_method === undefined;
      // FAPI 2.0 Security Profile section 5.3.2.2: `response_type` `code` only (the `par` check of the reference validator).
      const refused = grant.checks.find((c) => ((c.check === 'par' && !behaviour.ignoresResponseType) || (c.check === 'pkce' && !plainByDefault) || c.check === 'authorization-details') && c.status === 'fail');
      if (refused) return oauthError(res, 400, refused.check === 'par' ? 'unsupported_response_type' : refused.check === 'pkce' ? 'invalid_request' : 'invalid_authorization_details', `${refused.check}: ${refused.detail}`);
      const requestUri = `urn:ietf:params:oauth:request_uri:${randomUUID()}`;
      pushed.set(requestUri, { parameters, clientId: parameters.client_id ?? '', ...(dpopJwk ? { dpopJwk } : {}), at: clock(), used: false, deferred: issuerStates.get(parameters.issuer_state ?? '')?.deferred ?? false });
      return sendJson(res, 201, { request_uri: requestUri, expires_in: LIFETIME.requestUri });
    }
    if (path === '/token') {
      const form = new URLSearchParams(raw);
      const grantType = form.get('grant_type');
      const refresh = grantType === 'refresh_token';
      if (!refresh || on(behaviour.authenticatesRefresh)) {
        if (asksForChallenge(req.headers, res)) return;
        const failure = await clientAuthenticationFailure(req.headers, form);
        if (failure) return oauthError(res, 401, 'invalid_client', failure);
      }
      const clientId = form.get('client_id') ?? '';
      const code = grantType === 'authorization_code' ? authorizationCodes.get(form.get('code') ?? '') : undefined;
      // RFC 9449 section 5: a valid DPoP proof; FAPI 2.0 Security Profile: no access token without one.
      const proof = header(req.headers, 'DPoP');
      if (proof === undefined && on(behaviour.requiresDpop)) return oauthError(res, 400, 'invalid_dpop_proof', 'the token request carries no DPoP proof');
      if (proof !== undefined && on(behaviour.checksDpopAtAuthorizationServer)) {
        const failed = await dpopFailure(req, raw, refresh ? 'refresh' : 'token', refresh ? { boundKey: tryDecode(proof)?.header.jwk as JsonWebKey } : {});
        if (failed) return oauthError(res, 400, 'invalid_dpop_proof', `${failed.check}: ${failed.detail}`);
      }
      const jwk = (tryDecode(proof)?.header.jwk ?? {}) as JsonWebKey;
      let deferred = false;
      if (grantType === PRE_AUTHORIZED) {
        const offered = preAuthorizedCodes.get(form.get('pre-authorized_code') ?? '');
        if (!offered || offered.redeemed || expired(offered.at, LIFETIME.preAuthorizedCode)) return oauthError(res, 400, 'invalid_grant', 'unknown, redeemed or expired pre-authorized code');
        offered.redeemed = true;
        deferred = offered.deferred;
      } else if (grantType === 'authorization_code') {
        if (!code || code.redeemed || expired(code.at, LIFETIME.authorizationCode)) return oauthError(res, 400, 'invalid_grant', 'unknown, redeemed or expired authorization code');
        const sameKey = (a: JsonWebKey | undefined, b: JsonWebKey) => a?.x === b.x && a?.y === b.y;
        if (on(behaviour.bindsCodeToDpopKey) && code.request.dpopJwk && !sameKey(code.request.dpopJwk, jwk)) return oauthError(res, 400, 'invalid_grant', 'the DPoP key is not the one of the pushed authorization request');
        const flow = await validateGrantFlow(
          { grant: 'authorization_code', clientId, par: code.request.parameters, requestUri: 'urn:used', authorizationRequest: { client_id: code.request.clientId, request_uri: 'urn:used' }, issuedCode: form.get('code') ?? '', tokenRequest: Object.fromEntries(form) },
          { configurations: { [CONFIGURATION]: { scope: SCOPE } } },
        );
        const refused = flow.checks.find((c) => (c.check === 'code-binding' || c.check === 'pkce-verifier') && c.status === 'fail');
        if (refused) return oauthError(res, 400, 'invalid_grant', `${refused.check}: ${refused.detail}`);
        // The method `plain`: the verifier is the challenge itself (RFC 7636 section 4.6).
        if (code.request.parameters.code_challenge_method === undefined && form.get('code_verifier') !== code.request.parameters.code_challenge) return oauthError(res, 400, 'invalid_grant', 'pkce-verifier: the code_verifier is not the plain code_challenge');
        code.redeemed = true;
        deferred = code.request.deferred;
      } else if (refresh) {
        const token = refreshTokens.get(form.get('refresh_token') ?? '');
        if (!token || !token.current || token.clientId !== clientId || expired(token.at, LIFETIME.refreshToken)) return oauthError(res, 400, 'invalid_grant', 'unknown, replaced, foreign or expired refresh token');
        deferred = token.deferred;
        if (on(behaviour.rotatesRefreshTokens)) token.current = false;
      } else return oauthError(res, 400, 'unsupported_grant_type');
      const accessToken = randomUUID();
      const identifier = behaviour.identifiers && code?.request.parameters.authorization_details ? (behaviour.identifiers === 'per-session' ? randomUUID() : CONFIGURATION) : undefined;
      const authorizationDetails = identifier ? [{ type: 'openid_credential', credential_configuration_id: CONFIGURATION, credential_identifiers: [identifier] }] : undefined;
      accessTokens.set(accessToken, { jwk, at: clock(), deferred, clientId, ...(identifier ? { identifier } : {}) });
      // A refresh token with the first token response; another one with a refresh response where this Provider rotates.
      const refreshToken = refresh && !on(behaviour.rotatesRefreshTokens) ? undefined : randomUUID();
      if (refreshToken) refreshTokens.set(refreshToken, { clientId, at: clock(), current: true, deferred });
      return sendJson(res, 200, { access_token: accessToken, token_type: 'DPoP', expires_in: LIFETIME.accessToken, ...(refreshToken ? { refresh_token: refreshToken } : {}), ...(authorizationDetails ? { authorization_details: authorizationDetails } : {}) });
    }
    if (path === '/nonce') {
      const cNonce = randomUUID();
      nonces.set(cNonce, clock());
      res.setHeader('Cache-Control', 'no-store');
      return sendJson(res, 200, { c_nonce: cNonce });
    }
    if (path === '/credential') {
      const granted = await authorize(req, res, raw, 'credential');
      if (!granted) return;
      const encrypted = String(req.headers['content-type']).startsWith('application/jwt');
      let body: { credential_configuration_id?: string; credential_identifier?: string; proofs?: { jwt?: string[] }; credential_response_encryption?: { jwk: JsonWebKey & { alg?: string; kid?: string }; enc: string } };
      try {
        body = JSON.parse(encrypted ? decryptJwe(raw, requestKey.privateJwk).plaintext : raw);
      } catch (error) {
        return oauthError(res, 400, 'invalid_credential_request', `the request cannot be read: ${(error as Error).message}`);
      }
      if (behaviour.identifiers) {
        // OpenID4VCI 1.0 section 8.2: one of the two, and only an identifier of the token response.
        if ((body.credential_identifier === undefined) === (body.credential_configuration_id === undefined)) return oauthError(res, 400, 'invalid_credential_request', 'one of credential_identifier and credential_configuration_id');
        if (body.credential_identifier !== undefined && body.credential_identifier !== granted.session.identifier) return oauthError(res, 400, 'unknown_credential_identifier');
      }
      // OpenID4VCI 1.0 sections 8.2 and 10: this Provider refuses a response key that travelled unprotected, and a
      // request in the clear where it requires encryption (the hardened behaviours; both are recorded, not judged).
      if (!encrypted && (body.credential_response_encryption || behaviour.encryptionRequired)) return oauthError(res, 400, 'invalid_encryption_parameters', 'the credential request is not encrypted');
      const encryption = body.credential_response_encryption;
      if (encryption) {
        try {
          createPublicKey({ key: { kty: encryption.jwk.kty, crv: encryption.jwk.crv, x: encryption.jwk.x, y: encryption.jwk.y } as never, format: 'jwk' });
        } catch {
          return oauthError(res, 400, 'invalid_encryption_parameters');
        }
        if (encryption.jwk.alg !== 'ECDH-ES' || encryption.enc !== 'A128GCM') return oauthError(res, 400, 'invalid_encryption_parameters');
      }
      // The `c_nonce` of the key proof: one this Provider issued, within its lifetime (OpenID4VCI 1.0 section 13.8).
      const proof = tryDecode(body.proofs?.jwt?.[0]);
      const issuedAt = nonces.get(String(proof?.payload.nonce));
      if (!proof || issuedAt === undefined) return oauthError(res, 400, 'invalid_proof', 'no key proof over a c_nonce of this Provider');
      if (expired(issuedAt, LIFETIME.cNonce)) return oauthError(res, 400, 'invalid_nonce', 'the c_nonce has expired');
      const holder = proof.header.jwk as JsonWebKey;
      if (granted.session.deferred && on(behaviour.defers)) {
        const transactionId = randomUUID();
        transactions.set(transactionId, { accessToken: granted.accessToken, holder, ready: false, redeemed: false });
        return sendJson(res, 202, { transaction_id: transactionId, interval: 0 });
      }
      const notificationId = randomUUID();
      notificationIds.set(notificationId, granted.accessToken);
      granted.session.served = true;
      const holders = behaviour.batch ? (body.proofs?.jwt ?? []).map((jwt, i) => (behaviour.batch === 'first-key' || i === 0 ? holder : (tryDecode(jwt)?.header.jwk as JsonWebKey))) : [holder];
      const response = JSON.stringify({ credentials: await Promise.all(holders.map(async (key) => ({ credential: await issue(key) }))), notification_id: notificationId });
      if (encryption) {
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/jwt');
        return res.end(encryptJwe(response, encryption.jwk, encryption.enc, encryption.jwk.kid ? { kid: encryption.jwk.kid } : {}));
      }
      return sendJson(res, 200, JSON.parse(response));
    }
    if (path === '/deferred') {
      const granted = await authorize(req, res, raw, 'deferred');
      if (!granted) return;
      const transactionId = (JSON.parse(raw) as { transaction_id?: string }).transaction_id ?? '';
      const transaction = transactions.get(transactionId);
      if (!transaction || (on(behaviour.bindsTransactionToToken) && transaction.accessToken !== granted.accessToken) || transaction.redeemed) return oauthError(res, 400, 'invalid_transaction_id');
      if (!transaction.ready) return behaviour.pending === 'legacy' ? oauthError(res, 400, 'issuance_pending') : sendJson(res, 202, { transaction_id: transactionId, interval: 0 });
      transaction.redeemed = true;
      return sendJson(res, 200, { credentials: [{ credential: await issue(transaction.holder) }] });
    }
    if (path === '/notification') {
      const granted = await authorize(req, res, raw, 'notification');
      if (!granted) return;
      const body = JSON.parse(raw) as { notification_id?: string; event?: string };
      // The hardened behaviour: a `notification_id` belongs to the access token of its credential response.
      if (notificationIds.get(body.notification_id ?? '') !== granted.accessToken) return oauthError(res, 400, 'invalid_notification_id');
      if (!['credential_accepted', 'credential_failure', 'credential_deleted'].includes(body.event ?? '')) return oauthError(res, 400, 'invalid_notification_request');
      res.statusCode = 204;
      return res.end();
    }
    return sendJson(res, 404, { error: 'not_found' });
  });
  base = server.localUrl;

  const adapter: IssuerAdapter = {
    name: 'reference-validator-tokens',
    enrol: async () => undefined,
    setUp: async (env: IssuerTestEnvironment) => {
      const [certificate] = env.credentialSigningCertificates;
      if (!certificate?.privateJwk) throw new Error('the Test Registrar generated no credential signing key');
      const der = (pem: string) => ({ der: new Uint8Array(Buffer.from(pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, ''), 'base64')) });
      signer = {
        chain: certificate.chainPem.map(der),
        key: { privateKey: await crypto.subtle.importKey('jwk', certificate.privateJwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']) },
      } as never;
      const tlWp = env.trustLists.find((list) => list.id === 'TL-WP');
      if (!tlWp) throw new Error('the environment names no TL-WP');
      const loaded = await checkLote(await (await fetch(tlWp.url)).text(), { id: 'TL-WP', url: tlWp.url, loteType: tlWp.loteType, schemeOperatorCertificatePem: tlWp.schemeOperatorCertificatePem });
      if (!loaded.list) throw new Error(`TL-WP does not load: ${JSON.stringify(loaded.checks)}`);
      walletProviders = loaded.list;
    },
    createOffer: async (request) => {
      const id = randomUUID();
      const deferred = request.deferred === true;
      if (request.grant === 'pre-authorized_code') preAuthorizedCodes.set(id, { at: clock(), deferred, redeemed: false });
      else issuerStates.set(id, { deferred });
      const grants = request.grant === 'authorization_code' ? { authorization_code: { issuer_state: id } } : { [PRE_AUTHORIZED]: { 'pre-authorized_code': id } };
      const offer = { credential_issuer: base, credential_configuration_ids: request.configurations, grants };
      if (!request.byReference) return { offer: `openid-credential-offer://?credential_offer=${encodeURIComponent(JSON.stringify(offer))}`, sessionId: id };
      offers.set(id, offer);
      return { offer: `haip-vci://?credential_offer_uri=${encodeURIComponent(`${base}/offers/${id}`)}`, sessionId: id };
    },
    authenticateSubject: async (url) => {
      const query = new URL(url).searchParams;
      const request = pushed.get(query.get('request_uri') ?? '');
      // No valid `request_uri` or `client_id`: no client to redirect to, so an error page (RFC 6749 section 4.1.2.1).
      if (!request) throw new AuthorizationEndpointError(400, 'unknown request_uri');
      if (!query.get('client_id')) throw new AuthorizationEndpointError(400, 'no client_id');
      if (on(behaviour.bindsRequestUriToClient) && query.get('client_id') !== request.clientId) throw new AuthorizationEndpointError(400, 'the request_uri belongs to another client');
      if (request.used || expired(request.at, LIFETIME.requestUri)) throw new AuthorizationEndpointError(400, 'used or expired request_uri');
      request.used = true;
      const code = randomUUID();
      authorizationCodes.set(code, { request, at: clock(), redeemed: false });
      const redirect = `${request.parameters.redirect_uri}?${new URLSearchParams({ code, state: request.parameters.state ?? '', iss: base })}`;
      return behaviour.redirect ? behaviour.redirect(redirect) : redirect;
    },
    completeDeferred: async (transactionId) => {
      const transaction = transactions.get(transactionId);
      if (transaction) transaction.ready = true;
    },
  };
  return {
    adapter,
    /** The origin of the Provider, once the run has set it up. */
    base: () => base,
    stop: () => server.close(),
    /** The clock of the lifetimes moves ahead; no time passes. */
    sleep: async (ms: number) => {
      slept += ms;
    },
  };
}

const seconds = (value: number) => `PT${value}S`;
const ics: IssuerIcs = {
  profiles: ['P-PID', 'P-SD', 'P-PA', 'P-AC', 'P-DB', 'P-ENC', 'P-DEF', 'P-NOT', 'P-REISS', 'P-DPN'],
  items: {
    'ICS-02.SD': CONFIGURATION,
    'ICS-03.tx_code': 'without',
    'ICS-03.authorization_code_lifetime': seconds(LIFETIME.authorizationCode),
    'ICS-09': 'Yes',
    'ICS-10': 'Yes',
    'ICS-11': 'Yes',
    'ICS-12': 'Yes',
    'ICS-13.dpop_nonce': 'No',
    'ICS-13.nonce_endpoint': 'Yes',
    'ICS-14.T_skew': seconds(SKEW),
    'ICS-14.pre_authorized_code': seconds(LIFETIME.preAuthorizedCode),
    'ICS-14.access_token': seconds(LIFETIME.accessToken),
    'ICS-14.refresh_token': seconds(LIFETIME.refreshToken),
    'ICS-14.c_nonce': seconds(LIFETIME.cNonce),
    'ICS-18': 'reject',
  },
};

let reportDir: string;

beforeAll(async () => {
  reportDir = await mkdtemp(join(tmpdir(), 'issuer-token-run-'));
});

afterAll(async () => {
  await rm(reportDir, { recursive: true, force: true });
});

async function run(behaviour: Behaviour, only: string[], declared: IssuerIcs = ics): Promise<IssuerRunReport> {
  const provider = await startValidatingProvider(behaviour);
  try {
    // An ICS value that names the Provider (`{base}`) gets its origin.
    const items = Object.fromEntries(Object.entries(declared.items).map(([key, value]) => [key, typeof value === 'string' ? value.replace('{base}', provider.base()) : value]));
    const { report } = await runIssuerConformance({ adapter: provider.adapter, ics: { ...declared, items }, definitions: issuerDefinitions, only, reportDir, harnessHost: '127.0.0.1', maxWaitSeconds: 600, sleep: provider.sleep });
    expect(report.run.error).toBeUndefined();
    return report;
  } finally {
    await provider.stop();
  }
}

const resultOf = (report: IssuerRunReport, id: string, variant = 'SD+PA') => {
  const result = report.results.find((r) => r.testCase === id && r.variant === variant);
  if (!result) throw new Error(`${id} [${variant}] is not in the report`);
  return result;
};
const steps = (result: IssuerTestCaseRecord) => result.steps.map((s) => `${s.verdict}: ${s.reason}`);
const describeResult = (result: IssuerTestCaseRecord) => `${result.testCase} [${result.variant}] ${result.verdict} ${result.reason ?? ''}\n${steps(result).join('\n')}`;

const TB = 'PP_WS_SM_TokenBinding_';
const DEF = 'PP_WS_IA_Deferred_';
const NOT = 'PP_WS_IA_Notification_';
const REI = 'PP_WS_IA_Reissuance_';
const AC = 'PP_WS_IA_AuthorizationCode_';
const PA = 'PP_WS_IA_PreAuthorized_';
const CONTROL = 'PP_WS_IA_MainInteraction_001';

/** The test cases of catalogue section 8.6, and the earlier ones whose waits it changed. */
const SECTION_8_6 = [
  ...['008_UF', '009_UF', '010_UF', '011_UF', '012_UF'].map((n) => `${TB}${n}`),
  ...['004_UF', '005_UF'].map((n) => `${DEF}${n}`),
  ...['004_UF', '005_UF'].map((n) => `${NOT}${n}`),
  ...['006_UF', '007_UF', '008_UF', '009_UF'].map((n) => `${REI}${n}`),
  ...['002_UF', '008_UF', '009_UF', '010'].map((n) => `${AC}${n}`),
  `${PA}005_UF`,
  'PP_WS_SM_ProofOfPossession_015_UF',
  'PP_WS_SH_Encryption_004_UF',
  'PP_WS_MS_Metadata_014',
  'PP_WS_MS_Offer_005',
];
const WAITS = [`${TB}007_UF`, `${AC}004_UF`, `${PA}003_UF`];

const rejectedAt = (request: string, status: number, error: string) => `PASS: rejected at ${request}: HTTP ${status}, error ${error}`;

describe('the token, DPoP and grant test cases against a Provider that decides with the reference validator', () => {
  let report: IssuerRunReport;

  beforeAll(async () => {
    report = await run({}, [...SECTION_8_6, ...WAITS]);
  }, 600_000);

  it('passes every test case of catalogue section 8.6, and no step is left out', () => {
    const selected = report.results.filter((r) => [...SECTION_8_6, ...WAITS].includes(r.testCase));
    expect(selected.filter((r) => r.verdict !== 'PASS').map(describeResult)).toEqual([]);
    // Every test case ran in its variants: the pushed authorization request exists in the authorization code flow only.
    expect(selected.map((r) => `${r.testCase} [${r.variant}]`).sort()).toEqual(
      [
        ...[...SECTION_8_6, ...WAITS].filter((id) => !id.startsWith(AC) && id !== `${TB}012_UF` && id !== 'PP_WS_MS_Metadata_014' && id !== 'PP_WS_MS_Offer_005').map((id) => `${id} [SD+PA]`),
        ...[...SECTION_8_6, ...WAITS].filter((id) => id.startsWith(AC) || id === `${TB}012_UF`).map((id) => `${id} [SD+AC]`),
        'PP_WS_MS_Metadata_014 [default]',
        'PP_WS_MS_Offer_005 [SD+PA]',
        'PP_WS_MS_Offer_005 [SD+AC]',
      ].sort(),
    );
    // Only one step does not apply to this Provider: it does not require encrypted credential requests.
    const skipped = selected.flatMap((r) => r.steps.filter((s) => s.verdict === 'NOT APPLICABLE').map((s) => `${r.testCase} step ${s.step}: ${s.reason}`));
    expect(skipped).toEqual([expect.stringMatching(/^PP_WS_SH_Encryption_004_UF step 3: the Credential Issuer metadata does not require encrypted credential requests/)]);
  });

  it('judges the access token at the request that presents it: absent (no error object needed), unknown, changed, foreign, expired', () => {
    expect(steps(resultOf(report, `${TB}008_UF`))).toEqual([
      'PASS: rejected at credential: HTTP 401 (no error object, which this step does not require)',
      rejectedAt('credential', 401, 'invalid_token'),
      rejectedAt('credential', 401, 'invalid_token'),
      expect.stringMatching(/^PASS: token-dpop-bound passed/),
      rejectedAt('credential', 401, 'invalid_token'),
      // Catalogue section 8.8: the access token in the query of the request URL is no access token presented.
      'PASS: rejected at credential: HTTP 401 (no error object, which this step does not require)',
    ]);
    const inQuery = resultOf(report, `${TB}008_UF`).steps[5].exchanges.find((e) => e.step === 'credential')?.request;
    expect(new URL(inQuery?.url ?? '').searchParams.get('access_token')).toMatch(/^[0-9a-f-]{36}$/);
    expect(Object.keys(inQuery?.headers ?? {}).map((name) => name.toLowerCase())).not.toContain('authorization');
    // `CW-2` sent no credential request: its access token was unused when `CW-1` presented it.
    expect(resultOf(report, `${TB}008_UF`).steps[3].exchanges.some((e) => e.step === 'credential')).toBe(false);
    // The DPoP proof is the valid one for the value the request presents: only the token differs.
    const random = resultOf(report, `${TB}008_UF`).steps[1].exchanges.find((e) => e.step === 'credential')?.request.headers ?? {};
    expect(random.authorization).toMatch(/^DPoP [A-Za-z0-9_-]{43}$/);
    const deferred = steps(resultOf(report, `${DEF}004_UF`));
    expect(deferred.slice(1, 4)).toEqual(['PASS: rejected at deferred: HTTP 401 (no error object, which this step does not require)', rejectedAt('deferred', 401, 'invalid_token'), rejectedAt('deferred', 401, 'invalid_token')]);
    expect(deferred[4]).toMatch(/^PASS: rejected at deferred: HTTP 401, error invalid_token; waited 125 s after the token response \(expires_in 60 s, T_skew 5 s, margin 60 s\) before the deferred credential request; the adapter completed the deferred issuance before the deferred credential request, so a Provider that accepts the request answers it with the credential$/);
    const notification = steps(resultOf(report, `${NOT}004_UF`));
    expect(notification.slice(2, 5)).toEqual(['PASS: rejected at notification: HTTP 401 (no error object, which this step does not require)', rejectedAt('notification', 401, 'invalid_token'), rejectedAt('notification', 401, 'invalid_token')]);
    // The `notification_id` of another session: recorded, whatever the Provider answers.
    expect(notification[6]).toBe('PASS: recorded: no credential; notification HTTP 400 error invalid_notification_id');
    expect(resultOf(report, `${NOT}004_UF`).steps[6].walletUnit).toBe('CW-2');
    expect(notification[7]).toMatch(/^PASS: rejected at notification: HTTP 401, error invalid_token; sent 125 s after the token response of step 1/);
    expect(steps(resultOf(report, `${TB}007_UF`))[0]).toMatch(/^PASS: rejected at credential: HTTP 401, error invalid_token; waited 125 s after the token response/);
  });

  it('rejects a DPoP proof that does not check, at every endpoint that takes one', () => {
    expect(steps(resultOf(report, `${TB}009_UF`))).toEqual(Array(6).fill(rejectedAt('credential', 401, 'invalid_dpop_proof')));
    expect(steps(resultOf(report, `${TB}010_UF`))).toEqual(Array(3).fill(rejectedAt('credential', 401, 'invalid_dpop_proof')));
    const token = steps(resultOf(report, `${TB}011_UF`));
    expect(token.slice(0, 3)).toEqual(Array(3).fill(rejectedAt('token', 400, 'invalid_dpop_proof')));
    expect(token[4]).toBe('PASS: recorded: no credential; token HTTP 400 error invalid_dpop_proof');
    for (const step of resultOf(report, `${TB}011_UF`).steps.filter((s) => s.fault)) expect(step.token).toBeUndefined();
    // At the pushed authorization request the fault is judged there, and the code is bound to its DPoP key.
    expect(steps(resultOf(report, `${TB}012_UF`, 'SD+AC'))).toEqual([rejectedAt('par', 400, 'invalid_dpop_proof'), rejectedAt('par', 400, 'invalid_dpop_proof'), rejectedAt('token', 400, 'invalid_grant')]);
    expect(steps(resultOf(report, `${DEF}005_UF`)).slice(1)).toEqual(['invalid_dpop_proof', 'invalid_token', 'invalid_dpop_proof', 'invalid_dpop_proof', 'invalid_dpop_proof', 'invalid_dpop_proof'].map((code) => rejectedAt('deferred', 401, code)));
    const notification = steps(resultOf(report, `${NOT}005_UF`));
    expect(notification.slice(2, 8)).toEqual(['invalid_dpop_proof', 'invalid_token', 'invalid_dpop_proof', 'invalid_dpop_proof', 'invalid_dpop_proof', 'invalid_dpop_proof'].map((code) => rejectedAt('notification', 401, code)));
    expect(notification[8]).toBe('PASS: recorded: no credential; notification HTTP 401 error invalid_dpop_proof');
    // The replayed proof is the one of step 2, byte for byte.
    const sent = (step: number) => resultOf(report, `${NOT}005_UF`).steps[step].exchanges.find((e) => e.step === 'notification')?.request.headers.DPoP;
    expect(sent(8)).toBe(sent(1));
  });

  it('judges the refresh request: its refresh token, its client authentication and its DPoP proof', () => {
    expect(steps(resultOf(report, `${REI}006_UF`))).toEqual([
      expect.stringMatching(/^PASS: issued 1 credential/),
      rejectedAt('refresh', 400, 'invalid_grant'),
      expect.stringMatching(/^PASS: issued 1 credential/),
      expect.stringMatching(/^PASS: issued 1 credential/),
      expect.stringMatching(/^PASS: rejected at refresh: HTTP 400, error invalid_grant; sent 365 s after the token response of step 4 \(refresh token lifetime 300 s, T_skew 5 s, margin 60 s\)$/),
    ]);
    // This Provider replaces the refresh token and refuses the one it replaced: recorded.
    expect(steps(resultOf(report, `${REI}007_UF`))[2]).toBe('PASS: recorded: no credential; refresh HTTP 400 error invalid_grant');
    expect(steps(resultOf(report, `${REI}008_UF`)).slice(1, 3)).toEqual(Array(2).fill(rejectedAt('refresh', 401, 'invalid_client')));
    // The valid refresh after the faulty ones: the refresh token was in force throughout.
    expect(steps(resultOf(report, `${REI}008_UF`))[3]).toMatch(/^PASS: issued 1 credential/);
    const dpop = steps(resultOf(report, `${REI}009_UF`));
    expect(dpop.slice(1, 4)).toEqual(Array(3).fill(rejectedAt('refresh', 400, 'invalid_dpop_proof')));
    expect(dpop[4]).toMatch(/^PASS: issued 1 credential/);
    expect(dpop[5]).toBe('PASS: recorded: no credential; refresh HTTP 400 error invalid_dpop_proof');
  });

  it('judges codes and the request_uri at the request that carries them, and waits lifetimes out with the declared tolerance', () => {
    expect(steps(resultOf(report, `${AC}008_UF`, 'SD+AC'))).toEqual(Array(2).fill(rejectedAt('token', 400, 'invalid_grant')));
    // 30 s declared (ICS-03.authorization_code_lifetime), 5 s T_skew, 60 s margin.
    expect(resultOf(report, `${AC}008_UF`, 'SD+AC').steps[1].exchanges.map((e) => e.step)).toEqual(['metadata', 'metadata', 'metadata-jwt', 'par', 'authorization', 'token']);
    expect(steps(resultOf(report, `${AC}009_UF`, 'SD+AC'))).toEqual(Array(3).fill('PASS: rejected at authorization: HTTP 400 (error page)'));
    const sent = resultOf(report, `${AC}009_UF`, 'SD+AC').steps.map((s) => new URL(s.exchanges.find((e) => e.step === 'authorization')?.request.url ?? '').searchParams);
    expect(sent[0].get('request_uri')).toMatch(/^urn:ietf:params:oauth:request_uri:[A-Za-z0-9_-]{43}$/);
    expect(sent[1].get('client_id')).toBe('wallet-unit-cw-2');
    expect(sent[2].has('client_id')).toBe(false);
    // PKCE without a method defaults to plain: refused at the pushed authorization request.
    expect(steps(resultOf(report, `${AC}002_UF`, 'SD+AC'))).toEqual(Array(3).fill(rejectedAt('par', 400, 'invalid_request')));
    expect(steps(resultOf(report, `${PA}005_UF`))).toEqual([rejectedAt('token', 400, 'invalid_grant')]);
    // The earlier expiry steps now run within a practical wait limit.
    expect(steps(resultOf(report, `${AC}004_UF`, 'SD+AC'))[2]).toBe('PASS: rejected at authorization: HTTP 400 (error page)');
    expect(steps(resultOf(report, `${PA}003_UF`))).toEqual([rejectedAt('token', 400, 'invalid_grant')]);
  });

  it('issues for a request by scope alone, and finds a scope for every configuration and one offer parameter in the link', () => {
    const byScope = resultOf(report, `${AC}010`, 'SD+AC');
    expect(steps(byScope)[0]).toMatch(/^PASS: issued 1 credential/);
    const par = new URLSearchParams(byScope.steps[0].exchanges.find((e) => e.step === 'par')?.request.body);
    expect([par.get('scope'), par.get('authorization_details')]).toEqual([SCOPE, null]);
    expect(steps(resultOf(report, 'PP_WS_MS_Metadata_014', 'default'))).toEqual([`PASS: metadata-scope: ${CONFIGURATION}: ${SCOPE}`]);
    const offer = steps(resultOf(report, 'PP_WS_MS_Offer_005'));
    expect(offer[0]).toMatch(/^PASS: offer-link: credential_offer only; scheme openid-credential-offer:\/\/ recorded \(registered by OpenID4VCI 1\.0 Appendix G\.7\.1\)$/);
    expect(offer[1]).toMatch(/^PASS: offer-link: credential_offer_uri \(https\) only; scheme haip-vci:\/\/ recorded \(HAIP 1\.0 section 4\.2 \(MAY be supported\)\)$/);
  });

  it('rejects a request JWE that does not decrypt, and records the requests in the clear and the old c_nonce', () => {
    const encryption = resultOf(report, 'PP_WS_SH_Encryption_004_UF');
    expect(encryption.control).toEqual({ id: 'PP_WS_SH_Encryption_001', verdict: 'PASS' });
    expect(steps(encryption).slice(0, 2)).toEqual([rejectedAt('credential', 400, 'invalid_credential_request'), 'PASS: recorded: no credential; credential HTTP 400 error invalid_encryption_parameters']);
    const requests = encryption.steps.slice(0, 2).map((s) => s.exchanges.find((e) => e.step === 'credential')?.request);
    expect(requests.map((r) => r?.headers['content-type'])).toEqual(['application/jwt', 'application/json']);
    expect(requests[1]?.body).toContain('credential_response_encryption');
    const nonce = resultOf(report, 'PP_WS_SM_ProofOfPossession_015_UF');
    expect(steps(nonce)).toEqual(['PASS: recorded: no credential; credential HTTP 400 error invalid_nonce; waited 185 s after the nonce response (c_nonce lifetime 120 s, T_skew 5 s, margin 60 s)']);
    // The nonce is fetched before the token request, so the access token is fresh when the old nonce is used.
    expect(nonce.steps[0].exchanges.map((e) => e.step)).toEqual(['metadata', 'metadata', 'nonce', 'token', 'credential']);
  });
});

describe('Providers that leave a check out fail the test case that is about it', () => {
  it('no DPoP check at the token, refresh and pushed authorization request endpoints', async () => {
    const report = await run({ checksDpopAtAuthorizationServer: false }, [`${TB}011_UF`, `${TB}012_UF`, `${REI}009_UF`]);
    expect(resultOf(report, `${TB}011_UF`).steps.map((s) => s.verdict)).toEqual(['PASS', 'FAIL', 'FAIL', 'PASS', 'PASS']);
    expect(steps(resultOf(report, `${TB}011_UF`))[1]).toMatch(/^FAIL: the Provider issued an access token although the token request carried the fault/);
    // The replayed proof is accepted and recorded.
    expect(steps(resultOf(report, `${TB}011_UF`))[4]).toBe('PASS: recorded: the Provider accepted the token request (HTTP 200)');
    // The pushed authorization request is accepted with a proof for another method; the grant goes on.
    expect(resultOf(report, `${TB}012_UF`, 'SD+AC').steps.map((s) => s.verdict)).toEqual(['FAIL', 'FAIL', 'PASS']);
    expect(steps(resultOf(report, `${TB}012_UF`, 'SD+AC'))[0]).toMatch(/^FAIL: the Provider issued an access token although the par request carried the fault; the flow ended at token HTTP 200/);
    // The refresh with a proof for another method is served and replaces the refresh token of step 1, so the later steps,
    // which carry that token, cannot pass either: the valid refresh of step 5 shows it.
    expect(resultOf(report, `${REI}009_UF`).steps.map((s) => s.verdict)).toEqual(['PASS', 'PASS', 'FAIL', 'FAIL', 'FAIL', 'INCONCLUSIVE']);
    expect(steps(resultOf(report, `${REI}009_UF`))[2]).toMatch(/^FAIL: the Provider issued an access token although the refresh request carried the fault/);
  }, 120_000);

  it('an access token issued without a DPoP proof, and a code not bound to the DPoP key of the pushed request', async () => {
    const report = await run({ requiresDpop: false, bindsCodeToDpopKey: false }, [`${TB}011_UF`, `${TB}012_UF`]);
    expect(steps(resultOf(report, `${TB}011_UF`))[0]).toMatch(/^FAIL: the Provider issued an access token although the token request carried the fault/);
    expect(steps(resultOf(report, `${TB}012_UF`, 'SD+AC'))[2]).toMatch(/^FAIL: the Provider issued an access token although the token request carried the fault/);
  }, 120_000);

  it('no DPoP check at the deferred credential endpoint and the notification endpoint', async () => {
    const report = await run({ checksDpopAtEveryResource: false }, [`${DEF}004_UF`, `${DEF}005_UF`, `${NOT}005_UF`]);
    // The access token is still required there.
    expect(resultOf(report, `${DEF}004_UF`).verdict).toBe('PASS');
    expect(resultOf(report, `${DEF}005_UF`).steps.map((s) => s.verdict)).toEqual(['PASS', 'FAIL', 'FAIL', 'FAIL', 'FAIL', 'FAIL', 'FAIL']);
    expect(steps(resultOf(report, `${DEF}005_UF`))[1]).toMatch(/^FAIL: the Provider issued 1 credential/);
    expect(resultOf(report, `${NOT}005_UF`).steps.map((s) => s.verdict)).toEqual(['PASS', 'PASS', 'FAIL', 'FAIL', 'FAIL', 'FAIL', 'FAIL', 'FAIL', 'PASS']);
    expect(steps(resultOf(report, `${NOT}005_UF`))[2]).toBe('FAIL: the Provider did not reject the request: notification HTTP 204');
  }, 120_000);

  it('nothing expires', async () => {
    const report = await run({ expires: false }, [`${AC}008_UF`, `${DEF}004_UF`, `${NOT}004_UF`, `${REI}006_UF`, 'PP_WS_SM_ProofOfPossession_015_UF']);
    expect(resultOf(report, `${AC}008_UF`, 'SD+AC').steps.map((s) => s.verdict)).toEqual(['PASS', 'FAIL']);
    expect(resultOf(report, `${DEF}004_UF`).steps.map((s) => s.verdict)).toEqual(['PASS', 'PASS', 'PASS', 'PASS', 'FAIL']);
    expect(resultOf(report, `${NOT}004_UF`).steps.at(-1)?.verdict).toBe('FAIL');
    expect(resultOf(report, `${REI}006_UF`).steps.at(-1)?.verdict).toBe('FAIL');
    // The lifetime of a c_nonce is the Provider's to set (OpenID4VCI 1.0 section 13.8): accepted, and recorded.
    expect(steps(resultOf(report, 'PP_WS_SM_ProofOfPossession_015_UF'))[0]).toMatch(/^PASS: recorded: the Provider issued 1 credential\(s\), bound to 1 distinct key\(s\); waited 185 s after the nonce response/);
  }, 120_000);

  // Review of 2026-12-18 (ISO-1): the one faulty deferred credential request of these steps is sent while the issuance
  // is complete, so a Provider that answers a pending transaction with an error has no second reason to refuse it.
  it('an expired or foreign access token at the deferred credential endpoint, at a Provider that answers a pending poll with HTTP 400 issuance_pending', async () => {
    const ignoring = await run({ expires: false, bindsTransactionToToken: false, pending: 'legacy' }, [`${DEF}003_UF`, `${DEF}004_UF`]);
    expect(resultOf(ignoring, `${DEF}003_UF`).steps.map((s) => s.verdict)).toEqual(['PASS', 'FAIL']);
    expect(steps(resultOf(ignoring, `${DEF}003_UF`))[1]).toMatch(/^FAIL: the Provider did not reject the request: deferred HTTP 200; the adapter completed the deferred issuance before the deferred credential request/);
    expect(resultOf(ignoring, `${DEF}004_UF`).steps.map((s) => s.verdict)).toEqual(['PASS', 'PASS', 'PASS', 'PASS', 'FAIL']);
    expect(steps(resultOf(ignoring, `${DEF}004_UF`))[4]).toMatch(/^FAIL: the Provider did not reject the request: deferred HTTP 200; waited 125 s/);
    // The same Provider with both checks passes: the pre-1.0 answer to a pending poll is not what these test cases judge.
    const checking = await run({ pending: 'legacy' }, [`${DEF}002_UF`, `${DEF}003_UF`, `${DEF}004_UF`, `${DEF}005_UF`]);
    for (const id of ['002_UF', '003_UF', '004_UF', '005_UF']) expect(resultOf(checking, `${DEF}${id}`).verdict, describeResult(resultOf(checking, `${DEF}${id}`))).toBe('PASS');
    expect(steps(resultOf(checking, `${DEF}003_UF`))[1]).toMatch(/^PASS: rejected at deferred: HTTP 400, error invalid_transaction_id/);
  }, 120_000);

  // Review of 2026-12-18 (ISO-2): no deferred response, so the request that carries the fault is never sent.
  it('a Provider that answers the credential request at once leaves the negatives of the deferred credential endpoint INCONCLUSIVE', async () => {
    const report = await run({ defers: false }, [`${DEF}002_UF`, `${DEF}003_UF`, `${DEF}004_UF`, `${DEF}005_UF`]);
    for (const id of ['002_UF', '003_UF', '004_UF', '005_UF']) {
      const result = resultOf(report, `${DEF}${id}`);
      expect(result.steps.map((s) => s.verdict), describeResult(result)).toEqual(['PASS', ...Array(result.steps.length - 1).fill('INCONCLUSIVE')]);
      expect(result.verdict).toBe('INCONCLUSIVE');
    }
    expect(steps(resultOf(report, `${DEF}002_UF`))[1]).toBe('INCONCLUSIVE: the Provider issued 1 credential(s) before the deferred request that carries the fault was sent: the flow ended at credential HTTP 200');
    expect(steps(resultOf(report, `${DEF}002_UF`))[2]).toBe('INCONCLUSIVE: the credential request of step 1 was not answered with a deferred response (HTTP 202 with transaction_id), so there is no transaction_id to redeem again');
  }, 120_000);

  it('a request_uri any client may use, and a refresh without client authentication', async () => {
    const report = await run({ bindsRequestUriToClient: false, authenticatesRefresh: false }, [`${AC}009_UF`, `${REI}008_UF`]);
    expect(resultOf(report, `${AC}009_UF`, 'SD+AC').steps.map((s) => s.verdict)).toEqual(['PASS', 'FAIL', 'PASS']);
    // The refresh requests without client authentication were served and used up the refresh token of step 1.
    expect(resultOf(report, `${REI}008_UF`).steps.map((s) => s.verdict)).toEqual(['PASS', 'FAIL', 'FAIL', 'FAIL']);
    expect(steps(resultOf(report, `${REI}008_UF`))[1]).toMatch(/^FAIL: the Provider issued an access token although the refresh request carried the fault/);
  }, 120_000);

  it('an access token that is not bound to its DPoP key, at a Provider that serves one credential request per access token', async () => {
    // The access token of `CW-2` is unused when `CW-1` presents it (step 4 stops after the token response), so the single
    // use of an access token gives this Provider no second reason to refuse step 5: it issues, and the step fails.
    const report = await run({ bindsAccessTokenToKey: false, oneCredentialPerAccessToken: true }, [`${TB}008_UF`]);
    expect(resultOf(report, `${TB}008_UF`).steps.map((s) => s.verdict)).toEqual(['PASS', 'PASS', 'PASS', 'PASS', 'FAIL', 'PASS']);
    expect(steps(resultOf(report, `${TB}008_UF`))[4]).toMatch(/^FAIL: the Provider issued 1 credential/);
    // With the binding checked, the single use changes nothing.
    const bound = await run({ oneCredentialPerAccessToken: true }, [`${TB}008_UF`]);
    expect(resultOf(bound, `${TB}008_UF`).verdict).toBe('PASS');
  }, 120_000);

  it('a code_challenge without a method taken as plain', async () => {
    // The challenge of the step is the verifier itself, so this Provider finds the verifier right and issues a token.
    const report = await run({ pkceDefaultsToPlain: true }, [`${AC}002_UF`]);
    expect(resultOf(report, `${AC}002_UF`, 'SD+AC').steps.map((s) => s.verdict)).toEqual(['PASS', 'PASS', 'FAIL']);
    expect(steps(resultOf(report, `${AC}002_UF`, 'SD+AC'))[2]).toMatch(/^FAIL: the Provider issued 1 credential/);
    const par = new URLSearchParams(resultOf(report, `${AC}002_UF`, 'SD+AC').steps[2].exchanges.find((e) => e.step === 'par')?.request.body);
    expect([par.get('code_challenge_method'), par.get('code_challenge')?.length]).toEqual([null, 43]);
  }, 120_000);

  it('a Provider that does not rotate refresh tokens leaves the step with the replaced one NOT APPLICABLE; one that tracks no jti has the replays recorded', async () => {
    const report = await run({ rotatesRefreshTokens: false, tracksJti: false }, [`${REI}007_UF`, `${REI}009_UF`, `${NOT}005_UF`]);
    expect(resultOf(report, `${REI}007_UF`).steps.map((s) => s.verdict)).toEqual(['PASS', 'PASS', 'NOT APPLICABLE']);
    expect(resultOf(report, `${REI}007_UF`).steps[2].reason).toMatch(/returned no other refresh token: the Provider does not rotate refresh tokens/);
    expect(steps(resultOf(report, `${REI}009_UF`))[5]).toBe('PASS: recorded: the Provider accepted the refresh request (HTTP 200)');
    expect(steps(resultOf(report, `${NOT}005_UF`))[8]).toBe('PASS: recorded: the Provider accepted the notification request (HTTP 204)');
  }, 120_000);

  it('scope: a configuration without one, a Provider that does not serve it, and one that declares so', async () => {
    const absent = await run({ scope: 'absent' }, [`${AC}010`, 'PP_WS_MS_Metadata_014']);
    expect(resultOf(absent, 'PP_WS_MS_Metadata_014', 'default').verdict).toBe('FAIL');
    expect(resultOf(absent, `${AC}010`, 'SD+AC')).toMatchObject({ verdict: 'NOT APPLICABLE' });
    expect(resultOf(absent, `${AC}010`, 'SD+AC').steps[0].reason).toMatch(/gives no scope for the credential configuration .* \(the check metadata-scope of PP_WS_MS_Metadata_014 fails for it\)/);
    const unserved = await run({ scope: 'advertised-only' }, [`${AC}010`]);
    // The wallet requests by `scope`, so the positive control shows it, and the test cases behind it are not executed.
    expect(steps(resultOf(unserved, CONTROL, 'SD+AC'))[0]).toMatch(/^FAIL: no credential was issued: par HTTP 400 error invalid_authorization_details/);
    expect(resultOf(unserved, `${AC}010`, 'SD+AC').verdict).toBe('INCONCLUSIVE');
    const declared = await run({ scope: 'advertised-only' }, [`${AC}010`], { ...ics, items: { ...ics.items, 'ICS-03.scope': 'No' } });
    expect(resultOf(declared, `${AC}010`, 'SD+AC').steps[0]).toMatchObject({ verdict: 'NOT APPLICABLE', reason: expect.stringContaining('ICS-03.scope No') });
    // Without a `scope` to request by, or with a Provider that declares it serves none, the wallet asks by `authorization_details`.
    for (const report of [absent, declared]) {
      const control = resultOf(report, CONTROL, 'SD+AC');
      expect(control.verdict, describeResult(control)).toBe('PASS');
      const par = new URLSearchParams(control.steps[0].exchanges.find((e) => e.step === 'par')?.request.body);
      expect([par.get('scope'), JSON.parse(par.get('authorization_details') ?? '[]')]).toEqual([null, [{ type: 'openid_credential', credential_configuration_id: CONFIGURATION }]]);
    }
  }, 120_000);

  // The run against EUDIPLO of 2026-12-29: a faulty credential request went out in a session authorized by `scope`, which has
  // no `credential_identifiers`, so that the identifier of the other session was no foreign one to the Provider.
  it.each(['per-session', 'configuration-id'] as const)('credential_identifiers (%s): a step about them requests by authorization_details, a faulty one too', async (identifiers) => {
    const CE = 'PP_WS_MS_CredentialEndpoint_';
    const report = await run({ identifiers }, [`${CE}002`, `${CE}005_UF`, `${CE}006_UF`]);
    const variant = 'SD+AC';
    expect(resultOf(report, `${CE}002`, variant).verdict).toBe('PASS');
    const both = resultOf(report, `${CE}005_UF`, variant).steps;
    expect(both.map((s) => `${s.verdict}: ${s.reason}`)).toEqual(Array(2).fill('PASS: rejected at credential: HTTP 400, error invalid_credential_request'));
    const foreign = resultOf(report, `${CE}006_UF`, variant).steps[0];
    if (identifiers === 'per-session') expect(`${foreign.verdict}: ${foreign.reason}`).toBe('PASS: rejected at credential: HTTP 400, error unknown_credential_identifier');
    // The identifier of the other session is one of this session as well: nothing faulty can be sent.
    else expect(foreign).toMatchObject({ verdict: 'NOT APPLICABLE', reason: expect.stringContaining('is also one of this token response') });
    for (const step of [both[0], foreign]) {
      const par = new URLSearchParams(step.exchanges.find((e) => e.step === 'par')?.request.body);
      expect([par.has('scope'), par.has('authorization_details')]).toEqual([false, true]);
    }
  }, 120_000);

  // A Provider that declares it serves no request by `scope` is not sent one with a faulty credential request either.
  it('ICS-03.scope No holds for the steps with a faulty credential request', async () => {
    const CE = 'PP_WS_MS_CredentialEndpoint_003_UF';
    const report = await run({ scope: 'advertised-only' }, [CE], { ...ics, items: { ...ics.items, 'ICS-03.scope': 'No' } });
    const par = resultOf(report, CE, 'SD+AC').steps[0].exchanges.find((e) => e.step === 'par');
    expect(par?.response?.status).toBe(201);
    expect(new URLSearchParams(par?.request.body).has('authorization_details')).toBe(true);
  }, 120_000);

  it.each(['endpoint', 'header'] as const)('a Provider that requires an attestation challenge, given at the %s: valid flows pass, and a fault is judged behind the challenge', async (challenge) => {
    const CA = 'PP_WS_SM_ClientAttestation_';
    const selected = [`${AC}010`, `${AC}002_UF`, `${TB}012_UF`, `${CA}008_UF`, `${CA}009_UF`, `${REI}006_UF`, `${REI}007_UF`];
    const report = await run({ challenge }, selected);
    expect(report.results.filter((r) => r.verdict !== 'PASS' && r.variant.startsWith('SD')).map(describeResult)).toEqual([]);
    expect(new Set(report.results.filter((r) => r.verdict === 'PASS').map((r) => r.testCase))).toEqual(new Set([CONTROL, ...selected]));
    const requests = (variant: string) => resultOf(report, CONTROL, variant).steps[0].exchanges.map((e) => `${e.step} ${e.response?.status}`).filter((e) => /^(challenge|par|token)/.test(e));
    if (challenge === 'endpoint') {
      // Each PoP has a challenge of its own, fetched before the request: nothing is refused.
      expect(requests('SD+PA')).toEqual(['challenge 200', 'token 200']);
      expect(requests('SD+AC')).toEqual(['challenge 200', 'par 201', 'challenge 200', 'token 200']);
    } else {
      // The first PoP carries none, the next one the challenge already used: one retry each, with the fresh one.
      expect(requests('SD+AC')).toEqual(['par 400', 'par 201', 'token 400', 'token 200']);
    }
    // The faulty PoP carries a valid challenge: the rejection is the one of the fault.
    const faulty = resultOf(report, `${CA}008_UF`, 'SD+PA').steps[0];
    expect(faulty.reason).toBe('rejected at token: HTTP 401, error invalid_client');
  }, 120_000);

  it('a Provider that requires encrypted requests gets the request in the clear, recorded', async () => {
    const report = await run({ encryptionRequired: true }, ['PP_WS_SH_Encryption_004_UF']);
    // The positive control of the test case sends an encrypted request, which this Provider serves.
    expect(resultOf(report, 'PP_WS_SH_Encryption_001').verdict).toBe('PASS');
    expect(steps(resultOf(report, 'PP_WS_SH_Encryption_004_UF'))[2]).toBe('PASS: recorded: no credential; credential HTTP 400 error invalid_encryption_parameters');
  }, 120_000);
});

// Catalogue section 8.7: what a Provider emits.
describe('the token response, the error responses and the published Type Metadata (catalogue section 8.7)', () => {
  const TOKEN = `${TB}013`;
  const ERRORS = 'PP_WS_SH_Encoding_006_UF';
  const DM = 'PP_WS_DM_PidSdJwt_';
  const TYPE_METADATA = ['007', '008', '009', '010'].map((n) => `${DM}${n}`);
  /** The answer of a path, changed; every other answer as the Provider gives it. */
  const on = (path: string, change: (answer: Answer) => Answer | void, when: (answer: Answer) => boolean = () => true) => ({
    rewrite: (at: string, answer: Answer) => (at === path && when(answer) ? (change(answer) ?? answer) : answer),
  });
  const body = (answer: Answer, change: (json: Record<string, unknown>) => unknown) => {
    const json = JSON.parse(answer.body) as Record<string, unknown>;
    answer.body = JSON.stringify(change(json) ?? json);
  };
  const ok = (answer: Answer) => answer.status === 200;
  const refused = (answer: Answer) => answer.status >= 400;

  it('passes against the Provider as it is, and the Type Metadata test cases do not apply to its URN type', async () => {
    const report = await run({}, [TOKEN, ERRORS, `${AC}007`, 'PP_WS_MS_Metadata_010', ...TYPE_METADATA]);
    expect(report.results.filter((r) => !['PASS', 'NOT APPLICABLE'].includes(r.verdict)).map(describeResult)).toEqual([]);
    expect(steps(resultOf(report, TOKEN))[0]).toMatch(/^PASS: token-response passed \(token response: application\/json, Cache-Control no-store, token_type DPoP, access token of 36 characters, expires_in 60, refresh token of 36 characters; no Pragma: no-cache \(recorded\)\)$/);
    expect(resultOf(report, TOKEN, 'SD+AC').verdict).toBe('PASS');
    expect(steps(resultOf(report, ERRORS))).toEqual([
      'PASS: error-response passed (token HTTP 400, error invalid_dpop_proof)',
      'PASS: error-response passed (credential HTTP 401; WWW-Authenticate challenge(s) DPoP (recorded))',
      'PASS: error-response passed (credential HTTP 400, error invalid_credential_request)',
    ]);
    expect(steps(resultOf(report, `${AC}007`, 'SD+AC'))[0]).toBe('PASS: authorization-response-state, authorization-response-iss, authorization-response-no-token passed');
    expect(steps(resultOf(report, 'PP_WS_MS_Metadata_010', 'default'))[0]).toMatch(/metadata-nonce-endpoint: 10 nonce request\(s\), Cache-Control: no-store; 10 distinct c_nonce values in 10 answers; .*no order among them/);
    for (const id of TYPE_METADATA) {
      for (const variant of ['SD+PA', 'SD+AC']) {
        const [step] = resultOf(report, id, variant).steps;
        expect(step.verdict, id).toBe('NOT APPLICABLE');
        expect(step.reason, id).toMatch(/^type-metadata-[a-z]+: vct urn:eudi:pid:1 is not an https URL and the ICS declares no URL for its Type Metadata \(ICS-02\.type_metadata\), so no Type Metadata is published for it; the issuance itself: issued 1 credential\(s\); every check passed/);
      }
    }
  }, 120_000);

  it('token-response fails a response that may be cached, is no application/json, or has a member of the wrong type', async () => {
    const failed = async (change: (answer: Answer) => Answer | void) => steps(resultOf(await run(on('/token', change, ok), [TOKEN]), TOKEN))[0];
    expect(await failed((a) => void delete a.headers['cache-control'])).toBe('FAIL: token-response failed (Cache-Control is absent, without no-store)');
    expect(await failed((a) => void (a.headers['cache-control'] = 'private, max-age=60'))).toBe('FAIL: token-response failed (Cache-Control is "private, max-age=60", without no-store)');
    expect(await failed((a) => void (a.headers['content-type'] = 'text/plain'))).toMatch(/^FAIL: token-response failed \(the media type is text\/plain, not application\/json/);
    expect(await failed((a) => body(a, (json) => ({ ...json, expires_in: '60' })))).toBe('FAIL: token-response failed (expires_in is "60", not a positive integer as a JSON number)');
    expect(await failed((a) => body(a, (json) => ({ ...json, expires_in: 0 })))).toMatch(/expires_in is 0, not a positive integer/);
    expect(await failed((a) => body(a, (json) => void delete json.token_type))).toBe('FAIL: token-response failed (token_type is absent)');
  }, 120_000);

  it('token-response fails a token or code that cannot hold 128 bits, and records an absent expires_in', async () => {
    const short = await run(on('/token', (a) => body(a, (json) => ({ ...json, access_token: 'f3a9c1d2e4b5a6c7d8e' })), ok), [TOKEN]);
    expect(steps(resultOf(short, TOKEN))[0]).toBe('FAIL: token-response failed (access_token has 19 characters, which cannot hold 128 bits of entropy)');
    const refresh = await run(on('/token', (a) => body(a, (json) => ({ ...json, refresh_token: '12345678' })), ok), [TOKEN]);
    expect(steps(resultOf(refresh, TOKEN))[0]).toMatch(/refresh_token has 8 characters/);
    const absent = await run(on('/token', (a) => body(a, (json) => void delete json.expires_in), ok), [TOKEN]);
    expect(steps(resultOf(absent, TOKEN))[0]).toMatch(/^PASS: token-response passed .*no Pragma: no-cache; no expires_in \(RECOMMENDED\) \(recorded\)\)$/);
    const pragma = await run(on('/token', (a) => void (a.headers.pragma = 'no-cache'), ok), [TOKEN]);
    expect(steps(resultOf(pragma, TOKEN))[0]).toMatch(/refresh token of 36 characters\)$/);
  }, 120_000);

  it('error-response fails a framework error body, a media type other than JSON, and an HTTP 401 without a challenge', async () => {
    const step = async (behaviour: Behaviour, index: number) => steps(resultOf(await run(behaviour, [ERRORS]), ERRORS))[index];
    const framework = (a: Answer) => void (a.body = JSON.stringify({ statusCode: a.status, message: 'Unexpected end of JSON input', error: 'Bad Request' }));
    expect(await step(on('/token', framework, refused), 0)).toBe('FAIL: error-response failed (token HTTP 400: error "Bad Request" is no error code: it is the HTTP reason phrase of an error body a web framework writes, not an error code (RFC 6749 section 5.2))');
    expect(await step(on('/credential', framework, (a) => a.status === 400), 2)).toMatch(/^FAIL: error-response failed \(credential HTTP 400: error "Bad Request" is no error code/);
    expect(await step(on('/token', (a) => void (a.headers['content-type'] = 'text/html'), refused), 0)).toBe('FAIL: error-response failed (token HTTP 400: the media type is text/html, not application/json (RFC 6749 section 5.2))');
    expect(await step(on('/token', (a) => void (a.status = 403), refused), 0)).toMatch(/HTTP 403, not the 400 \(or the 401 of a failed client authentication\) of RFC 6749 section 5.2/);
    expect(await step(on('/token', (a) => body(a, (json) => ({ ...json, error_description: 'the proof says "GET"' })), refused), 0)).toMatch(/error_description has a character outside %x20-21 \/ %x23-5B \/ %x5D-7E/);
    expect(await step(on('/credential', (a) => void delete a.headers['www-authenticate'], (a) => a.status === 401), 1)).toBe('FAIL: error-response failed (credential HTTP 401: HTTP 401 without a WWW-Authenticate challenge (RFC 9110 section 15.5.2))');
    expect(await step(on('/credential', (a) => void (a.body = '<html>Bad Request</html>'), (a) => a.status === 400), 2)).toMatch(/the body is not a JSON object/);
  }, 180_000);

  it('error-response records another status, another scheme and internal detail, fails HTTP 5xx, and is INCONCLUSIVE where the faulty request is accepted', async () => {
    const step = async (behaviour: Behaviour, index: number) => resultOf(await run(behaviour, [ERRORS]), ERRORS).steps[index];
    const forbidden = await step(on('/credential', (a) => (a.status === 401 ? { status: 403, headers: { 'content-type': 'application/json' }, body: '{"error":"invalid_token"}' } : a)), 1);
    expect(`${forbidden.verdict}: ${forbidden.reason}`).toBe('PASS: error-response passed (credential HTTP 403, error invalid_token; HTTP 403 without WWW-Authenticate, not the 401 challenge of RFC 6750 section 3 and RFC 9449 section 7.1 (recorded))');
    const bearer = await step(on('/credential', (a) => void (a.headers['www-authenticate'] = 'Bearer realm="issuer", error="invalid_request"'), (a) => a.status === 401), 1);
    expect(bearer.reason).toBe('error-response passed (credential HTTP 401; WWW-Authenticate challenge(s) Bearer, none of the scheme DPoP (RFC 9449 section 7.1) (recorded))');
    const stack = await step(on('/token', (a) => body(a, (json) => ({ ...json, stack: 'Error: htm\n    at TokenService.verify (/app/dist/token.service.js:118:15)' })), refused), 0);
    expect(`${stack.verdict}: ${stack.reason}`).toBe('PASS: error-response passed (token HTTP 400, error invalid_dpop_proof; the body shows a JavaScript stack trace, a stack member, a path of a source file (recorded))');
    const crash = await step(on('/credential', (a) => void (a.status = 500), (a) => a.status === 400), 2);
    expect(`${crash.verdict}: ${crash.reason}`).toBe('FAIL: error-response failed (the Provider answered with a server error: credential HTTP 500)');
    // A Provider that does not check the DPoP proof at its token endpoint issues a token: there is no error response.
    const accepted = await step({ checksDpopAtAuthorizationServer: false }, 0);
    expect(`${accepted.verdict}: ${accepted.reason}`).toBe('INCONCLUSIVE: the token request that carried the fault was answered HTTP 200: there is no error response to judge');
  }, 180_000);

  it('runs the output checks of the credential itself: validity against the signer certificate, iss, and the portrait', async () => {
    const OUTPUT = ['PP_WS_SM_Validity_005', 'PP_WS_SM_IssuerIntegrity_008', 'PP_WS_DM_Portrait_002'];
    const report = await run({}, OUTPUT);
    const reason = (id: string) => `${resultOf(report, id).steps[0].verdict}: ${resultOf(report, id).steps[0].reason}`;
    expect(reason(OUTPUT[0])).toMatch(/^PASS: issued 1 credential\(s\); every check passed \(.*validity-signer\)$/);
    expect(reason(OUTPUT[1])).toMatch(/^PASS: issued 1 credential\(s\); every check passed \(.*issuer-identifier\)$/);
    expect(reason(OUTPUT[2])).toMatch(/^PASS: issued 1 credential\(s\); every check passed \(.*pid-picture\)$/);
    const detail = (id: string, check: string) => resultOf(report, id).steps[0].credentials[0].checks.find((c) => c.check === check)?.detail;
    expect(detail(OUTPUT[0], 'validity-signer')).toMatch(/^iat and exp lie within the validity period of the signer certificate/);
    // The Provider's `iss` is its loopback origin, which its enrolled certificate does not name: recorded.
    expect(detail(OUTPUT[1], 'issuer-identifier')).toMatch(/^iss http:\/\/127\.0\.0\.1:\d+ is a StringOrURI; the signing certificate names neither it nor its host .*\(recorded\)$/);
    expect(detail(OUTPUT[2], 'pid-picture')).toBe('the PID carries no picture (recorded)');
    // This Provider declares no mdoc: the mdoc variants do not apply.
    expect(resultOf(report, OUTPUT[0], 'MD+PA').verdict).toBe('NOT APPLICABLE');
  }, 120_000);

  // `PP_WS_IA_Batch_001` asserts one distinct key per credential on what was issued; `_005_UF` records it (catalogue section 8.7).
  it('batch-distinct-keys: a batch bound to the keys of its proofs passes, one bound to a single key fails; the same key twice is recorded with the keys issued', async () => {
    const batch: IssuerIcs = { ...ics, profiles: [...ics.profiles, 'P-BATCH'], items: { ...ics.items, 'ICS-08': 'Yes', 'ICS-08.batch_size': 3 } };
    const BATCH = 'PP_WS_IA_Batch_001';
    const good = await run({ batch: 'per-proof' }, [BATCH, 'PP_WS_IA_Batch_005_UF'], batch);
    expect(steps(resultOf(good, BATCH))[0]).toMatch(/^PASS: issued 3 credential\(s\); every check passed .*; batch-size passed \(3 proof\(s\) sent, 3 credential\(s\) issued\); batch-distinct-keys passed \(cnf keys .*: distinct, each the key of a proof\)$/);
    // Two proofs of one key and a third: this Provider issues three credentials, bound to two distinct keys.
    expect(steps(resultOf(good, 'PP_WS_IA_Batch_005_UF'))[0]).toBe('PASS: recorded: the Provider issued 3 credential(s), bound to 2 distinct key(s)');
    const bad = await run({ batch: 'first-key' }, [BATCH], batch);
    expect(steps(resultOf(bad, BATCH))[0]).toMatch(/^FAIL: issued 3 credential\(s\); every check passed .*; batch-size passed .*; batch-distinct-keys failed \(cnf keys .*: not distinct, each the key of a proof\)$/);
    // A Provider that answers a batch with one credential fails the size, not the keys.
    const one = await run({}, [BATCH], batch);
    expect(steps(resultOf(one, BATCH))[0]).toMatch(/batch-size failed \(3 proof\(s\) sent, 1 credential\(s\) issued\); batch-distinct-keys passed/);
  }, 120_000);

  it('authorization-response-no-token fails a redirect that carries a token, in the query or in the fragment', async () => {
    const fragment = await run({ redirect: (url) => `${url}#access_token=2YotnFZFEjr1zCsicMWpAA&token_type=DPoP` }, [`${AC}007`]);
    expect(steps(resultOf(fragment, `${AC}007`, 'SD+AC'))[0]).toBe('FAIL: authorization-response-no-token failed (the redirect carries access_token)');
    const query = await run({ redirect: (url) => `${url}&id_token=eyJhbGciOiJFUzI1NiJ9.e30.c2ln` }, [`${AC}007`]);
    expect(steps(resultOf(query, `${AC}007`, 'SD+AC'))[0]).toBe('FAIL: authorization-response-no-token failed (the redirect carries id_token)');
  }, 120_000);

  it('metadata-nonce-endpoint fails c_nonce values that count up, and passes one value returned for every request', async () => {
    let counter = 41_000;
    const counting = await run(on('/nonce', (a) => body(a, () => ({ c_nonce: `nonce-${(counter += 7)}` }))), ['PP_WS_MS_Metadata_010']);
    expect(steps(resultOf(counting, 'PP_WS_MS_Metadata_010', 'default'))[0]).toMatch(/^FAIL: metadata-nonce-endpoint failed \(the 10 distinct c_nonce values are numbers in ascending order where they differ \(07, 14, 21, …\) within a range of 63, as a counter or a clock gives them: new values are predictable\)/);
    const constant = await run(on('/nonce', (a) => body(a, () => ({ c_nonce: 'b7f4c6f0-6c1c-4d5e-9d1c-0d6a7f9a2e11' }))), ['PP_WS_MS_Metadata_010']);
    expect(steps(resultOf(constant, 'PP_WS_MS_Metadata_010', 'default'))[0]).toMatch(/^PASS: .*1 distinct c_nonce value\(s\) in 10 answers, 9 of them a value returned before \(which section 7.2 leaves to the Credential Issuer\)/);
  }, 120_000);

  it('the Type Metadata test cases run against the document the ICS declares a URL for, and fail a credential that does not follow it', async () => {
    const declared: IssuerIcs = { ...ics, items: { ...ics.items, 'ICS-02.type_metadata.SD': '{base}/type-metadata' } };
    const document = (familyName: string) => ({
      vct: 'urn:eudi:pid:1',
      display: [{ locale: 'en', name: 'PID' }],
      claims: [
        { path: ['given_name'], mandatory: true, sd: 'always' },
        { path: ['family_name'], mandatory: true, sd: familyName },
      ],
    });
    // The credentials of this Provider carry `given_name` and `family_name`, each in a Disclosure.
    const follows = await run({ typeMetadata: document('always') }, TYPE_METADATA, declared);
    const verdicts = (report: IssuerRunReport) => Object.fromEntries(TYPE_METADATA.map((id) => [id.slice(DM.length), resultOf(report, id).steps[0].verdict]));
    expect(verdicts(follows)).toEqual({ '007': 'PASS', '008': 'PASS', '009': 'PASS', '010': 'NOT APPLICABLE' });
    expect(resultOf(follows, `${DM}010`).steps[0].reason).toMatch(/^type-metadata-rendering: the Type Metadata of urn:eudi:pid:1 names no logo, background image or SVG template; the issuance itself: issued 1 credential/);
    expect(resultOf(follows, `${DM}009`, 'SD+AC').steps[0].verdict).toBe('PASS');
    const breaks = await run({ typeMetadata: document('never') }, TYPE_METADATA, declared);
    expect(verdicts(breaks)).toEqual({ '007': 'PASS', '008': 'PASS', '009': 'FAIL', '010': 'NOT APPLICABLE' });
    expect(resultOf(breaks, `${DM}009`).steps[0].reason).toMatch(/type-metadata-claims failed \(\["family_name"\] has sd never \(urn:eudi:pid:1\) and is selectively disclosable\)/);
    const malformed = await run({ typeMetadata: { ...document('always'), claims: [{ mandatory: true }] } }, TYPE_METADATA, declared);
    expect(verdicts(malformed)).toMatchObject({ '007': 'FAIL', '008': 'PASS' });
    // The declared URL serves the Type Metadata of another type: `type-metadata` fails, in each of the four test cases.
    const other = await run({ typeMetadata: { vct: 'urn:eudi:pid:2' } }, [`${DM}007`], declared);
    expect(steps(resultOf(other, `${DM}007`))[0]).toMatch(/^FAIL: type-metadata failed \(the Type Metadata at .*\/type-metadata names vct "urn:eudi:pid:2"\)/);
  }, 180_000);
});

// Catalogue section 8.8: the open items of the coverage audit. The DPoP proof itself at every request other than the
// credential request, `dpop_jkt` beside a DPoP proof, the access token in the query (in `PP_WS_SM_TokenBinding_008_UF`,
// above), the response to a pushed authorization request, and the `response_type` of the pushed request.
const SECTION_8_8 = [`${TB}014_UF`, `${TB}015_UF`, `${REI}010_UF`, `${DEF}006_UF`, `${NOT}006_UF`, `${AC}011`, `${AC}012_UF`];
const INTEGRITY = ['signature-bitflip', 'alg-none', 'hs256', 'typ-jwt', 'jwk-private', 'jwk-missing', 'iat-future', 'iat-stale', 'iat-missing', 'jti-missing'];

describe('the test cases of catalogue section 8.8 against a Provider that decides with the reference validator', () => {
  let report: IssuerRunReport;

  beforeAll(async () => {
    report = await run({}, SECTION_8_8);
  }, 600_000);

  it('passes every test case, each in its variant, and no step is left out', () => {
    const selected = report.results.filter((r) => SECTION_8_8.includes(r.testCase));
    expect(selected.filter((r) => r.verdict !== 'PASS').map(describeResult)).toEqual([]);
    expect(selected.map((r) => `${r.testCase} [${r.variant}]`).sort()).toEqual(SECTION_8_8.map((id) => `${id} [${id.startsWith(AC) || id === `${TB}015_UF` ? 'SD+AC' : 'SD+PA'}]`).sort());
    expect(selected.flatMap((r) => r.steps.filter((s) => s.verdict !== 'PASS').map((s) => `${r.testCase} step ${s.step}: ${s.verdict} ${s.reason}`))).toEqual([]);
  });

  it('rejects each fault of the DPoP proof itself at the token, refresh and pushed authorization request endpoints, where it was sent', () => {
    const token = resultOf(report, `${TB}014_UF`);
    expect(token.steps.map((s) => s.fault)).toEqual(INTEGRITY.map((i) => `dpop.token-${i}`));
    expect(steps(token)).toEqual(Array(10).fill(rejectedAt('token', 400, 'invalid_dpop_proof')));
    for (const step of token.steps) expect(step.token).toBeUndefined();
    const par = resultOf(report, `${TB}015_UF`, 'SD+AC');
    expect(par.steps.slice(0, 10).map((s) => s.fault)).toEqual(INTEGRITY.map((i) => `dpop.par-${i}`));
    expect(steps(par).slice(0, 10)).toEqual(Array(10).fill(rejectedAt('par', 400, 'invalid_dpop_proof')));
    // No request follows the refused pushed authorization request.
    for (const step of par.steps.slice(0, 10)) expect(step.exchanges.some((e) => e.step === 'authorization' || e.step === 'token')).toBe(false);
    const refresh = steps(resultOf(report, `${REI}010_UF`));
    expect(refresh.slice(1, 11)).toEqual(Array(10).fill(rejectedAt('refresh', 400, 'invalid_dpop_proof')));
    // The valid refresh after the faulty ones: the refresh token of step 1 was in force throughout.
    expect(refresh[11]).toMatch(/^PASS: issued 1 credential/);
  });

  it('accepts dpop_jkt that names the key of the DPoP proof, and rejects one that names another key at the pushed authorization request', () => {
    const par = resultOf(report, `${TB}015_UF`, 'SD+AC');
    expect(steps(par)[10]).toMatch(/^PASS: token-dpop-bound passed/);
    expect(steps(par)[11]).toBe(rejectedAt('par', 400, 'invalid_dpop_proof'));
    const sent = (step: number) => {
      const request = par.steps[step].exchanges.find((e) => e.step === 'par')?.request;
      const proof = Object.entries(request?.headers ?? {}).find(([name]) => name.toLowerCase() === 'dpop')?.[1] ?? '';
      const jwk = decodeJws(proof).header.jwk as JsonWebKey;
      const thumbprint = createHash('sha256').update(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y })).digest('base64url');
      return { jkt: new URLSearchParams(request?.body).get('dpop_jkt'), thumbprint };
    };
    const control = sent(10);
    expect(control.jkt).toBe(control.thumbprint);
    const mismatch = sent(11);
    expect(mismatch.jkt).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(mismatch.jkt).not.toBe(mismatch.thumbprint);
  });

  it('rejects each fault of the DPoP proof itself at the deferred credential endpoint and the notification endpoint', () => {
    const deferred = resultOf(report, `${DEF}006_UF`);
    expect(steps(deferred)[0]).toMatch(/^PASS: issued 1 credential/);
    expect(steps(deferred).slice(1)).toEqual(Array(10).fill(rejectedAt('deferred', 401, 'invalid_dpop_proof')));
    // The credential request before the faulty deferred request was accepted (HTTP 202).
    for (const step of deferred.steps.slice(1)) expect(step.exchanges.find((e) => e.step === 'credential')?.response?.status).toBe(202);
    const notification = resultOf(report, `${NOT}006_UF`);
    expect(steps(notification).slice(2)).toEqual(Array(10).fill(rejectedAt('notification', 401, 'invalid_dpop_proof')));
  });

  it('par-response passes HTTP 201 with request_uri and expires_in, and a pushed request for response_type token is refused', () => {
    expect(steps(resultOf(report, `${AC}011`, 'SD+AC'))[0]).toMatch(/^PASS: par-response passed \(PAR response: HTTP 201, application\/json, request_uri of \d+ characters, expires_in 60; Cache-Control no-store \(recorded\)\)$/);
    const responseType = resultOf(report, `${AC}012_UF`, 'SD+AC');
    expect(steps(responseType)).toEqual([rejectedAt('par', 400, 'unsupported_response_type')]);
    expect(new URLSearchParams(responseType.steps[0].exchanges.find((e) => e.step === 'par')?.request.body).get('response_type')).toBe('token');
  });
});

describe('Providers that leave a check of catalogue section 8.8 out fail the test case that is about it', () => {
  it('no validation of the DPoP proof at the Authorization Server: every integrity fault is accepted at the token and pushed authorization request endpoints', async () => {
    const report = await run({ checksDpopAtAuthorizationServer: false }, [`${TB}014_UF`, `${TB}015_UF`]);
    expect(resultOf(report, `${TB}014_UF`).steps.map((s) => s.verdict)).toEqual(Array(10).fill('FAIL'));
    expect(steps(resultOf(report, `${TB}014_UF`))[1]).toMatch(/^FAIL: the Provider issued an access token although the token request carried the fault/);
    const par = resultOf(report, `${TB}015_UF`, 'SD+AC');
    // The pushed request is accepted with each faulty proof; the control with a matching dpop_jkt passes, the mismatch is accepted.
    expect(par.steps.map((s) => s.verdict)).toEqual([...Array(10).fill('FAIL'), 'PASS', 'FAIL']);
  }, 180_000);

  it('no validation of the DPoP proof at the deferred credential and notification endpoints', async () => {
    const report = await run({ checksDpopAtEveryResource: false }, [`${DEF}006_UF`, `${NOT}006_UF`]);
    expect(resultOf(report, `${DEF}006_UF`).steps.map((s) => s.verdict)).toEqual(['PASS', ...Array(10).fill('FAIL')]);
    expect(resultOf(report, `${NOT}006_UF`).steps.map((s) => s.verdict)).toEqual(['PASS', 'PASS', ...Array(10).fill('FAIL')]);
  }, 180_000);

  it('an access token read from the query of the request URL is served: step 6 of PP_WS_SM_TokenBinding_008_UF fails', async () => {
    const report = await run({ acceptsAccessTokenInQuery: true }, [`${TB}008_UF`]);
    expect(resultOf(report, `${TB}008_UF`).steps.map((s) => s.verdict)).toEqual(['PASS', 'PASS', 'PASS', 'PASS', 'PASS', 'FAIL']);
    expect(steps(resultOf(report, `${TB}008_UF`))[5]).toMatch(/^FAIL: the Provider issued 1 credential\(s\)/);
  }, 120_000);

  it('a DPoP server nonce declared (ICS-13.dpop_nonce Yes): the two steps that move iat out of the window do not apply', async () => {
    const withNonce: IssuerIcs = { ...ics, items: { ...ics.items, 'ICS-13.dpop_nonce': 'Yes' } };
    const report = await run({}, [`${TB}014_UF`, `${NOT}006_UF`], withNonce);
    const token = resultOf(report, `${TB}014_UF`);
    expect(token.verdict).toBe('PASS');
    expect(token.steps.map((s) => s.verdict)).toEqual(['PASS', 'PASS', 'PASS', 'PASS', 'PASS', 'PASS', 'NOT APPLICABLE', 'NOT APPLICABLE', 'PASS', 'PASS']);
    expect(token.steps[6].reason).toMatch(/^ICS-13.dpop_nonce Yes: the Provider uses a DPoP server nonce and may take the creation time of a DPoP proof from it/);
    // The same for a repeated request of a session (the notification).
    expect(resultOf(report, `${NOT}006_UF`).steps.map((s) => s.verdict)).toEqual(['PASS', 'PASS', ...Array(6).fill('PASS'), 'NOT APPLICABLE', 'NOT APPLICABLE', 'PASS', 'PASS']);
  }, 180_000);

  it('par-response fails HTTP 200, a missing expires_in and one that is a string', async () => {
    // The successful answer of the pushed authorization request endpoint, changed before it is sent.
    const answered = async (change: (answer: Answer, json: Record<string, unknown>) => Answer) => {
      const rewrite = (path: string, answer: Answer) => (path === '/par' && answer.status === 201 ? change(answer, JSON.parse(answer.body) as Record<string, unknown>) : answer);
      return steps(resultOf(await run({ rewrite }, [`${AC}011`]), `${AC}011`, 'SD+AC'))[0];
    };
    expect(await answered((a) => ({ ...a, status: 200 }))).toBe('FAIL: par-response failed (the status is HTTP 200, not 201 (RFC 9126 section 2.2))');
    expect(await answered((a, json) => ({ ...a, body: JSON.stringify({ request_uri: json.request_uri }) }))).toBe('FAIL: par-response failed (expires_in is absent)');
    expect(await answered((a, json) => ({ ...a, body: JSON.stringify({ ...json, expires_in: '60' }) }))).toBe('FAIL: par-response failed (expires_in is "60", not a positive integer as a JSON number)');
  }, 180_000);

  it('a pushed authorization request for response_type token that is taken as one for code leads to an access token: FAIL', async () => {
    const report = await run({ ignoresResponseType: true }, [`${AC}012_UF`]);
    // The flow of the step goes on to the credential request, as that of the positive control does.
    expect(steps(resultOf(report, `${AC}012_UF`, 'SD+AC'))[0]).toMatch(/^FAIL: the Provider issued 1 credential/);
  }, 120_000);
});
