// Issuer harness design section 7, level 1, for the session faults of issue 25 (points `dpop`, batch, `encoding`,
// encryption, notification, deferred): every valid request of the session client passes every session check of the
// reference validator, and every fault of `SESSION_FAULTS` fails exactly its target check and no other, counting the
// issuer request checks of each key proof. No issuer is involved: a capture endpoint answers every request with a fixed,
// valid-looking response and judges nothing.
import { randomUUID } from 'node:crypto';
import {
  ISSUER_REQUEST_CHECKS,
  type RunningServer,
  SESSION_CHECKS,
  SESSION_FAULT_IDS,
  SESSION_FAULTS,
  type SessionFaultId,
  sendJson,
  sessionFaultInfo,
  startServer,
} from '@eudi-pcaf/core';
import { createTestPki, LIST_PROFILES } from '@eudi-pcaf/forge';
import { StatusProvider } from '@eudi-pcaf/status-provider';
import { TrustInfrastructure } from '@eudi-pcaf/trust-infrastructure';
import { checkLote, type LoadedList, type SessionRequestKind, validateIssuerRequest, validateSessionRequest } from '@eudi-pcaf/validator';
import { CLIENT_ATTESTATION_HEADER, CLIENT_ATTESTATION_POP_HEADER, publishTlWp, TestWalletProvider } from '@eudi-pcaf/wallet-provider';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  applySessionFault,
  type Authenticate,
  decryptJwe,
  encryptJwe,
  generateEncryptionKey,
  type HttpExchange,
  type IssuanceStep,
  SessionClient,
  type SessionEvidence,
  type SessionState,
  tamperedToken,
  WALLET_REDIRECT_URI,
  walletUnitOf,
} from '../src/index';

const CONFIGURATION_ID = 'test_sd_jwt_vc';
const DEFERRED_ID = 'test_deferred';
const BATCH_SIZE = 2;
const DPOP_NONCE = 'server-dpop-nonce';
const ENCRYPTION = { alg_values_supported: ['ECDH-ES'], enc_values_supported: ['A128GCM', 'A256GCM'] };

/** Answers every request of the session client; remembers the tokens, notification and transaction IDs it issued. */
async function startCaptureEndpoint() {
  let base = '';
  const requestKey = generateEncryptionKey();
  const issued = { accessTokens: new Map<string, string>(), notificationIds: new Map<string, string>(), transactionIds: new Map<string, string>(), refreshTokens: [] as string[] };
  const pushed = new Map<string, Record<string, string>>();
  const configuration = { format: 'dc+sd-jwt', vct: 'urn:test:vct', cryptographic_binding_methods_supported: ['jwk'], proof_types_supported: { jwt: { proof_signing_alg_values_supported: ['ES256'] } } };
  const server: RunningServer = await startServer({ host: '127.0.0.1' }, async (req, res, buffered) => {
    const path = new URL(req.url ?? '/', 'http://localhost').pathname;
    const raw = buffered.toString('utf8');
    const token = String(req.headers.authorization ?? '').split(' ')[1] ?? '';
    if (path === '/.well-known/openid-credential-issuer') {
      return sendJson(res, 200, {
        credential_issuer: base,
        credential_endpoint: `${base}/credential`,
        nonce_endpoint: `${base}/nonce`,
        notification_endpoint: `${base}/notification`,
        deferred_credential_endpoint: `${base}/deferred`,
        batch_credential_issuance: { batch_size: BATCH_SIZE },
        credential_request_encryption: { jwks: { keys: [{ ...requestKey.publicJwk, kid: 'request-key', alg: 'ECDH-ES', use: 'enc' }] }, enc_values_supported: ['A128GCM'], encryption_required: false },
        credential_response_encryption: { ...ENCRYPTION, encryption_required: false },
        credential_configurations_supported: { [CONFIGURATION_ID]: configuration, [DEFERRED_ID]: configuration },
      });
    }
    if (path === '/.well-known/oauth-authorization-server') {
      return sendJson(res, 200, {
        issuer: base,
        token_endpoint: `${base}/token`,
        authorization_endpoint: `${base}/authorize`,
        pushed_authorization_request_endpoint: `${base}/par`,
        grant_types_supported: ['urn:ietf:params:oauth:grant-type:pre-authorized_code', 'authorization_code', 'refresh_token'],
        token_endpoint_auth_methods_supported: ['attest_jwt_client_auth'],
        dpop_signing_alg_values_supported: ['ES256'],
      });
    }
    if (path === '/par') {
      const requestUri = `urn:ietf:params:oauth:request_uri:${randomUUID()}`;
      pushed.set(requestUri, Object.fromEntries(new URLSearchParams(raw)));
      return sendJson(res, 201, { request_uri: requestUri, expires_in: 60 });
    }
    if (path === '/token') {
      const accessToken = randomUUID();
      const refreshToken = randomUUID();
      issued.accessTokens.set(accessToken, randomUUID());
      issued.refreshTokens.push(refreshToken);
      return sendJson(res, 200, { access_token: accessToken, token_type: 'DPoP', expires_in: 300, refresh_token: refreshToken });
    }
    if (path === '/nonce') {
      // A DPoP-Nonce (RFC 9449 section 8) the client must carry in every later DPoP proof to this origin.
      res.setHeader('DPoP-Nonce', DPOP_NONCE);
      return sendJson(res, 200, { c_nonce: randomUUID() });
    }
    if (path === '/credential') {
      let body: { credential_configuration_id?: string; proofs?: { jwt?: unknown[] } } = {};
      try {
        body = JSON.parse(String(req.headers['content-type']).startsWith('application/jwt') ? decryptJwe(raw, requestKey.privateJwk).plaintext : raw);
      } catch {
        // judged by the validator, not here
      }
      if (body.credential_configuration_id === DEFERRED_ID) {
        const transactionId = randomUUID();
        issued.transactionIds.set(transactionId, token);
        return sendJson(res, 202, { transaction_id: transactionId, interval: 0 });
      }
      const notificationId = randomUUID();
      issued.notificationIds.set(notificationId, token);
      return sendJson(res, 200, { credentials: (body.proofs?.jwt ?? [1]).map(() => ({ credential: 'captured~' })), notification_id: notificationId });
    }
    if (path === '/deferred') return sendJson(res, 200, { credentials: [{ credential: 'captured~' }] });
    if (path === '/notification') {
      res.statusCode = 204;
      return res.end();
    }
    return sendJson(res, 404, { error: 'not_found' });
  });
  base = server.localUrl;
  const offer = (configurationId = CONFIGURATION_ID, grant: 'pre-authorized_code' | 'authorization_code' = 'pre-authorized_code') =>
    `openid-credential-offer://?credential_offer=${encodeURIComponent(
      JSON.stringify({
        credential_issuer: base,
        credential_configuration_ids: [configurationId],
        grants: grant === 'authorization_code' ? { authorization_code: { issuer_state: randomUUID() } } : { 'urn:ietf:params:oauth:grant-type:pre-authorized_code': { 'pre-authorized_code': randomUUID() } },
      }),
    )}`;
  /** The adapter's part of the authorization code flow: the redirect with a fresh code, `state` and `iss`. */
  const authenticate: Authenticate = async (url) => {
    const query = Object.fromEntries(new URL(url).searchParams);
    const params = query.request_uri ? (pushed.get(query.request_uri) ?? {}) : query;
    const redirect = new URL(params.redirect_uri ?? WALLET_REDIRECT_URI);
    redirect.searchParams.set('code', randomUUID());
    if (params.state) redirect.searchParams.set('state', params.state);
    redirect.searchParams.set('iss', base);
    return redirect.toString();
  };
  return { url: base, offer, authenticate, issued, requestKey, stop: () => server.close() };
}

let status: StatusProvider;
let trust: TrustInfrastructure;
let twp: TestWalletProvider;
let tlWp: LoadedList;
let capture: Awaited<ReturnType<typeof startCaptureEndpoint>>;

interface Run {
  client: SessionClient;
  state: SessionState;
  evidence: SessionEvidence;
}

const lastOf = (exchanges: HttpExchange[], step: IssuanceStep) => exchanges.filter((e) => e.step === step).at(-1)!;
const header = (headers: Record<string, string>, name: string) => Object.entries(headers).find(([k]) => k.toLowerCase() === name.toLowerCase())?.[1];
const jtiOf = (proof: string | undefined) => (proof ? (JSON.parse(Buffer.from(proof.split('.')[1] ?? '', 'base64url').toString()) as { jti?: string }).jti : undefined);

/**
 * A session of a Wallet Unit with one fault (or none), up to the request the fault targets; `other` is another session:
 * the one whose access token or `notification_id` a fault uses, or whose DPoP proof it replays.
 */
async function runSession(fault: SessionFaultId | undefined, request: SessionRequestKind, other?: Run, unit: 'CW-1' | 'CW-2' = 'CW-1', grant: 'pre-authorized_code' | 'authorization_code' = 'pre-authorized_code'): Promise<Run> {
  const info = fault ? sessionFaultInfo(fault) : undefined;
  const applied = applySessionFault(fault, {
    batchSize: BATCH_SIZE,
    ...(info?.foreignAccessToken && other ? { foreignAccessToken: other.state.accessToken as string } : {}),
    ...(info?.replaysDpopProof && other ? { replayedDpopProof: header(lastOf(other.evidence.exchanges, request as IssuanceStep).request.headers, 'DPoP') as string } : {}),
  });
  // A replay within one session (refresh, notification) continues that session with its DPoP key.
  const continued = info?.replaysDpopProof && request !== 'token' ? other : undefined;
  const client = continued
    ? await continued.client.with({ hooks: applied.hooks, noDpopRetry: true })
    : await SessionClient.create(walletUnitOf(twp, unit), (n) => twp.keyAttestation(unit, { batchSize: n }), {
        allowInsecureUrls: true,
        hooks: applied.hooks,
        ...(applied.noDpopRetry ? { noDpopRetry: true } : {}),
      });
  const evidence = SessionClient.newEvidence(unit);
  if (continued) {
    const state: SessionState = { ...continued.state, cNonce: undefined, notificationIds: [...continued.state.notificationIds], dpopJtis: [...continued.state.dpopJtis] };
    if (request === 'refresh') await client.refresh(state, evidence);
    else await client.notify(state, evidence, 'credential_accepted');
    return { client, state, evidence };
  }
  const state = await client.start(capture.offer(request === 'deferred' ? DEFERRED_ID : CONFIGURATION_ID, grant), evidence);
  if (grant === 'authorization_code') {
    // PAR, the authorization request and the token request are the issuance client's, which has met no DPoP-Nonce yet.
    await client.authorizationCode(state, evidence, capture.authenticate);
  } else {
    // The nonce endpoint hands out the DPoP-Nonce first, so the token request already carries it.
    await client.nonce(state, evidence);
    state.cNonce = undefined;
    await client.token(state, evidence);
  }
  if (request === 'token' || request === 'par') return { client, state, evidence };
  const encrypted = Boolean(fault?.startsWith('encryption.')) && !info?.requiresEncryptionRequired;
  await client.credential(state, evidence, {
    proofs: applied.credential.proofs ?? 1,
    ...(applied.credential.keys ? { keys: applied.credential.keys } : {}),
    ...(applied.credential.keyIndex ? { keyIndex: applied.credential.keyIndex } : {}),
    encryption: encrypted,
    ...(applied.credential.encryptRequest !== undefined ? { encryptRequest: applied.credential.encryptRequest } : {}),
    followDeferred: !(fault === 'deferred.access-token-foreign'),
  });
  if (fault === 'deferred.access-token-foreign' && other) {
    await other.client.pollDeferred(other.state, evidence, { interval: 0, maxPolls: 1, sleep: async () => {}, encryption: false, transactionId: state.transactionId! });
  }
  if (request === 'refresh') await client.refresh(state, evidence);
  // `notification.id-foreign`: the other Wallet Unit sends the `notification_id` of this session with its own session.
  if (request === 'notification' && fault === 'notification.id-foreign' && other) await other.client.notify(other.state, evidence, 'credential_accepted', state.notificationIds.at(-1));
  else if (request === 'notification') await client.notify(state, evidence, 'credential_accepted');
  return { client, state, evidence };
}

/** Every failed check of the request the fault targets: the session checks, and the issuer request checks of each key proof. */
async function failuresOf(run: Run, kind: SessionRequestKind, options: { foreign?: Run; replayed?: Run; expired?: boolean; info?: ReturnType<typeof sessionFaultInfo> } = {}): Promise<string[]> {
  const exchange = lastOf(run.evidence.exchanges, kind as IssuanceStep);
  const request = exchange.request;
  const presented = header(request.headers, 'authorization')?.split(' ')[1];
  // The key the presented token is bound to: that of the session it belongs to.
  const owner = options.foreign ?? run;
  // The `jti` values the server has seen: those of this session before its last proof, and those of the session whose proof is replayed.
  const seen = [...run.state.dpopJtis.slice(0, -1), ...(options.replayed?.evidence.exchanges ?? []).map((e) => jtiOf(header(e.request.headers, 'DPoP'))).filter((jti): jti is string => Boolean(jti))];
  // RFC 9449 section 10.1: the authorization code is bound to the key of the DPoP proof of the pushed authorization request.
  const par = run.evidence.exchanges.find((e) => e.step === 'par');
  const parKey = par ? (JSON.parse(Buffer.from((header(par.request.headers, 'DPoP') ?? '').split('.')[0] ?? '', 'base64url').toString()) as { jwk: JsonWebKey }).jwk : undefined;
  const past = new Date(Date.now() - 3600_000);
  const session = await validateSessionRequest(request, {
    kind,
    ...(presented ? { accessToken: presented } : {}),
    issuedAccessTokens: [...capture.issued.accessTokens.keys()],
    ...(kind === 'token' ? (parKey ? { boundKey: parKey } : {}) : { boundKey: owner.client.dpopKey.publicJwk }),
    ...(par && (kind === 'par' || kind === 'token') ? {} : { dpopNonce: DPOP_NONCE }),
    usedDpopJtis: seen,
    batchSize: BATCH_SIZE,
    responseEncryption: ENCRYPTION,
    requestEncryption: { enc_values_supported: ['A128GCM'], encryption_required: options.info?.requiresEncryptionRequired === true },
    decryptRequest: (jwe) => decryptJwe(jwe, capture.requestKey.privateJwk),
    refreshTokens: capture.issued.refreshTokens,
    ...(options.info?.waitsOut === 'refresh-token' ? { refreshTokenExpiresAt: past } : {}),
    notificationIds: [...capture.issued.notificationIds.entries()].filter(([, token]) => token === presented).map(([id]) => id),
    transactionIds: [...capture.issued.transactionIds.entries()].filter(([, token]) => token === presented).map(([id]) => id),
    ...(options.expired ? { accessTokenExpiresAt: past } : { accessTokenExpiresAt: new Date(Date.now() + 300_000) }),
  });
  const failed = session.checks.filter((c) => c.status === 'fail').map((c) => `${c.check}: ${c.detail}`);
  if (kind === 'token' || kind === 'refresh' || kind === 'par') {
    // The WIA and its PoP at the token and pushed authorization request endpoints; the proof checks do not concern them.
    const result = await validateIssuerRequest(
      { clientAttestation: header(request.headers, CLIENT_ATTESTATION_HEADER), clientAttestationPop: header(request.headers, CLIENT_ATTESTATION_POP_HEADER), clientId: new URLSearchParams(request.body).get('client_id') ?? undefined },
      { walletProviders: tlWp, authorizationServer: capture.url, credentialIssuer: capture.url, cNonce: 'none', allowLoopbackHttp: true },
    );
    failed.push(...result.checks.filter((c) => c.status === 'fail' && c.check.startsWith('wia')).map((c) => `${c.check}: ${c.detail}`));
  }
  if (kind === 'credential') {
    let proofs: string[] = [];
    try {
      const body = String(header(request.headers, 'content-type')).startsWith('application/jwt') ? decryptJwe(request.body ?? '', capture.requestKey.privateJwk).plaintext : (request.body ?? '');
      proofs = (JSON.parse(body) as { proofs: { jwt: string[] } }).proofs.jwt;
    } catch {
      proofs = [];
    }
    const token = lastOf(run.evidence.exchanges, 'token').request;
    for (const proof of proofs) {
      const result = await validateIssuerRequest(
        {
          clientAttestation: header(token.headers, CLIENT_ATTESTATION_HEADER),
          clientAttestationPop: header(token.headers, CLIENT_ATTESTATION_POP_HEADER),
          clientId: new URLSearchParams(token.body).get('client_id') ?? undefined,
          proof,
        },
        {
          walletProviders: tlWp,
          authorizationServer: capture.url,
          credentialIssuer: capture.url,
          cNonce: run.state.cNonce!,
          allowLoopbackHttp: true,
          // `proof.nonce-expired`: the declared lifetime of the `c_nonce` has passed.
          ...(options.info?.waitsOut === 'c_nonce' ? { cNonceExpiresAt: past } : {}),
        },
      );
      failed.push(...result.checks.filter((c) => c.status === 'fail').map((c) => `${c.check}: ${c.detail}`));
    }
  }
  return [...new Set(failed)];
}

beforeAll(async () => {
  const pki = await createTestPki();
  status = await new StatusProvider().start({ host: '127.0.0.1' });
  trust = await new TrustInfrastructure().start({ host: '127.0.0.1' });
  const { url, jws } = await publishTlWp(trust, 'session-faults', pki);
  const loaded = await checkLote(jws, { id: 'TL-WP', url, loteType: LIST_PROFILES['TL-WP'].loteType, schemeOperatorCertificatePem: pki.schemeOperators['TL-WP'].certificate.pem });
  if (!loaded.list) throw new Error(`TL-WP does not load: ${JSON.stringify(loaded.checks)}`);
  tlWp = loaded.list;
  twp = await TestWalletProvider.create({ pki, statusProvider: status, runId: 'session-faults' });
  capture = await startCaptureEndpoint();
}, 120_000);

afterAll(async () => {
  await capture?.stop();
  await status?.stop();
  await trust?.stop();
});

describe('session faults (level 1)', () => {
  it('the JWE of the session client round-trips (ECDH-ES, A128GCM and A256GCM)', () => {
    const key = generateEncryptionKey();
    for (const enc of ['A128GCM', 'A256GCM']) expect(decryptJwe(encryptJwe('{"a":1}', key.publicJwk, enc, { kid: 'k' }), key.privateJwk).plaintext).toBe('{"a":1}');
  });

  it.each(['token', 'credential', 'refresh', 'notification', 'deferred'] as SessionRequestKind[])('the valid %s request passes every session check', async (kind) => {
    const run = await runSession(undefined, kind);
    expect(await failuresOf(run, kind)).toEqual([]);
  });

  it('the valid pushed authorization request and the token request of the authorization code flow pass every session check', async () => {
    const run = await runSession(undefined, 'token', undefined, 'CW-1', 'authorization_code');
    expect(run.evidence.exchanges.map((e) => e.step)).toEqual(['metadata', 'metadata', 'par', 'authorization', 'token']);
    expect(await failuresOf(run, 'par')).toEqual([]);
    // The token request is signed with the DPoP key of the pushed authorization request (RFC 9449 section 10.1).
    expect(await failuresOf(run, 'token')).toEqual([]);
  });

  it('a pushed authorization request whose dpop_jkt names the key of its DPoP proof passes dpop-binding (the positive control of dpop.par-jkt-mismatch)', async () => {
    const client = await SessionClient.create(walletUnitOf(twp, 'CW-1'), (n) => twp.keyAttestation('CW-1', { batchSize: n }), { allowInsecureUrls: true });
    const evidence = SessionClient.newEvidence('CW-1');
    const state = await client.start(capture.offer(CONFIGURATION_ID, 'authorization_code'), evidence);
    await client.authorizationCode(state, evidence, capture.authenticate, { dpopJkt: true });
    const par = lastOf(evidence.exchanges, 'par').request;
    expect(new URLSearchParams(par.body).get('dpop_jkt')).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const result = await validateSessionRequest(par, { kind: 'par' });
    expect(result.failures).toEqual([]);
    expect(result.checks.find((c) => c.check === 'dpop-binding')).toMatchObject({ status: 'pass', detail: 'dpop_jkt is the JWK Thumbprint of the key of the DPoP proof' });
    expect(await failuresOf({ client, state, evidence }, 'par')).toEqual([]);
    expect(await failuresOf({ client, state, evidence }, 'token')).toEqual([]);
  });

  it('tamperedToken changes one character whose every bit counts', () => {
    for (const token of ['0f8fad5b-d9cb-469f-a165-70867728950e', 'aaaa.bbbb.cccc', 'AAAA', 'ab']) {
      const changed = tamperedToken(token);
      expect(changed).toHaveLength(token.length);
      expect([...changed].filter((c, i) => c !== token[i])).toHaveLength(1);
    }
    // A token of hexadecimal digits or a UUID may be compared without regard to case: the changed value is another one
    // then too, whatever character stands at the position, and a hexadecimal digit stays one.
    for (const token of ['11111111aa111111', 'deadbeefdeadbeefabcdabcdabcdabcd', '11111111AA111111', '0000000000000000', 'ffffffffffffffff', 'aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa']) {
      const changed = tamperedToken(token);
      expect(changed.toLowerCase(), token).not.toBe(token.toLowerCase());
      expect([...changed].filter((c, i) => c !== token[i])).toHaveLength(1);
      if (/^[0-9a-f]+$/i.test(token)) expect(changed).toMatch(/^[0-9a-f]+$/i);
    }
    // A JWT keeps its three parts, and the changed character is not the last of a part.
    const jwt = `${Buffer.from('{"alg":"ES256"}').toString('base64url')}.${Buffer.from('{"sub":"a"}').toString('base64url')}.${Buffer.from('signature-value').toString('base64url')}`;
    const changed = tamperedToken(jwt);
    expect(changed.split('.')).toHaveLength(3);
    const at = [...changed].findIndex((c, i) => c !== jwt[i]);
    expect(jwt[at + 1]).toMatch(/[A-Za-z0-9_-]/);
  });

  it('a valid batch of batch_size proofs and a valid encrypted credential request pass every check', async () => {
    const applied = applySessionFault(undefined);
    expect(applied.credential).toEqual({});
    const client = await SessionClient.create(walletUnitOf(twp, 'CW-1'), (n) => twp.keyAttestation('CW-1', { batchSize: n }), { allowInsecureUrls: true });
    for (const options of [{ proofs: BATCH_SIZE }, { encryption: true }]) {
      const evidence = SessionClient.newEvidence('CW-1');
      const state = await client.start(capture.offer(), evidence);
      await client.token(state, evidence);
      await client.credential(state, evidence, options);
      expect(await failuresOf({ client, state, evidence }, 'credential')).toEqual([]);
    }
    const sent = lastOf((await runSession(undefined, 'credential')).evidence.exchanges, 'credential');
    expect(sent.request.body).toContain('proofs');
  });

  it.each(SESSION_FAULT_IDS)('%s fails exactly its target check', async (fault) => {
    const info = sessionFaultInfo(fault);
    const kind = info.request as SessionRequestKind;
    const grant = info.grant ?? 'pre-authorized_code';
    // Another session: of `CW-2` for a foreign access token, `transaction_id` or `notification_id`; of `CW-1` for the
    // request whose DPoP proof is replayed.
    const other = info.replaysDpopProof
      ? await runSession(undefined, kind)
      : info.needsOtherSession || info.foreignAccessToken
        ? await runSession(undefined, kind === 'notification' ? 'notification' : kind === 'credential' ? 'credential' : 'deferred', undefined, 'CW-2')
        : undefined;
    const run = await runSession(fault, kind, other, 'CW-1', grant);
    const foreign = info.needsOtherSession || info.foreignAccessToken ? other : undefined;
    const failed = await failuresOf(run, kind, { ...(foreign ? { foreign } : {}), ...(info.replaysDpopProof && other ? { replayed: other } : {}), expired: info.waitsAfterExpiry !== undefined, info });
    expect(failed.map((f) => f.split(':')[0]), failed.join('\n')).toEqual([info.target]);
  });

  it('a refresh token the Authorization Server replaced by another one fails refresh-token (the token-reuse of PP_WS_IA_Reissuance_007_UF)', async () => {
    const run = await runSession(undefined, 'refresh');
    const rotatedOut = capture.issued.refreshTokens.at(-2) as string;
    const request = lastOf(run.evidence.exchanges, 'refresh').request;
    const again = { ...request, body: new URLSearchParams({ ...Object.fromEntries(new URLSearchParams(request.body)), refresh_token: rotatedOut }).toString() };
    const result = await validateSessionRequest(again, { kind: 'refresh', boundKey: run.client.dpopKey.publicJwk, dpopNonce: DPOP_NONCE, refreshTokens: [capture.issued.refreshTokens.at(-1) as string] });
    expect(result.failures).toEqual(['refresh-token']);
  });

  it('every session check is the target of some fault, and every fault traces to a catalogue objective', () => {
    const targets = new Set(Object.values(SESSION_FAULTS).map((f) => f.target));
    for (const check of SESSION_CHECKS) expect(targets.has(check), check).toBe(true);
    for (const info of Object.values(SESSION_FAULTS)) {
      expect(info.testCases.length).toBeGreaterThan(0);
      if (!(SESSION_CHECKS as readonly string[]).includes(info.target)) expect(ISSUER_REQUEST_CHECKS as readonly string[]).toContain(info.target);
    }
  });
});
