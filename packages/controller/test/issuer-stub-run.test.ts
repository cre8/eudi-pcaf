// The issuer runner, the session steps and the evaluators end to end, against a stub Provider on 127.0.0.1. The suite has
// no reference issuer of its own (issuer catalogue section 9, step 3: EUDIPLO is the reference, in its own CI job), so
// this stub stands in for the behaviours a few test cases tell apart, each one a switch:
//
// - a second credential request on one access token: served, or refused (`PP_WS_SM_TokenBinding_005_UF`, the control of
//   the DPoP replay);
// - a reused DPoP `jti`: refused, or not noticed; a DPoP server nonce that changes with every request;
// - an encrypted credential response: as requested, or in the clear (`PP_WS_SH_Encryption_001`, the control of the
//   encryption negatives);
// - the error body of a refused request: an OpenID4VCI error code, or the body a web framework writes;
// - deferred issuance with its `transaction_id` rules (`PP_WS_IA_Deferred_002_UF`, `_003_UF`).
//
// The stub checks nothing else: no WIA, no KA, no proof signature. It issues real SD-JWT VCs with the key the Test
// Registrar generated for it, so `ISS` is judged by the reference validator as in a run against a product.
import { createPublicKey, randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { type IssuerAdapter, type IssuerIcs, type IssuerTestEnvironment, type RunningServer, sendJson, startServer } from '@eudi-pcaf/core';
import { decodeJws, issueSdJwtVc, PID_VCT } from '@eudi-pcaf/forge';
import { issuerDefinitions } from '@eudi-pcaf/issuer-definitions';
import { decryptJwe, encryptJwe, generateEncryptionKey } from '@eudi-pcaf/issuer-wallet';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { type IssuerRunReport, runIssuerConformance } from '../src/issuer/runner';

const CONFIGURATION = 'stub-pid-sd-jwt-vc';
const PRE_AUTHORIZED = 'urn:ietf:params:oauth:grant-type:pre-authorized_code';

interface Behaviour {
  /** A second credential request with the same access token is served; default true. */
  severalRequestsPerToken?: boolean;
  /** A DPoP proof whose `jti` was seen before is refused; default true. */
  tracksJti?: boolean;
  /** The credential endpoint requires a DPoP server nonce and issues a new one with every answer; default false. */
  rotatingDpopNonce?: boolean;
  /** How a requested encrypted response comes back; default `jwe`. */
  response?: 'jwe' | 'plain';
  /** A refused credential request is answered with the error body of a web framework, not an OpenID4VCI error code. */
  frameworkErrors?: boolean;
}

interface Deferred {
  accessToken: string;
  holder: JsonWebKey;
  ready: boolean;
  redeemed: boolean;
}

/** The stub Provider and its adapter. */
async function startStub(behaviour: Behaviour) {
  let base = '';
  let signer: Parameters<typeof issueSdJwtVc>[0]['signer'] | undefined;
  const requestKey = generateEncryptionKey();
  const codes = new Map<string, { deferred: boolean }>();
  const tokens = new Map<string, { deferred: boolean; credentialRequests: number }>();
  const transactions = new Map<string, Deferred>();
  const jtis = new Set<string>();
  let dpopNonce = randomUUID();

  const issue = async (holder: JsonWebKey) => {
    if (!signer) throw new Error('the stub is not set up');
    // Twelve hours without a status reference: short-lived, as `status-reference` accepts (VCR_01).
    const issued = await issueSdJwtVc({ signer, issuer: base, holderPublicJwk: holder, vct: PID_VCT, claims: { given_name: 'Erika', family_name: 'Mustermann' }, validitySeconds: 12 * 3600 });
    return { credentials: [{ credential: issued.compact }] };
  };
  const refuse = (res: Parameters<typeof sendJson>[0], status: number, code: string) =>
    sendJson(res, status, behaviour.frameworkErrors ? { statusCode: status, message: `Refused (${code})`, error: status === 400 ? 'Bad Request' : 'Unauthorized' } : { error: code });
  const unauthorized = (res: Parameters<typeof sendJson>[0], code: string) => {
    res.setHeader('WWW-Authenticate', `DPoP error="${code}"`);
    return sendJson(res, 401, { error: code });
  };

  const server: RunningServer = await startServer({ host: '127.0.0.1' }, async (req, res, buffered) => {
    const path = new URL(req.url ?? '/', 'http://localhost').pathname;
    const raw = buffered.toString('utf8');
    const accessToken = String(req.headers.authorization ?? '').split(' ')[1] ?? '';
    if (path === '/.well-known/openid-credential-issuer') {
      return sendJson(res, 200, {
        credential_issuer: base,
        credential_endpoint: `${base}/credential`,
        nonce_endpoint: `${base}/nonce`,
        deferred_credential_endpoint: `${base}/deferred`,
        credential_request_encryption: { jwks: { keys: [{ ...requestKey.publicJwk, kid: 'request-key', alg: 'ECDH-ES', use: 'enc' }] }, enc_values_supported: ['A128GCM'], encryption_required: false },
        credential_response_encryption: { alg_values_supported: ['ECDH-ES'], enc_values_supported: ['A128GCM'], encryption_required: false },
        credential_configurations_supported: {
          [CONFIGURATION]: {
            format: 'dc+sd-jwt',
            vct: PID_VCT,
            cryptographic_binding_methods_supported: ['jwk'],
            credential_signing_alg_values_supported: ['ES256'],
            proof_types_supported: { jwt: { proof_signing_alg_values_supported: ['ES256'] } },
          },
        },
      });
    }
    if (path === '/.well-known/oauth-authorization-server') {
      return sendJson(res, 200, { issuer: base, token_endpoint: `${base}/token`, grant_types_supported: [PRE_AUTHORIZED], token_endpoint_auth_methods_supported: ['attest_jwt_client_auth'], dpop_signing_alg_values_supported: ['ES256'] });
    }
    if (path === '/token') {
      const code = codes.get(new URLSearchParams(raw).get('pre-authorized_code') ?? '');
      if (!code) return sendJson(res, 400, { error: 'invalid_grant' });
      const token = randomUUID();
      tokens.set(token, { deferred: code.deferred, credentialRequests: 0 });
      return sendJson(res, 200, { access_token: token, token_type: 'DPoP', expires_in: 300 });
    }
    if (path === '/nonce') return sendJson(res, 200, { c_nonce: randomUUID() });
    if (path === '/credential') {
      const session = tokens.get(accessToken);
      if (!session) return unauthorized(res, 'invalid_token');
      const dpop = decodeJws(String(req.headers.dpop ?? '')).payload as { jti?: string; nonce?: string };
      if (behaviour.rotatingDpopNonce) {
        const expected = dpopNonce;
        dpopNonce = randomUUID();
        res.setHeader('DPoP-Nonce', dpopNonce);
        if (dpop.nonce !== expected) return unauthorized(res, 'use_dpop_nonce');
      }
      if (behaviour.tracksJti !== false && jtis.has(String(dpop.jti))) return unauthorized(res, 'invalid_dpop_proof');
      jtis.add(String(dpop.jti));
      if (behaviour.severalRequestsPerToken === false && session.credentialRequests > 0) return unauthorized(res, 'invalid_token');
      session.credentialRequests += 1;
      const encrypted = String(req.headers['content-type']).startsWith('application/jwt');
      const body = JSON.parse(encrypted ? decryptJwe(raw, requestKey.privateJwk).plaintext : raw) as {
        proofs?: { jwt?: string[] };
        credential_response_encryption?: { jwk: JsonWebKey & { alg?: string; kid?: string }; enc: string };
      };
      const encryption = body.credential_response_encryption;
      if (encryption) {
        const onCurve = (() => {
          try {
            createPublicKey({ key: { kty: encryption.jwk.kty, crv: encryption.jwk.crv, x: encryption.jwk.x, y: encryption.jwk.y } as never, format: 'jwk' });
            return true;
          } catch {
            return false;
          }
        })();
        if (encryption.jwk.alg !== 'ECDH-ES' || encryption.enc !== 'A128GCM' || !onCurve) return refuse(res, 400, 'invalid_encryption_parameters');
      }
      const holder = decodeJws(body.proofs?.jwt?.[0] ?? '').header.jwk as JsonWebKey;
      if (session.deferred) {
        const transactionId = randomUUID();
        transactions.set(transactionId, { accessToken, holder, ready: false, redeemed: false });
        return sendJson(res, 202, { transaction_id: transactionId, interval: 0 });
      }
      const response = JSON.stringify(await issue(holder));
      if (encryption && behaviour.response !== 'plain') {
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/jwt');
        return res.end(encryptJwe(response, encryption.jwk, encryption.enc, encryption.jwk.kid ? { kid: encryption.jwk.kid } : {}));
      }
      return sendJson(res, 200, JSON.parse(response));
    }
    if (path === '/deferred') {
      const transactionId = (JSON.parse(raw) as { transaction_id?: string }).transaction_id ?? '';
      const transaction = transactions.get(transactionId);
      if (!transaction || transaction.accessToken !== accessToken || transaction.redeemed) return sendJson(res, 400, { error: 'invalid_transaction_id' });
      if (!transaction.ready) return sendJson(res, 202, { transaction_id: transactionId, interval: 0 });
      transaction.redeemed = true;
      return sendJson(res, 200, await issue(transaction.holder));
    }
    return sendJson(res, 404, { error: 'not_found' });
  });
  base = server.localUrl;

  const adapter: IssuerAdapter = {
    name: 'stub',
    enrol: async () => undefined,
    setUp: async (env: IssuerTestEnvironment) => {
      const [certificate] = env.credentialSigningCertificates;
      if (!certificate?.privateJwk) throw new Error('the Test Registrar generated no credential signing key');
      const der = (pem: string) => ({ der: new Uint8Array(Buffer.from(pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, ''), 'base64')) });
      signer = {
        chain: certificate.chainPem.map(der),
        key: { privateKey: await crypto.subtle.importKey('jwk', certificate.privateJwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']) },
      } as never;
    },
    createOffer: async (request) => {
      const code = randomUUID();
      codes.set(code, { deferred: request.deferred === true });
      const offer = { credential_issuer: base, credential_configuration_ids: request.configurations, grants: { [PRE_AUTHORIZED]: { 'pre-authorized_code': code } } };
      return { offer: `openid-credential-offer://?credential_offer=${encodeURIComponent(JSON.stringify(offer))}`, sessionId: code };
    },
    completeDeferred: async (transactionId) => {
      const transaction = transactions.get(transactionId);
      if (transaction) transaction.ready = true;
    },
  };
  return { adapter, stop: () => server.close() };
}

const ics = (dpopNonce: boolean): IssuerIcs => ({
  profiles: ['P-PID', 'P-SD', 'P-PA', 'P-DB', 'P-ENC', 'P-DEF'],
  items: { 'ICS-02.SD': CONFIGURATION, 'ICS-03.tx_code': 'without', 'ICS-10': 'Yes', 'ICS-12': 'Yes', 'ICS-13.dpop_nonce': dpopNonce ? 'Yes' : 'No' },
});

let reportDir: string;

beforeAll(async () => {
  reportDir = await mkdtemp(join(tmpdir(), 'issuer-stub-run-'));
});

afterAll(async () => {
  await rm(reportDir, { recursive: true, force: true });
});

async function run(behaviour: Behaviour, only: string[], concurrency?: number): Promise<IssuerRunReport> {
  const stub = await startStub(behaviour);
  try {
    const { report } = await runIssuerConformance({ adapter: stub.adapter, ics: ics(behaviour.rotatingDpopNonce === true), definitions: issuerDefinitions, only, reportDir, harnessHost: '127.0.0.1', ...(concurrency ? { concurrency } : {}) });
    expect(report.run.error).toBeUndefined();
    return report;
  } finally {
    await stub.stop();
  }
}

const resultOf = (report: IssuerRunReport, id: string) => {
  const result = report.results.find((r) => r.testCase === id && r.variant === 'SD+PA');
  if (!result) throw new Error(`${id} [SD+PA] is not in the report`);
  return result;
};
const steps = (report: IssuerRunReport, id: string) => resultOf(report, id).steps.map((s) => `${s.verdict}: ${s.reason}`);
const verdicts = (report: IssuerRunReport, id: string) => resultOf(report, id).steps.map((s) => s.verdict);

const REPLAY = 'PP_WS_SM_TokenBinding_005_UF';
const ENCRYPTION = ['PP_WS_SH_Encryption_001', 'PP_WS_SH_Encryption_002_UF', 'PP_WS_SH_Encryption_003_UF'];
const DEFERRED = ['PP_WS_IA_Deferred_002_UF', 'PP_WS_IA_Deferred_003_UF'];

describe('the issuer runner against a stub Provider', () => {
  it('a Provider that behaves as the test cases expect passes them, each rejection at the request that carried the fault', async () => {
    const report = await run({}, [REPLAY, ...ENCRYPTION, ...DEFERRED]);
    for (const id of ['PP_WS_IA_MainInteraction_001', REPLAY, ...ENCRYPTION, ...DEFERRED]) expect(resultOf(report, id).verdict, `${id}\n${steps(report, id).join('\n')}`).toBe('PASS');
    // The control of the replay: a second request with the same access token and a fresh DPoP proof is served.
    expect(steps(report, REPLAY)[1]).toMatch(/^PASS: recorded: the Provider issued 1 credential/);
    expect(steps(report, REPLAY)[2]).toBe('PASS: recorded: no credential; credential HTTP 401 error invalid_dpop_proof');
    expect(steps(report, 'PP_WS_SH_Encryption_001')[0]).toMatch(/response-encrypted passed \(a compact JWE \(application\/jwt\) with alg ECDH-ES, enc A128GCM, kid [0-9a-f-]+, as requested, not compressed/);
    // The encryption negatives are gated on the encryption positive, in the same variant.
    for (const id of ENCRYPTION.slice(1)) expect(resultOf(report, id).control).toEqual({ id: 'PP_WS_SH_Encryption_001', verdict: 'PASS' });
    expect(steps(report, 'PP_WS_SH_Encryption_002_UF')).toEqual(Array(2).fill('PASS: rejected at credential: HTTP 400, error invalid_encryption_parameters'));
    expect(steps(report, 'PP_WS_IA_Deferred_002_UF').slice(1)).toEqual(Array(2).fill('PASS: rejected at deferred: HTTP 400, error invalid_transaction_id'));
    expect(steps(report, 'PP_WS_IA_Deferred_003_UF')[1]).toBe(
      'PASS: rejected at deferred: HTTP 400, error invalid_transaction_id; the adapter completed the deferred issuance before the deferred credential request, so a Provider that accepts the request answers it with the credential',
    );
  }, 120_000);

  it('runs test cases concurrently with the same verdicts, each negative after its control', async () => {
    const only = [REPLAY, ...ENCRYPTION, ...DEFERRED];
    const sequential = await run({}, only);
    const concurrent = await run({}, only, 4);
    const byKey = (report: IssuerRunReport) => Object.fromEntries(report.results.map((r) => [`${r.testCase} ${r.variant}`, r.verdict]));
    expect(byKey(concurrent)).toEqual(byKey(sequential));
    for (const id of ENCRYPTION.slice(1)) expect(resultOf(concurrent, id).control).toEqual({ id: 'PP_WS_SH_Encryption_001', verdict: 'PASS' });
  }, 240_000);

  it('a Provider that serves one credential request per access token leaves the replay step NOT APPLICABLE', async () => {
    const report = await run({ severalRequestsPerToken: false }, [REPLAY]);
    expect(verdicts(report, REPLAY)).toEqual(['PASS', 'PASS', 'NOT APPLICABLE']);
    expect(steps(report, REPLAY)[1]).toBe('PASS: recorded: no credential; credential HTTP 401 error invalid_token');
    expect(steps(report, REPLAY)[2]).toMatch(/step 2, the same request without the reused dpop-proof, was not answered with a credential/);
    expect(resultOf(report, REPLAY)).toMatchObject({ verdict: 'PASS', reason: expect.stringContaining('step 3 not applicable') });
  }, 120_000);

  // RFC 9449 section 11.1: "servers can store the jti value"; no MUST, so the accepted replay is recorded (`INFO`).
  it('a Provider that does not notice a reused DPoP proof has the accepted replay recorded', async () => {
    const report = await run({ tracksJti: false }, [REPLAY]);
    expect(verdicts(report, REPLAY)).toEqual(['PASS', 'PASS', 'PASS']);
    expect(steps(report, REPLAY)[2]).toMatch(/^PASS: recorded: the Provider issued 1 credential\(s\), bound to 1 distinct key\(s\); the Provider accepted the replayed DPoP proof within its acceptance window: it does not track jti values/);
  }, 120_000);

  it('a DPoP server nonce that refuses the replayed proof is recorded, and the report says the nonce refused it', async () => {
    const report = await run({ tracksJti: false, rotatingDpopNonce: true }, [REPLAY]);
    expect(verdicts(report, REPLAY)).toEqual(['PASS', 'PASS', 'PASS']);
    const replay = resultOf(report, REPLAY).steps[2];
    expect(replay.reason).toMatch(/^recorded: no credential; credential HTTP 401 error use_dpop_nonce; the Provider refused the replayed proof for its nonce/);
    // The replayed proof is sent once: no second attempt with the same proof.
    expect(replay.exchanges.filter((e) => e.step === 'credential')).toHaveLength(1);
  }, 120_000);

  it('a response in the clear fails the encryption positive, and its negatives are then INCONCLUSIVE', async () => {
    const report = await run({ response: 'plain' }, ENCRYPTION);
    expect(resultOf(report, 'PP_WS_SH_Encryption_001').verdict).toBe('FAIL');
    expect(steps(report, 'PP_WS_SH_Encryption_001')[0]).toMatch(/response-encrypted failed \(the response body is not a compact JWE of five parts; its media type is application\/json, not application\/jwt\)/);
    for (const id of ENCRYPTION.slice(1)) {
      expect(resultOf(report, id)).toMatchObject({ verdict: 'INCONCLUSIVE', reason: expect.stringContaining('positive control PP_WS_SH_Encryption_001 did not pass') });
    }
  }, 120_000);

  it('the error body of a web framework is no OAuth error object', async () => {
    const report = await run({ frameworkErrors: true }, ENCRYPTION.slice(1));
    for (const id of ENCRYPTION.slice(1)) {
      expect(resultOf(report, id).verdict).toBe('FAIL');
      for (const step of steps(report, id)) expect(step).toMatch(/^FAIL: HTTP 400 at credential without an OAuth or OpenID4VCI error object; the body's error "Bad Request" is no error code/);
    }
  }, 120_000);
});
