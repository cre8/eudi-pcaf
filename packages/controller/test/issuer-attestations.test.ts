// Issuer harness design section 7, level 2, for PP_WS_SM_ClientAttestation, _KeyAttestation and _ProofOfPossession
// (issue 19): every step of every executable definition of these areas, built as the runner builds it
// (`prepareIssuance`, `applyWalletEvent`), is sent to a capture endpoint that judges nothing, and the reference
// validator decides. A step that expects `ISS`, `CONF` or `INFO` (and a fault whose target is no check) passes every
// issuer request check; a step that expects `REJ` fails exactly one: its fault's target, or, after a `wallet-event`,
// the status check of the attestation whose list the event changed. In the authorization code flow the WIA and its PoP
// travel in the pushed authorization request and again in the token request: both are judged, and both must fail the
// same check.
import { randomUUID } from 'node:crypto';
import { type IssuerFaultId, type IssuerRequestCheck, type IssuerTestCaseDefinition, issuerFaultInfo, type RunningServer, sendJson, startServer, variantOf } from '@eudi-pcaf/core';
import { createTestPki, decodeJws, LIST_PROFILES } from '@eudi-pcaf/forge';
import { issuerDefinitions } from '@eudi-pcaf/issuer-definitions';
import { IssuanceClient, WALLET_REDIRECT_URI } from '@eudi-pcaf/issuer-wallet';
import { StatusProvider } from '@eudi-pcaf/status-provider';
import { TrustInfrastructure } from '@eudi-pcaf/trust-infrastructure';
import { checkLote, type LoadedList, validateIssuerRequest } from '@eudi-pcaf/validator';
import { CLIENT_ATTESTATION_HEADER, CLIENT_ATTESTATION_POP_HEADER, publishTlWp, TestWalletProvider, type WalletUnitId } from '@eudi-pcaf/wallet-provider';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { applyWalletEvent, fetchUnusedNonce, newAttestationState, prepareIssuance, presentedNonce, rememberIssuance } from '../src/issuer/attestations';

const CONFIGURATION_ID = 'test_sd_jwt_vc';
const AREAS = /^PP_WS_SM_(ClientAttestation|KeyAttestation|ProofOfPossession)_/;
/** The capture endpoint runs the pre-authorized code flow and the authorization code flow with PAR. */
/**
 * `PP_WS_SM_ProofOfPossession_015_UF` (catalogue section 8.6) waits out the lifetime of a `c_nonce`: its stimulus is a
 * session fault, proven in packages/issuer-wallet/test/session-faults.test.ts and run in issuer-token-run.test.ts.
 */
const SESSION_FAULT_TEST_CASES = ['PP_WS_SM_ProofOfPossession_015_UF'];
const definitions = issuerDefinitions.filter((d) => AREAS.test(d.id) && !SESSION_FAULT_TEST_CASES.includes(d.id));
/**
 * The Attestation Provider's own negative of these areas: a request for a device-bound attestation without KA
 * (`AP_WS_SM_KeyAttestation_104_UF`, the counterpart of the PID only `PP_WS_SM_KeyAttestation_002_UF`), in each category.
 */
const attestationProviderDefinitions = issuerDefinitions.filter((d) => d.id === 'AP_WS_SM_KeyAttestation_104_UF');

async function startCaptureEndpoint() {
  let base = '';
  /** The `state` of each pushed authorization request, by its `request_uri`. */
  const pushed = new Map<string, string>();
  const server: RunningServer = await startServer({ host: '127.0.0.1' }, async (req, res) => {
    const path = new URL(req.url ?? '/', 'http://localhost').pathname;
    if (path === '/par') {
      const chunks: Buffer[] = [];
      for await (const chunk of req) chunks.push(chunk as Buffer);
      const requestUri = `urn:ietf:params:oauth:request_uri:${randomUUID()}`;
      pushed.set(requestUri, new URLSearchParams(Buffer.concat(chunks).toString()).get('state') ?? '');
      return sendJson(res, 201, { request_uri: requestUri, expires_in: 60 });
    }
    if (path === '/.well-known/openid-credential-issuer') {
      return sendJson(res, 200, {
        credential_issuer: base,
        credential_endpoint: `${base}/credential`,
        nonce_endpoint: `${base}/nonce`,
        credential_configurations_supported: {
          [CONFIGURATION_ID]: {
            format: 'dc+sd-jwt',
            vct: 'urn:test:vct',
            cryptographic_binding_methods_supported: ['jwk'],
            credential_signing_alg_values_supported: ['ES256'],
            proof_types_supported: { jwt: { proof_signing_alg_values_supported: ['ES256'] }, attestation: { proof_signing_alg_values_supported: ['ES256'] } },
          },
        },
      });
    }
    if (path === '/.well-known/oauth-authorization-server') {
      return sendJson(res, 200, {
        issuer: base,
        token_endpoint: `${base}/token`,
        authorization_endpoint: `${base}/authorize`,
        pushed_authorization_request_endpoint: `${base}/par`,
        require_pushed_authorization_requests: true,
        code_challenge_methods_supported: ['S256'],
        response_types_supported: ['code'],
        grant_types_supported: ['urn:ietf:params:oauth:grant-type:pre-authorized_code', 'authorization_code'],
        token_endpoint_auth_methods_supported: ['attest_jwt_client_auth'],
      });
    }
    if (path === '/token') return sendJson(res, 200, { access_token: randomUUID(), token_type: 'DPoP', expires_in: 300 });
    if (path === '/nonce') return sendJson(res, 200, { c_nonce: randomUUID() });
    if (path === '/credential') return sendJson(res, 200, { credentials: [{ credential: 'captured~' }] });
    return sendJson(res, 404, { error: 'not_found' });
  });
  base = server.localUrl;
  const offer = (grant: 'pre-authorized_code' | 'authorization_code' = 'pre-authorized_code') =>
    `openid-credential-offer://?credential_offer=${encodeURIComponent(
      JSON.stringify({
        credential_issuer: base,
        credential_configuration_ids: [CONFIGURATION_ID],
        grants: grant === 'authorization_code' ? { authorization_code: { issuer_state: randomUUID() } } : { 'urn:ietf:params:oauth:grant-type:pre-authorized_code': { 'pre-authorized_code': randomUUID() } },
      }),
    )}`;
  /** Stands for the adapter's `authenticateSubject`: the redirect to the wallet with a code, the pushed `state` and `iss`. */
  const authenticate = async (url: string) => {
    const requestUri = new URL(url).searchParams.get('request_uri') ?? '';
    return `${WALLET_REDIRECT_URI}?${new URLSearchParams({ code: randomUUID(), state: pushed.get(requestUri) ?? '', iss: base })}`;
  };
  return { url: base, offer, authenticate, stop: () => server.close() };
}

const header = (headers: Record<string, string>, name: string) => Object.entries(headers).find(([key]) => key.toLowerCase() === name.toLowerCase())?.[1];

/** The `jti` of a PoP, where a fault left it a JWT with one. */
const jtiOf = (pop: string): string | undefined => {
  try {
    const jti = decodeJws(pop).payload.jti;
    return typeof jti === 'string' ? jti : undefined;
  } catch {
    return undefined;
  }
};

let status: StatusProvider;
let trust: TrustInfrastructure;
let twp: TestWalletProvider;
let tlWp: LoadedList;
let capture: Awaited<ReturnType<typeof startCaptureEndpoint>>;

beforeAll(async () => {
  const pki = await createTestPki();
  status = await new StatusProvider().start({ host: '127.0.0.1' });
  trust = await new TrustInfrastructure().start({ host: '127.0.0.1' });
  const { url, jws } = await publishTlWp(trust, 'issuer-attestations', pki);
  const loaded = await checkLote(jws, { id: 'TL-WP', url, loteType: LIST_PROFILES['TL-WP'].loteType, schemeOperatorCertificatePem: pki.schemeOperators['TL-WP'].certificate.pem });
  if (!loaded.list) throw new Error(`TL-WP does not load: ${JSON.stringify(loaded.checks)}`);
  tlWp = loaded.list;
  twp = await TestWalletProvider.create({ pki, statusProvider: status, runId: 'issuer-attestations' });
  capture = await startCaptureEndpoint();
}, 120_000);

afterAll(async () => {
  await capture?.stop();
  await status?.stop();
  await trust?.stop();
});

/** Runs the steps of a definition against the capture endpoint; returns, per issuance step, the failed checks and the expected ones. */
async function selfValidate(definition: IssuerTestCaseDefinition) {
  const state = newAttestationState();
  const usedNonces: string[] = [];
  const usedPopJtis: string[] = [];
  let changedStatus: IssuerRequestCheck | undefined;
  const outcomes: { step: number; request: string; failed: string[]; expected: string[]; details: string }[] = [];
  for (const [index, step] of definition.steps.entries()) {
    const run = step.run;
    if (run?.kind === 'wallet-event') {
      await applyWalletEvent(run, { twp, statusProvider: status, namespace: 'issuer-attestations', state, skewSeconds: 300 });
      changedStatus = run.event === 'revoke-wscd' || run.event === 'suspend-wscd' || run.statusList?.of === 'ka' ? 'ka-status' : 'wia-status';
      continue;
    }
    if (run?.kind !== 'issuance') throw new Error(`${definition.id} step ${index + 1}: ${run?.kind} is not an issuance`);
    // As the runner does: the nonce of another session is fetched outside the issuance of the step and used nowhere else.
    const other = (run.faults as IssuerFaultId[]).some((f) => issuerFaultInfo(f).replay === 'other-session-c_nonce') ? await fetchUnusedNonce(`${capture.url}/nonce`) : undefined;
    if (other) {
      expect(other.cNonce, 'the nonce of another session').toEqual(expect.any(String));
      expect(usedNonces, 'the nonce of another session was presented in no request').not.toContain(other.cNonce);
    }
    const prepared = await prepareIssuance(run, twp, state, other?.cNonce ? { otherSessionCNonce: other.cNonce } : {});
    const client = await IssuanceClient.create(prepared.unit, { allowInsecureUrls: true, hooks: prepared.hooks });
    const evidence = await client.issue({ offer: capture.offer(run.grant), signedMetadata: false, grant: run.grant, ...(run.grant === 'authorization_code' ? { authenticate: capture.authenticate } : {}) });
    expect(evidence.error, evidence.error).toBeUndefined();
    const { proofs } = JSON.parse(evidence.exchanges.filter((e) => e.step === 'credential').at(-1)!.request.body ?? '{}') as { proofs?: unknown };
    const [fault] = run.faults as IssuerFaultId[];
    // A step without a fault after a wallet-event fails the status check of the attestation whose entry the event changed:
    // the reference validator accepts the status VALID only, whatever the step expects of the Provider (`INFO` for a
    // suspended entry).
    const target = fault ? issuerFaultInfo(fault).target : changedStatus;
    // The requests that authenticate the client: the pushed authorization request (authorization code flow), the token request.
    const authenticating = evidence.exchanges.filter((e) => e.step === 'par' || e.step === 'token');
    expect(authenticating.map((e) => e.step), `${definition.id} step ${index + 1}`).toEqual(run.grant === 'authorization_code' ? ['par', 'token'] : ['token']);
    for (const exchange of authenticating) {
      const request = exchange.request;
      const clientAttestationPop = header(request.headers, CLIENT_ATTESTATION_POP_HEADER);
      const result = await validateIssuerRequest(
        { clientAttestation: header(request.headers, CLIENT_ATTESTATION_HEADER), clientAttestationPop, clientId: new URLSearchParams(request.body).get('client_id') ?? undefined, proofs },
        {
          walletProviders: tlWp,
          authorizationServer: capture.url,
          credentialIssuer: capture.url,
          cNonce: evidence.cNonce!,
          usedNonces: [...usedNonces],
          usedPopJtis: [...usedPopJtis],
          allowLoopbackHttp: true,
          requireKeyAttestationNonce: Boolean(run.keyAttestationNonce || run.proofType === 'attestation'),
        },
      );
      const failures = result.checks.filter((c) => c.status === 'fail');
      outcomes.push({ step: index + 1, request: exchange.step, failed: failures.map((c) => c.check), expected: target ? [target] : [], details: failures.map((c) => `${c.check}: ${c.detail}`).join('\n') });
    }
    usedNonces.push(evidence.cNonce!);
    for (const exchange of authenticating) {
      const pop = header(exchange.request.headers, CLIENT_ATTESTATION_POP_HEADER);
      const jti = pop ? jtiOf(pop) : undefined;
      if (jti) usedPopJtis.push(jti);
    }
    rememberIssuance(state, (run.walletUnit ?? 'CW-1') as WalletUnitId, evidence);
  }
  return outcomes;
}

describe('issuer definitions of the security mechanisms (level 2)', () => {
  it('covers the 39 test cases of issue 19 and the 29 of the coverage audit (issuer catalogue section 8.5)', () => {
    expect(new Set(definitions.map((d) => d.id)).size).toBe(68);
    expect(issuerDefinitions.filter((d) => AREAS.test(d.id) && SESSION_FAULT_TEST_CASES.includes(d.id)).map(variantOf)).toEqual(['SD+PA']);
  });

  it('runs the client attestation test cases in the authorization code flow too', () => {
    const inAc = new Set(definitions.filter((d) => /ClientAttestation/.test(d.id) && variantOf(d) === 'SD+AC').map((d) => d.id.replace('PP_WS_SM_ClientAttestation_', '')));
    // All but those whose result does not depend on the request that carries the WIA: unobtainable status, maintenance period.
    expect([...inAc].sort()).toEqual(
      Array.from({ length: 29 }, (_, i) => String(i + 1).padStart(3, '0'))
        .filter((n) => !['013', '015', '016'].includes(n))
        .map((n) => (['001', '019'].includes(n) ? n : `${n}_UF`)),
    );
  });

  it.each(definitions.map((d) => [`${d.id} [${variantOf(d)}]`, d] as const))('%s: each step fails exactly the check it targets', async (_, definition) => {
    for (const outcome of await selfValidate(definition)) expect(outcome.failed, `step ${outcome.step} (${outcome.request} request)\n${outcome.details}`).toEqual(outcome.expected);
  }, 120_000);

  // Review of 2026-12-18: what a later step replays is a `c_nonce` an answered request presented.
  it('remembers the c_nonce of an answered credential request only where the request presented it', () => {
    const jws = (payload: object) => `${Buffer.from('{"alg":"ES256"}').toString('base64url')}.${Buffer.from(JSON.stringify(payload)).toString('base64url')}.c2ln`;
    const credential = (proofs: object, status = 200) => ({
      step: 'credential' as const,
      attempt: 1,
      at: '',
      request: { method: 'POST', url: 'https://pp.example/credential', headers: {}, body: JSON.stringify({ proofs }) },
      response: { status, headers: {}, body: '{}' },
    });
    const issued = [{}] as never[];
    const evidenceOf = (cNonce: string, exchange: ReturnType<typeof credential>, credentials = issued) => ({ walletUnit: 'CW-1', exchanges: [exchange], credentials, cNonce }) as never;
    expect(presentedNonce(credential({ jwt: [jws({ nonce: 'n-1' })] }))).toBe('n-1');
    expect(presentedNonce(credential({ attestation: [jws({ nonce: 'n-2' })] }))).toBe('n-2');
    expect(presentedNonce(credential({ jwt: ['no-jwt'] }))).toBeUndefined();

    const state = newAttestationState();
    rememberIssuance(state, 'CW-1', evidenceOf('fetched-1', credential({ jwt: [jws({ nonce: 'fetched-1' })] })));
    expect(state.last.get('CW-1')?.cNonce).toBe('fetched-1');
    // `ka.nonce-other-session` or `proof.nonce-random`, answered with a credential: the fetched `c_nonce` was never presented.
    rememberIssuance(state, 'CW-1', evidenceOf('fetched-2', credential({ attestation: [jws({ nonce: 'of-another-session' })] })));
    expect(state.last.get('CW-1')?.cNonce).toBe('fetched-1');
    // A refused request leaves nothing to replay either.
    rememberIssuance(state, 'CW-1', evidenceOf('fetched-3', credential({ jwt: [jws({ nonce: 'fetched-3' })] }, 400), []));
    expect(state.last.get('CW-1')?.cNonce).toBe('fetched-1');
    rememberIssuance(state, 'CW-1', evidenceOf('fetched-4', credential({ attestation: [jws({ nonce: 'fetched-4' })] })));
    expect(state.last.get('CW-1')?.cNonce).toBe('fetched-4');
  });

  it('has AP_WS_SM_KeyAttestation_104_UF in the three categories', () => {
    expect(attestationProviderDefinitions.map(variantOf).sort()).toEqual(['SD+PA+E', 'SD+PA+PB', 'SD+PA+Q']);
  });

  it.each(attestationProviderDefinitions.map((d) => [`${d.id} [${variantOf(d)}]`, d] as const))('%s: the request without KA fails exactly ka-format', async (_, definition) => {
    const outcomes = await selfValidate(definition);
    expect(outcomes.map((o) => o.failed)).toEqual([['ka-format']]);
    for (const outcome of outcomes) expect(outcome.failed, outcome.details).toEqual(outcome.expected);
  }, 120_000);

  // The Attestation Provider's level test with the `attestation` proof type (the counterpart of the PID only `PP_WS_SM_KeyAttestation_024_UF`).
  const levelDefinitions = issuerDefinitions.filter((d) => d.id === 'AP_WS_SM_KeyAttestation_105_UF');

  it.each(levelDefinitions.map((d) => [`${d.id} [${variantOf(d)}]`, d] as const))('%s: each KA below the required level, sent as the attestation proof type, fails exactly ka-levels', async (_, definition) => {
    const outcomes = await selfValidate(definition);
    expect(outcomes.map((o) => o.failed)).toEqual(Array(4).fill(['ka-levels']));
    for (const outcome of outcomes) expect(outcome.failed, outcome.details).toEqual(outcome.expected);
  }, 120_000);
});
