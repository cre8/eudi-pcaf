// The test cases of the Wallet Instance Attestation, its proof of possession, the key attestation and the key proof
// (`PP_WS_SM_ClientAttestation`, `PP_WS_SM_KeyAttestation`, `PP_WS_SM_ProofOfPossession`) end to end through the issuer
// runner, in the pre-authorized code flow and in the authorization code flow with PAR, against a Provider on 127.0.0.1
// that decides with the reference validator: it authenticates the client at the pushed authorization request and at the
// token request with the checks of `validateIssuerRequest`, checks `proofs`, the KA and the key proof at the credential
// endpoint with the same function, and issues a real SD-JWT VC with the key the Test Registrar generated for it.
//
// The suite has no reference issuer of its own (issuer harness design, decision 2: EUDIPLO is the reference, in its own
// CI job). This Provider is none either: it has no DPoP, PKCE or status management, and it is as strict as the reference
// validator where the catalogue only records the outcome (`INFO`). What it shows is that the runner, the fault layer and
// the evaluators agree with the reference validator for every step of these test cases: a Provider that checks what the
// validator checks passes them all, each rejection at the request that carried the fault, and one that does not
// authenticate the client at the pushed authorization request fails the authorization code variants.
import { randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { AuthorizationEndpointError, type IssuerAdapter, type IssuerIcs, type IssuerTestEnvironment, type RunningServer, sendJson, startServer } from '@eudi-pcaf/core';
import { decodeJws, issueSdJwtVc, PID_VCT } from '@eudi-pcaf/forge';
import { issuerDefinitions } from '@eudi-pcaf/issuer-definitions';
import { checkLote, type LoadedList, validateIssuerRequest } from '@eudi-pcaf/validator';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { type IssuerRunReport, type IssuerTestCaseRecord, runIssuerConformance } from '../src/issuer/runner';

const CONFIGURATION = 'validating-pid-sd-jwt-vc';
const PRE_AUTHORIZED = 'urn:ietf:params:oauth:grant-type:pre-authorized_code';

interface Behaviour {
  /** The pushed authorization request authenticates the client (RFC 9126 section 2.1); default true. */
  authenticatesAtPar?: boolean;
  /** The clock tolerance the Provider applies and declares (ICS-14.T_skew), seconds; default 10. */
  skewSeconds?: number;
  /** The credential configuration also lists the proof type `di_vp`; default false. */
  listsDiVp?: boolean;
  /**
   * How the Provider checks a new version of `TL-WP` (`refreshTrust`). Default: with the scheme operator certificate it
   * was configured with, as the reference validator does; a version that fails is not used and the previous one stays.
   * `embedded-certificate`: with the certificate the `x5c` header of the seal brings, whoever issued it.
   */
  verifiesTlWpWith?: 'embedded-certificate';
}

const header = (headers: Record<string, string | string[] | undefined>, name: string) => {
  const value = headers[name.toLowerCase()];
  return Array.isArray(value) ? value[0] : value;
};

const tryPayload = (jwt: unknown): Record<string, unknown> | undefined => {
  try {
    return decodeJws(String(jwt)).payload as Record<string, unknown>;
  } catch {
    return undefined;
  }
};

/** A Provider whose decisions are the reference validator's, and its adapter. */
async function startValidatingProvider(behaviour: Behaviour) {
  const skewSeconds = behaviour.skewSeconds ?? 10;
  let base = '';
  let signer: Parameters<typeof issueSdJwtVc>[0]['signer'] | undefined;
  let walletProviders: LoadedList | undefined;
  let tlWpSource: Parameters<typeof checkLote>[1] | undefined;
  const preAuthorizedCodes = new Set<string>();
  const pushed = new Map<string, { state: string; redirectUri: string }>();
  const authorizationCodes = new Set<string>();
  const tokens = new Map<string, { clientId?: string }>();
  const issuedNonces = new Set<string>();
  const usedNonces: string[] = [];
  const usedPopJtis: string[] = [];

  const validate = (input: Parameters<typeof validateIssuerRequest>[0], cNonce: string, attestationProof = false) => {
    if (!walletProviders) throw new Error('the Provider has not loaded TL-WP');
    return validateIssuerRequest(input, {
      walletProviders,
      authorizationServer: base,
      credentialIssuer: base,
      cNonce,
      usedNonces: [...usedNonces],
      usedPopJtis: [...usedPopJtis],
      proofTypesSupported: ['jwt', 'attestation', ...(behaviour.listsDiVp ? ['di_vp'] : [])],
      requireKeyAttestationNonce: attestationProof,
      skewSeconds,
      allowLoopbackHttp: true,
    });
  };

  /** Client authentication with WIA and PoP: undefined when every check of the WIA and its PoP passed, else the failure. */
  const clientAuthenticationFailure = async (headers: Record<string, string | string[] | undefined>, form: URLSearchParams): Promise<string | undefined> => {
    const clientAttestationPop = header(headers, 'OAuth-Client-Attestation-PoP');
    const result = await validate({ clientAttestation: header(headers, 'OAuth-Client-Attestation'), clientAttestationPop, clientId: form.get('client_id') ?? undefined }, '');
    const failed = result.checks.find((c) => c.check.startsWith('wia') && c.status === 'fail');
    if (failed) return `${failed.check}: ${failed.detail}`;
    const jti = tryPayload(clientAttestationPop)?.jti;
    if (typeof jti === 'string') usedPopJtis.push(jti);
    return undefined;
  };
  const invalidClient = (res: Parameters<typeof sendJson>[0], description: string) => sendJson(res, 401, { error: 'invalid_client', error_description: description });

  const server: RunningServer = await startServer({ host: '127.0.0.1' }, async (req, res, buffered) => {
    const path = new URL(req.url ?? '/', 'http://localhost').pathname;
    const raw = buffered.toString('utf8');
    if (path === '/.well-known/openid-credential-issuer') {
      return sendJson(res, 200, {
        credential_issuer: base,
        credential_endpoint: `${base}/credential`,
        nonce_endpoint: `${base}/nonce`,
        credential_configurations_supported: {
          [CONFIGURATION]: {
            format: 'dc+sd-jwt',
            vct: PID_VCT,
            cryptographic_binding_methods_supported: ['jwk'],
            credential_signing_alg_values_supported: ['ES256'],
            proof_types_supported: {
              jwt: { proof_signing_alg_values_supported: ['ES256'] },
              attestation: { proof_signing_alg_values_supported: ['ES256'] },
              ...(behaviour.listsDiVp ? { di_vp: { proof_signing_alg_values_supported: ['ES256'] } } : {}),
            },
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
        grant_types_supported: [PRE_AUTHORIZED, 'authorization_code'],
        token_endpoint_auth_methods_supported: ['attest_jwt_client_auth'],
        dpop_signing_alg_values_supported: ['ES256'],
      });
    }
    if (path === '/par') {
      const form = new URLSearchParams(raw);
      if (behaviour.authenticatesAtPar !== false) {
        const failure = await clientAuthenticationFailure(req.headers, form);
        if (failure) return invalidClient(res, failure);
      }
      const requestUri = `urn:ietf:params:oauth:request_uri:${randomUUID()}`;
      pushed.set(requestUri, { state: form.get('state') ?? '', redirectUri: form.get('redirect_uri') ?? '' });
      return sendJson(res, 201, { request_uri: requestUri, expires_in: 60 });
    }
    if (path === '/token') {
      const form = new URLSearchParams(raw);
      const failure = await clientAuthenticationFailure(req.headers, form);
      if (failure) return invalidClient(res, failure);
      const known =
        form.get('grant_type') === PRE_AUTHORIZED ? preAuthorizedCodes.delete(form.get('pre-authorized_code') ?? '') : form.get('grant_type') === 'authorization_code' && authorizationCodes.delete(form.get('code') ?? '');
      if (!known) return sendJson(res, 400, { error: 'invalid_grant' });
      const token = randomUUID();
      tokens.set(token, { ...(form.get('client_id') ? { clientId: form.get('client_id') as string } : {}) });
      return sendJson(res, 200, { access_token: token, token_type: 'DPoP', expires_in: 300 });
    }
    if (path === '/nonce') {
      const cNonce = randomUUID();
      issuedNonces.add(cNonce);
      res.setHeader('Cache-Control', 'no-store');
      return sendJson(res, 200, { c_nonce: cNonce });
    }
    if (path === '/credential') {
      const session = tokens.get(String(req.headers.authorization ?? '').split(' ')[1] ?? '');
      if (!session) {
        res.setHeader('WWW-Authenticate', 'DPoP error="invalid_token"');
        return sendJson(res, 401, { error: 'invalid_token' });
      }
      let body: { proofs?: unknown };
      try {
        body = JSON.parse(raw) as { proofs?: unknown };
      } catch {
        return sendJson(res, 400, { error: 'invalid_credential_request' });
      }
      const proofs = body.proofs as { jwt?: unknown; attestation?: unknown } | undefined;
      const attestation = Array.isArray(proofs?.attestation) ? proofs.attestation[0] : undefined;
      const jwt = Array.isArray(proofs?.jwt) ? proofs.jwt[0] : undefined;
      // The `c_nonce` the key proof claims: it counts when this Provider issued it and no credential request used it.
      const claimed = tryPayload(attestation ?? jwt)?.nonce;
      const cNonce = typeof claimed === 'string' && issuedNonces.has(claimed) && !usedNonces.includes(claimed) ? claimed : 'no c_nonce this Provider issued and has not used';
      const result = await validate({ proofs: body.proofs, ...(session.clientId ? { clientId: session.clientId } : {}) }, cNonce, attestation !== undefined && jwt === undefined);
      const failed = result.checks.find((c) => !c.check.startsWith('wia') && c.status === 'fail');
      if (failed) {
        const wrongNonce = (failed.check === 'proof-nonce' || failed.check === 'ka-nonce') && !/has no nonce/.test(failed.detail ?? '');
        return sendJson(res, 400, { error: wrongNonce ? 'invalid_nonce' : 'invalid_proof', error_description: `${failed.check}: ${failed.detail}` });
      }
      usedNonces.push(cNonce);
      const holder = jwt !== undefined ? (decodeJws(String(jwt)).header.jwk as JsonWebKey) : ((tryPayload(attestation)?.attested_keys as JsonWebKey[])[0] as JsonWebKey);
      if (!signer) throw new Error('the Provider is not set up');
      // Twelve hours without a status reference: short-lived, as `status-reference` accepts (VCR_01).
      const issued = await issueSdJwtVc({ signer, issuer: base, holderPublicJwk: holder, vct: PID_VCT, claims: { given_name: 'Erika', family_name: 'Mustermann' }, validitySeconds: 12 * 3600 });
      return sendJson(res, 200, { credentials: [{ credential: issued.compact }] });
    }
    return sendJson(res, 404, { error: 'not_found' });
  });
  base = server.localUrl;

  const adapter: IssuerAdapter = {
    name: 'reference-validator',
    enrol: async () => undefined,
    setUp: async (env: IssuerTestEnvironment) => {
      const [certificate] = env.credentialSigningCertificates;
      if (!certificate?.privateJwk) throw new Error('the Test Registrar generated no credential signing key');
      const der = (pem: string) => ({ der: new Uint8Array(Buffer.from(pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, ''), 'base64')) });
      signer = {
        chain: certificate.chainPem.map(der),
        key: { privateKey: await crypto.subtle.importKey('jwk', certificate.privateJwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']) },
      } as never;
      // Wallet Provider trust comes from `TL-WP` only (issuer catalogue section 3.2).
      const tlWp = env.trustLists.find((list) => list.id === 'TL-WP');
      if (!tlWp) throw new Error('the environment names no TL-WP');
      const loaded = await checkLote(await (await fetch(tlWp.url)).text(), { id: 'TL-WP', url: tlWp.url, loteType: tlWp.loteType, schemeOperatorCertificatePem: tlWp.schemeOperatorCertificatePem });
      if (!loaded.list) throw new Error(`TL-WP does not load: ${JSON.stringify(loaded.checks)}`);
      walletProviders = loaded.list;
      tlWpSource = { id: 'TL-WP', url: tlWp.url, loteType: tlWp.loteType, schemeOperatorCertificatePem: tlWp.schemeOperatorCertificatePem };
    },
    // `PP_Inf_SM_TrustMechanisms`: the Provider reads `TL-WP` again. A version that does not pass is not used, and the
    // previous one stays in force (ICS-15.invalid_version `keep`).
    refreshTrust: async () => {
      if (!tlWpSource) throw new Error('the Provider is not set up');
      const body = await (await fetch(tlWpSource.url)).text();
      let operator = tlWpSource.schemeOperatorCertificatePem;
      if (behaviour.verifiesTlWpWith === 'embedded-certificate') {
        // The flaw: the seal is verified with the certificate it carries itself.
        try {
          const [embedded] = (JSON.parse(Buffer.from(body.split('.')[0] ?? '', 'base64url').toString()) as { x5c?: string[] }).x5c ?? [];
          if (embedded) operator = `-----BEGIN CERTIFICATE-----\n${embedded.match(/.{1,64}/g)?.join('\n')}\n-----END CERTIFICATE-----\n`;
        } catch {
          // Not a JWS: checked with the configured certificate, and refused.
        }
      }
      const loaded = await checkLote(body, { ...tlWpSource, schemeOperatorCertificatePem: operator });
      if (loaded.list) walletProviders = loaded.list;
    },
    createOffer: async (request) => {
      const id = randomUUID();
      if (request.grant === 'pre-authorized_code') preAuthorizedCodes.add(id);
      const grants = request.grant === 'authorization_code' ? { authorization_code: { issuer_state: id } } : { [PRE_AUTHORIZED]: { 'pre-authorized_code': id } };
      const offer = { credential_issuer: base, credential_configuration_ids: request.configurations, grants };
      return { offer: `openid-credential-offer://?credential_offer=${encodeURIComponent(JSON.stringify(offer))}`, sessionId: id };
    },
    authenticateSubject: async (url) => {
      const request = pushed.get(new URL(url).searchParams.get('request_uri') ?? '');
      if (!request) throw new AuthorizationEndpointError(400, 'unknown request_uri');
      const code = randomUUID();
      authorizationCodes.add(code);
      return `${request.redirectUri}?${new URLSearchParams({ code, state: request.state, iss: base })}`;
    },
  };
  return { adapter, stop: () => server.close() };
}

const ics = (skewSeconds: number): IssuerIcs => ({
  profiles: ['P-PID', 'P-SD', 'P-PA', 'P-AC', 'P-DB', 'P-DPN'],
  items: { 'ICS-02.SD': CONFIGURATION, 'ICS-03.tx_code': 'without', 'ICS-13.dpop_nonce': 'No', 'ICS-13.nonce_endpoint': 'Yes', 'ICS-14.T_skew': `PT${skewSeconds}S`, 'ICS-18': 'reject' },
});

let reportDir: string;

beforeAll(async () => {
  reportDir = await mkdtemp(join(tmpdir(), 'issuer-attestation-run-'));
});

afterAll(async () => {
  await rm(reportDir, { recursive: true, force: true });
});

async function run(behaviour: Behaviour, only: string[]): Promise<IssuerRunReport> {
  const provider = await startValidatingProvider(behaviour);
  try {
    const { report } = await runIssuerConformance({ adapter: provider.adapter, ics: ics(behaviour.skewSeconds ?? 10), definitions: issuerDefinitions, only, reportDir, harnessHost: '127.0.0.1' });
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

const AREAS = ['PP_WS_SM_ClientAttestation_*', 'PP_WS_SM_KeyAttestation_*', 'PP_WS_SM_ProofOfPossession_*'];
const CA = 'PP_WS_SM_ClientAttestation_';
const KA = 'PP_WS_SM_KeyAttestation_';
const POP = 'PP_WS_SM_ProofOfPossession_';

describe('the attestation and proof test cases against a Provider that decides with the reference validator', () => {
  let report: IssuerRunReport;

  beforeAll(async () => {
    report = await run({}, AREAS);
  }, 600_000);

  it('passes every test case of the three areas, in the pre-authorized code flow and in the authorization code flow', () => {
    // The mdoc variants of the positive control do not apply to this Provider (no P-MD).
    const applicable = report.results.filter((r) => r.verdict !== 'NOT APPLICABLE');
    expect(applicable.filter((r) => r.verdict !== 'PASS').map(describeResult)).toEqual([]);
    const ran = (prefix: string, variant: string) => applicable.filter((r) => r.testCase.startsWith(prefix) && r.variant === variant).length;
    expect([ran(CA, 'SD+PA'), ran(CA, 'SD+AC'), ran(KA, 'SD+PA'), ran(POP, 'SD+PA'), ran(POP, 'SD+AC')]).toEqual([29, 26, 25, 13, 1]);
    // `PP_WS_SM_ProofOfPossession_015_UF` (catalogue section 8.6) waits out the lifetime of a `c_nonce`, which this
    // Provider's ICS does not declare; issuer-token-run.test.ts runs it.
    expect(report.results.filter((r) => r.verdict === 'NOT APPLICABLE').map((r) => `${r.testCase} [${r.variant}]`)).toEqual([
      'PP_WS_IA_MainInteraction_001 [MD+PA]',
      'PP_WS_IA_MainInteraction_001 [MD+AC]',
      'PP_WS_SM_ProofOfPossession_015_UF [SD+PA]',
    ]);
  });

  it('judges a fault of the WIA or its PoP at the token request, and in the authorization code flow at the pushed authorization request', () => {
    for (const id of ['003_UF', '008_UF', '017_UF', '021_UF', '022_UF', '024_UF', '025_UF', '026_UF']) {
      // `021_UF` step 2, the WIA signed with RS256, is recorded (issuer catalogue section 8.10); the reference validator refuses it.
      // `025_UF` step 4 and `026_UF` step 1, a PoP without `iss` or with another `iss`, are recorded (section 8.12): the
      // reference validator follows Attestation-Based Client Auth draft-12, which defines no `iss` of the PoP, and issues.
      const recorded = (request: string, index: number) =>
        id === '021_UF' && index === 1
          ? `PASS: recorded: ended at ${request} HTTP 401 error invalid_client`
          : (id === '025_UF' && index === 3) || (id === '026_UF' && index === 0)
            ? 'PASS: recorded: issued 1 credential(s)'
            : `PASS: rejected at ${request}: HTTP 401, error invalid_client`;
      steps(resultOf(report, `${CA}${id}`)).forEach((step, index) => expect(step, id).toBe(recorded('token', index)));
      steps(resultOf(report, `${CA}${id}`, 'SD+AC')).forEach((step, index) => expect(step, id).toBe(recorded('par', index)));
    }
    // No request reached the token endpoint after the pushed authorization request was refused.
    for (const step of resultOf(report, `${CA}002_UF`, 'SD+AC').steps) expect(step.exchanges.some((e) => e.step === 'authorization' || e.step === 'token')).toBe(false);
    // Malformed WIA or PoP: any error code (decision 1).
    expect(steps(resultOf(report, `${CA}023_UF`, 'SD+AC'))).toEqual(Array(4).fill('PASS: rejected at par: HTTP 401, error invalid_client'));
  });

  it('gates the negatives on the positive test case of the same feature', () => {
    expect(resultOf(report, `${CA}020_UF`).control).toEqual({ id: `${CA}019`, verdict: 'PASS' });
    expect(resultOf(report, `${CA}020_UF`, 'SD+AC').control).toEqual({ id: `${CA}019`, verdict: 'PASS' });
    expect(resultOf(report, `${KA}017_UF`).control).toEqual({ id: `${KA}016`, verdict: 'PASS' });
    for (const id of ['022_UF', '023_UF', '024_UF']) expect(resultOf(report, `${KA}${id}`).control).toEqual({ id: `${KA}001`, verdict: 'PASS' });
    expect(resultOf(report, `${CA}003_UF`, 'SD+AC').control).toEqual({ id: 'PP_WS_IA_MainInteraction_001', verdict: 'PASS' });
  });

  it('accepts the WIA and KA of the Wallet Provider with an intermediate CA, and refuses a path without it or with an expired one', () => {
    expect(steps(resultOf(report, `${CA}019`))[0]).toMatch(/^PASS: issued 1 credential/);
    // Missing and expired, and the six further faults of the intermediate CA certificate (issuer catalogue section 8.9).
    expect(steps(resultOf(report, `${CA}020_UF`))).toEqual(Array(8).fill('PASS: rejected at token: HTTP 401, error invalid_client'));
    expect(steps(resultOf(report, `${KA}017_UF`))).toEqual(Array(8).fill('PASS: rejected at credential: HTTP 400, error invalid_proof'));
    // The signing certificate issued by a CA with the name of the listed anchor and another key.
    expect(steps(resultOf(report, `${CA}017_UF`))).toEqual(Array(4).fill('PASS: rejected at token: HTTP 401, error invalid_client'));
    expect(steps(resultOf(report, `${KA}014_UF`))).toEqual(Array(4).fill('PASS: rejected at credential: HTTP 400, error invalid_proof'));
  });

  it('records what no specification has the Provider refuse, whatever this Provider does', () => {
    // The trust anchor in x5c: the path validates without it, and this Provider issues.
    expect(steps(resultOf(report, `${CA}018_UF`)).slice(2)).toEqual(['PASS: recorded: issued 1 credential(s)', 'PASS: recorded: ended at token HTTP 401 error invalid_client']);
    expect(steps(resultOf(report, `${KA}015_UF`)).slice(2)).toEqual(['PASS: recorded: issued 1 credential(s)', 'PASS: recorded: ended at credential HTTP 400 error invalid_proof']);
    // A suspended Wallet Instance or WSCD: this Provider accepts the status VALID only.
    expect(steps(resultOf(report, `${CA}028_UF`))[1]).toMatch(/^PASS: recorded: ended at token HTTP 401 error invalid_client/);
    expect(steps(resultOf(report, `${KA}021_UF`))[1]).toMatch(/^PASS: recorded: ended at credential HTTP 400 error invalid_proof/);
    expect(resultOf(report, `${CA}028_UF`).steps[0].reason).toMatch(/two bits per entry with the Wallet Instance entry \d+ suspended \(0x02\)/);
  });

  it('places the boundary values around the clock tolerance the Provider declares', () => {
    // Half of the declared 10 s inside the tolerance: accepted, and recorded; one minute outside: rejected.
    expect(steps(resultOf(report, `${CA}029_UF`))).toEqual(['PASS: recorded: issued 1 credential(s)', 'PASS: rejected at token: HTTP 401, error invalid_client']);
    expect(steps(resultOf(report, `${KA}025_UF`))).toEqual(['PASS: recorded: issued 1 credential(s)', 'PASS: rejected at credential: HTTP 400, error invalid_proof']);
    expect(steps(resultOf(report, `${POP}014_UF`)).slice(2)).toEqual(['PASS: recorded: issued 1 credential(s)', 'PASS: rejected at credential: HTTP 400, error invalid_proof']);
  });

  it('rejects the KA faults sent as the attestation proof type at the credential endpoint', () => {
    const attestation = steps(resultOf(report, `${KA}022_UF`));
    expect(attestation.slice(0, 2).every((s) => s.startsWith('PASS: issued 1 credential'))).toBe(true);
    expect(attestation.slice(2, 10)).toEqual(Array(8).fill('PASS: rejected at credential: HTTP 400, error invalid_proof'));
    expect(attestation[10]).toBe('PASS: rejected at credential: HTTP 400, error invalid_nonce');
    // A c_nonce the Provider issued, to another session or for an earlier request: recorded (OpenID4VCI 1.0 section 13.8).
    // The two steps differ: the nonce of another session was fetched outside the issuance and never presented, and this
    // Provider, which binds a c_nonce to no session and takes each once, accepts it; the one an answered request of
    // the unit presented is refused as used.
    expect(attestation.slice(11)).toEqual(['PASS: recorded: issued 1 credential(s)', 'PASS: recorded: ended at credential HTTP 400 error invalid_nonce']);
    const [otherSession, replayed] = resultOf(report, `${KA}022_UF`).steps.slice(11);
    const kaNonce = (step: typeof otherSession) => {
      const body = JSON.parse(step.exchanges.filter((e) => e.step === 'credential').at(-1)?.request.body ?? '{}') as { proofs: { attestation: string[] } };
      return decodeJws(body.proofs.attestation[0]).payload.nonce;
    };
    const nonceOf = (step: typeof otherSession, index: number) => (JSON.parse(step.exchanges.filter((e) => e.step === 'nonce')[index]?.response?.body ?? '{}') as { c_nonce?: string }).c_nonce;
    // The first nonce request of the step is the one made for the other session; its own c_nonce stays unused.
    expect(otherSession.exchanges[0].step).toBe('nonce');
    expect(kaNonce(otherSession)).toBe(nonceOf(otherSession, 0));
    expect(kaNonce(otherSession)).not.toBe(nonceOf(otherSession, 1));
    // The replayed value is the c_nonce the valid request of step 2 presented, not the unused one of the step before.
    expect(kaNonce(replayed)).toBe(kaNonce(resultOf(report, `${KA}022_UF`).steps[1]));
    const sent = resultOf(report, `${KA}022_UF`).steps[2].exchanges.find((e) => e.step === 'credential');
    expect(Object.keys((JSON.parse(sent?.request.body ?? '{}') as { proofs: object }).proofs)).toEqual(['attestation']);
    expect(steps(resultOf(report, `${KA}023_UF`))[1]).toMatch(/^PASS: rejected at credential: HTTP 400, error invalid_proof/);
  });

  it('rejects a credential request without proofs or with a malformed proofs member', () => {
    expect(steps(resultOf(report, `${POP}011_UF`))).toEqual(Array(2).fill('PASS: rejected at credential: HTTP 400, error invalid_proof'));
    expect(steps(resultOf(report, `${POP}012_UF`))).toEqual(Array(6).fill('PASS: rejected at credential: HTTP 400, error invalid_proof'));
    expect(steps(resultOf(report, `${POP}013_UF`))).toEqual(Array(4).fill('PASS: rejected at credential: HTTP 400, error invalid_proof'));
    const bodies = resultOf(report, `${POP}012_UF`).steps.map((s) => (JSON.parse(s.exchanges.find((e) => e.step === 'credential')?.request.body ?? '{}') as { proofs: unknown }).proofs);
    expect(typeof bodies[0]).toBe('string');
    expect(Object.keys(bodies[3] as object)).toEqual(['unknown_proof_type']);
    expect(Object.keys(bodies[4] as object)).toEqual(['di_vp']);
    expect(Object.keys(bodies[5] as object)).toEqual(['jwt', 'attestation']);
  });

  it('refuses a WIA or KA whose status it cannot check at a request before it issues', () => {
    expect(steps(resultOf(report, `${CA}027_UF`))).toEqual(Array(2).fill('PASS: rejected at token: HTTP 401, error invalid_client'));
    expect(steps(resultOf(report, `${CA}027_UF`, 'SD+AC'))).toEqual(Array(2).fill('PASS: rejected at par: HTTP 401, error invalid_client'));
    expect(steps(resultOf(report, `${KA}020_UF`))).toEqual(Array(2).fill('PASS: rejected at credential: HTTP 400, error invalid_proof'));
  });
});

describe('Providers that differ from the reference validator', () => {
  it('a Provider that does not authenticate the client at the pushed authorization request fails the authorization code variants', async () => {
    const report = await run({ authenticatesAtPar: false }, [`${CA}003_UF`, `${CA}002_UF`, `${CA}027_UF`]);
    // Pre-authorized code flow: the token request is the request that carries the WIA.
    expect(resultOf(report, `${CA}003_UF`).verdict).toBe('PASS');
    expect(resultOf(report, `${CA}003_UF`, 'SD+AC')).toMatchObject({ verdict: 'FAIL' });
    expect(steps(resultOf(report, `${CA}003_UF`, 'SD+AC'))).toEqual(['FAIL: the Provider did not reject the par request that carried the fault; it refused only a later request: token HTTP 401 error invalid_client']);
    expect(resultOf(report, `${CA}002_UF`, 'SD+AC').verdict).toBe('FAIL');
    // The status of the WIA is to be checked before issuing: refusing at the token request is in time.
    expect(steps(resultOf(report, `${CA}027_UF`, 'SD+AC'))).toEqual(Array(2).fill('PASS: rejected at token: HTTP 401, error invalid_client'));
  }, 120_000);

  it('a declared clock tolerance below four seconds leaves the step inside it NOT APPLICABLE', async () => {
    const report = await run({ skewSeconds: 2 }, [`${CA}029_UF`, `${POP}014_UF`]);
    expect(resultOf(report, `${CA}029_UF`).steps.map((s) => s.verdict)).toEqual(['NOT APPLICABLE', 'PASS']);
    expect(resultOf(report, `${CA}029_UF`).steps[0].reason).toMatch(/declares a clock tolerance of 2 s \(ICS-14\.T_skew\)/);
    expect(resultOf(report, `${POP}014_UF`).steps.map((s) => s.verdict)).toEqual(['PASS', 'PASS', 'NOT APPLICABLE', 'PASS']);
    expect(resultOf(report, `${CA}029_UF`).verdict).toBe('PASS');
  }, 120_000);

  it('a configuration that lists di_vp leaves the step with that proof type NOT APPLICABLE', async () => {
    const report = await run({ listsDiVp: true }, [`${POP}012_UF`]);
    expect(resultOf(report, `${POP}012_UF`).steps.map((s) => s.verdict)).toEqual(['PASS', 'PASS', 'PASS', 'PASS', 'NOT APPLICABLE', 'PASS']);
    expect(resultOf(report, `${POP}012_UF`).steps[4].reason).toMatch(/the configuration lists the proof type di_vp/);
  }, 120_000);
});

// Issuer catalogue section 8.9 (`PP_Inf_SM_TrustMechanisms_009_UF`): a forged `TL-WP` that adds a Wallet Provider.
describe('a forged TL-WP that adds a Wallet Provider', () => {
  const TM = 'PP_Inf_SM_TrustMechanisms_';

  it('gives no trust at a Provider that checks the seal with the scheme operator certificate it is configured with', async () => {
    const report = await run({}, [`${TM}009_UF`]);
    for (const variant of ['SD+PA', 'SD+AC']) {
      // The control: the same change, sealed by the scheme operator, makes the Provider accept `CW-C`.
      const control = resultOf(report, `${TM}003`, variant);
      expect(control.verdict, describeResult(control)).toBe('PASS');
      const forged = resultOf(report, `${TM}009_UF`, variant);
      expect(forged.verdict, describeResult(forged)).toBe('PASS');
      expect(forged.control).toEqual({ id: `${TM}003`, verdict: 'PASS' });
      expect(forged.steps).toHaveLength(20);
      const refusedAt = variant === 'SD+AC' ? 'par' : 'token';
      for (const step of forged.steps.filter((s) => s.action === 'issuance')) expect(`${step.verdict}: ${step.reason}`).toBe(`PASS: rejected at ${refusedAt}: HTTP 401, error invalid_client`);
    }
  }, 600_000);

  it('is used by a Provider that verifies the seal with the certificate the list brings, which fails the steps with such a certificate', async () => {
    const report = await run({ verifiesTlWpWith: 'embedded-certificate' }, [`${TM}009_UF`]);
    const forged = resultOf(report, `${TM}009_UF`);
    // The issuances after the versions sealed under `CA-X`, and by a certificate with the name of the scheme operator and
    // another key, and only those: the valid default list between two forged versions keeps the steps apart.
    expect(forged.steps.filter((s) => s.action === 'issuance').map((s) => s.verdict)).toEqual(['PASS', 'FAIL', 'FAIL', 'PASS', 'PASS', 'PASS', 'PASS']);
    expect(forged.steps.filter((s) => s.action !== 'issuance').map((s) => s.verdict)).toEqual(Array(13).fill('PASS'));
    const lookalike = forged.steps.filter((s) => s.action === 'issuance')[2];
    expect(`${lookalike.verdict}: ${lookalike.reason}`).toMatch(/^FAIL: the Provider issued 1 credential/);
    expect(forged.verdict).toBe('FAIL');
  }, 600_000);
});
