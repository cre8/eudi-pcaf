// The evaluators of `ISS` and `REJ` (issuer harness design section 6.3), and how the runner turns the issuance
// client's evidence into what they read.
import { type CheckResult, faultRequests, isExecutable, REUSED_ARTIFACT_REQUESTS } from '@eudi-pcaf/core';
import { issuerDefinitions } from '@eudi-pcaf/issuer-definitions';
import { describe, expect, it } from 'vitest';
import { evaluateIssuance, evaluateIssued, evaluateRejected, type IssuanceObservation, notAnErrorCode, type ObservedExchange } from '../src/issuer/evaluate';
import { observationOf } from '../src/issuer/runner';
import { earlierDpopProof } from '../src/issuer/session';

const ok = (step: string): ObservedExchange => ({ step, status: 200 });
const flow = ['metadata', 'metadata-jwt', 'token', 'nonce'].map(ok);
const passing: CheckResult[] = ['format', 'issuer-trust', 'issuer-signature', 'disclosures', 'validity', 'holder-binding', 'status-reference', 'status'].map((check) => ({
  check: check as CheckResult['check'],
  status: 'pass',
}));

const issued = (checks = passing): IssuanceObservation => ({ exchanges: [...flow, ok('credential')], tokenIssued: true, credentials: [{ checks }] });
const rejectedAt = (step: string, status: number, error?: string, tokenIssued = false): IssuanceObservation => ({
  exchanges: [...flow.slice(0, ['metadata', 'metadata-jwt', 'token', 'nonce', 'credential'].indexOf(step)), { step, status, ...(error ? { error } : {}) }],
  tokenIssued,
  credentials: [],
  error: `${step} request: HTTP ${status}`,
});

describe('ISS', () => {
  it('passes when every credential passes every check', () => {
    expect(evaluateIssued(issued())).toMatchObject({ verdict: 'PASS', reason: expect.stringContaining('holder-binding') });
  });

  it('fails when a check fails, naming the check', () => {
    const checks = passing.map((c) => (c.check === 'holder-binding' ? { ...c, status: 'fail' as const, detail: 'cnf.jwk is none of the proof keys' } : c));
    expect(evaluateIssued(issued(checks))).toMatchObject({ verdict: 'FAIL', reason: expect.stringContaining('holder-binding failed (cnf.jwk is none of the proof keys)') });
  });

  it('fails when a check the test case names did not run', () => {
    expect(evaluateIssued(issued(), ['dm-pid-claims'])).toMatchObject({ verdict: 'FAIL', reason: expect.stringContaining('dm-pid-claims') });
  });

  it('fails when the Provider rejects instead of issuing', () => {
    expect(evaluateIssued(rejectedAt('credential', 400, 'invalid_proof', true))).toMatchObject({ verdict: 'FAIL', reason: expect.stringContaining('credential HTTP 400 error invalid_proof') });
  });

  it('fails on a server error, even when a credential arrived', () => {
    const observation = issued();
    observation.exchanges[1] = { step: 'metadata-jwt', status: 500 };
    expect(evaluateIssued(observation)).toMatchObject({ verdict: 'FAIL', reason: expect.stringContaining('server error: metadata-jwt HTTP 500') });
  });

  it('is INCONCLUSIVE when the Provider did not answer', () => {
    expect(evaluateIssued({ exchanges: [{ step: 'metadata', transportError: 'fetch failed' }], tokenIssued: false, credentials: [] }).verdict).toBe('INCONCLUSIVE');
  });
});

describe('REJ', () => {
  it('passes for a 4xx with an error object at the faulty request, recording the code', () => {
    expect(evaluateRejected(rejectedAt('token', 401, 'invalid_client'))).toEqual({ verdict: 'PASS', reason: 'rejected at token: HTTP 401, error invalid_client' });
  });

  it('passes for a rejected credential request after a valid token request', () => {
    expect(evaluateRejected(rejectedAt('credential', 400, 'invalid_proof', true)).verdict).toBe('PASS');
  });

  it('fails when a credential was issued', () => {
    expect(evaluateRejected(issued())).toMatchObject({ verdict: 'FAIL', reason: 'the Provider issued 1 credential(s)' });
  });

  it('fails on HTTP 5xx', () => {
    expect(evaluateRejected(rejectedAt('token', 500, 'server_error'))).toMatchObject({ verdict: 'FAIL', reason: expect.stringContaining('server error') });
  });

  it('fails on a 4xx without an error object', () => {
    expect(evaluateRejected(rejectedAt('token', 400))).toMatchObject({ verdict: 'FAIL', reason: expect.stringContaining('without an OAuth or OpenID4VCI error object') });
  });

  it('fails when the request was not rejected', () => {
    expect(evaluateRejected(rejectedAt('nonce', 200)).verdict).toBe('FAIL');
  });

  it('REJ:<code> requires that code', () => {
    expect(evaluateRejected(rejectedAt('credential', 400, 'invalid_proof', true), 'invalid_nonce')).toMatchObject({ verdict: 'FAIL', reason: expect.stringContaining('expected invalid_nonce') });
    expect(evaluateIssuance({ codes: ['REJ:invalid_proof'], text: '' }, rejectedAt('credential', 400, 'invalid_proof', true)).verdict).toBe('PASS');
  });

  it('is INCONCLUSIVE when the Provider did not answer the faulty request', () => {
    expect(evaluateRejected({ exchanges: [ok('metadata'), { step: 'token', transportError: 'ECONNRESET' }], tokenIssued: false, credentials: [] }).verdict).toBe('INCONCLUSIVE');
  });
});

// F1 and F7 of the coverage audit: a rejection counts at the request that carried the fault, and a fault of the grant
// must leave no access token.
describe('REJ at the request that carried the fault', () => {
  const ac = (...exchanges: ObservedExchange[]): IssuanceObservation => ({ exchanges: [ok('metadata'), ...exchanges], tokenIssued: exchanges.some((e) => e.step === 'token' && e.status === 200), credentials: [] });
  const par = (status: number, error?: string): ObservedExchange => ({ step: 'par', status, ...(error ? { error } : {}) });

  it('passes where the faulty request is the one that was refused', () => {
    expect(evaluateRejected(rejectedAt('token', 401, 'invalid_client'), 'invalid_client', false, { at: ['token'] }).verdict).toBe('PASS');
    expect(evaluateRejected(rejectedAt('credential', 400, 'invalid_proof', true), undefined, false, { at: ['credential'] }).verdict).toBe('PASS');
    expect(evaluateRejected(ac(par(400, 'invalid_request')), undefined, false, { at: ['par', 'authorization', 'token'] }).verdict).toBe('PASS');
  });

  it('is INCONCLUSIVE when the flow ended before the faulty request was sent', () => {
    // A fault of the key proof, but the token request was refused: the answer says nothing about the proof.
    expect(evaluateRejected(rejectedAt('token', 401, 'invalid_client'), undefined, false, { at: ['credential'] })).toEqual({
      verdict: 'INCONCLUSIVE',
      reason: 'the flow ended at token HTTP 401 error invalid_client, before the credential request that carries the fault was sent (token request: HTTP 401)',
    });
    expect(evaluateRejected(rejectedAt('nonce', 400, 'invalid_request', true), undefined, false, { at: ['credential'] }).verdict).toBe('INCONCLUSIVE');
    expect(evaluateRejected(rejectedAt('credential', 400, 'invalid_credential_request', true), 'invalid_transaction_id', false, { at: ['deferred'] }).verdict).toBe('INCONCLUSIVE');
  });

  it('fails when the Provider accepted the faulty request and refused a later one', () => {
    // A WIA fault at the token request of the pre-authorized code flow, refused only at the credential endpoint.
    expect(evaluateRejected(rejectedAt('credential', 400, 'invalid_proof', true), undefined, false, { at: ['token'] })).toMatchObject({
      verdict: 'FAIL',
      reason: expect.stringContaining('issued an access token although the token request carried the fault'),
    });
    expect(evaluateRejected(rejectedAt('credential', 400, 'invalid_proof', false), undefined, false, { at: ['token'] })).toMatchObject({
      verdict: 'FAIL',
      reason: 'the Provider did not reject the token request that carried the fault; it refused only a later request: credential HTTP 400 error invalid_proof',
    });
  });

  // `PP_WS_IA_AuthorizationCode_006_UF` step 1 in the stored reference run: PAR, authorization and token accepted the
  // unknown `credential_configuration_id`, and only the credential request was refused.
  it('fails a fault of the pushed authorization request when a token was issued (no token for the request)', () => {
    const observed = ac(par(201), { step: 'authorization', status: 302 }, ok('token'), ok('nonce'), { step: 'credential', status: 400, error: 'invalid_credential_request' });
    const at = faultRequests('authorization.authorization-details-unknown', 'authorization_code');
    expect(at).toEqual(['par', 'authorization', 'token']);
    expect(evaluateRejected(observed, undefined, false, { at: at as string[] })).toEqual({
      verdict: 'FAIL',
      reason: 'the Provider issued an access token although the par or authorization or token request carried the fault; the flow ended at credential HTTP 400 error invalid_credential_request',
    });
    // Without the place (the evaluation before the audit) the same observation passed.
    expect(evaluateRejected(observed).verdict).toBe('PASS');
    // Refused at the token endpoint, the last request of the grant: no token, which is what the step requires.
    expect(evaluateRejected(ac(par(201), { step: 'authorization', status: 302 }, { step: 'token', status: 400, error: 'invalid_request' }), undefined, false, { at: at as string[] }).verdict).toBe('PASS');
  });

  it('does not require "no token" where the fault is carried by a request after the token response', () => {
    expect(evaluateRejected(rejectedAt('credential', 401, 'invalid_token', true), undefined, false, { at: ['credential'] }).verdict).toBe('PASS');
    // The status of a validly signed WIA may be read when the credential is requested (ISSU_21: before issuing).
    expect(faultRequests('wia.status-uri-private', 'pre-authorized_code')).toEqual(['token', 'nonce', 'credential']);
    expect(evaluateRejected(rejectedAt('credential', 400, 'invalid_request', true), undefined, false, { at: ['token', 'credential'] }).verdict).toBe('PASS');
  });

  // Authorization code flow: a WIA or PoP fault must be refused by the pushed authorization request that first carries it.
  it('judges a WIA or PoP fault of the authorization code flow at the pushed authorization request', () => {
    const at = faultRequests('wia.signature-bitflip', 'authorization_code') as string[];
    expect(evaluateRejected(ac({ step: 'par', status: 401, error: 'invalid_client' }), 'invalid_client', false, { at })).toEqual({ verdict: 'PASS', reason: 'rejected at par: HTTP 401, error invalid_client' });
    // Accepted when pushed and refused only at the token endpoint: the Provider did not authenticate the client at PAR.
    expect(evaluateRejected(ac(par(201), { step: 'authorization', status: 302 }, { step: 'token', status: 401, error: 'invalid_client' }), 'invalid_client', false, { at })).toEqual({
      verdict: 'FAIL',
      reason: 'the Provider did not reject the par request that carried the fault; it refused only a later request: token HTTP 401 error invalid_client',
    });
    expect(evaluateRejected(ac(par(201), { step: 'authorization', status: 302 }, ok('token'), ok('nonce'), { step: 'credential', status: 400, error: 'invalid_proof' }), 'invalid_client', false, { at }).verdict).toBe('FAIL');
    // A WIA whose status the Provider cannot check may be refused at any request before it issues.
    const status = faultRequests('wia.status-idx-out-of-range', 'authorization_code') as string[];
    expect(evaluateRejected(ac(par(201), { step: 'authorization', status: 302 }, { step: 'token', status: 401, error: 'invalid_client' }), undefined, false, { at: status }).verdict).toBe('PASS');
  });

  it('a step without a fault is judged at the request the flow ended at, whichever it is', () => {
    expect(evaluateRejected(rejectedAt('credential', 400, 'invalid_proof', true)).verdict).toBe('PASS');
    expect(evaluateRejected(rejectedAt('token', 401, 'invalid_client')).verdict).toBe('PASS');
  });

  it('names the request of every fault and reused artifact the definitions expect a rejection for', () => {
    expect(faultRequests('wia.signature-bitflip', 'pre-authorized_code')).toEqual(['token']);
    // Authorization code flow: the pushed authorization request carries the WIA and its PoP first and must refuse them
    // (RFC 9126 section 2.1; draft-ietf-oauth-attestation-based-client-auth-12 sections 7.1 and 7.2).
    expect(faultRequests('wia.signature-bitflip', 'authorization_code')).toEqual(['par']);
    expect(faultRequests('wia-pop.other-key', 'authorization_code')).toEqual(['par']);
    expect(faultRequests('wia.missing', 'authorization_code')).toEqual(['par']);
    // The status of a WIA, and a WIA without a status reference, are judged "before issuing": at any request up to the credential request.
    expect(faultRequests('wia.status-idx-out-of-range', 'authorization_code')).toEqual(['par', 'authorization', 'token', 'nonce', 'credential']);
    expect(faultRequests('wia.client-status-missing', 'pre-authorized_code')).toEqual(['token', 'nonce', 'credential']);
    expect(faultRequests('ka.key-storage-status-missing', 'authorization_code')).toEqual(['credential']);
    expect(faultRequests('proof.proofs-missing', 'pre-authorized_code')).toEqual(['credential']);
    expect(faultRequests('ka.missing', 'pre-authorized_code')).toEqual(['credential']);
    expect(faultRequests('proof.nonce-replayed', 'authorization_code')).toEqual(['credential']);
    expect(faultRequests('authorization.no-par', 'authorization_code')).toEqual(['authorization', 'token']);
    expect(faultRequests('token-request.code-verifier-wrong', 'authorization_code')).toEqual(['token']);
    // The code of another offer is redeemed validly; the credential request for this offer's configuration is the fault.
    expect(faultRequests('token-request.pre-authorized-code-other-offer', 'pre-authorized_code')).toEqual(['credential']);
    expect(faultRequests('deferred.transaction-id-unknown', 'pre-authorized_code')).toEqual(['deferred']);
    expect(faultRequests('dpop.nonce-omitted', 'pre-authorized_code')).toEqual(['token']);
    expect(faultRequests('status-list.exp-past', 'pre-authorized_code')).toBeUndefined();
    expect(REUSED_ARTIFACT_REQUESTS).toMatchObject({ 'authorization-code': 'token', 'par-request-uri': 'authorization', 'dpop-proof': 'credential', 'access-token': 'credential', 'transaction-id': 'deferred' });
    for (const definition of issuerDefinitions.filter(isExecutable)) {
      for (const step of definition.steps) {
        if (step.run?.kind !== 'issuance' || !step.expect.codes.some((c) => c.startsWith('REJ'))) continue;
        for (const fault of step.run.faults) expect(faultRequests(fault, step.run.grant)?.length, `${definition.id}: ${fault}`).toBeGreaterThan(0);
      }
    }
  });
});

// Review of 2026-12-18: where a rejection is evidenced, and what is no rejection.
describe('REJ after the review of the security negatives', () => {
  const exchanges = (...steps: [string, number, string?][]): ObservedExchange[] => steps.map(([step, status, error]) => ({ step, status, ...(error ? { error } : {}) }));

  // `PP_WS_SM_ClientAttestation_027_UF`: no specification names the request at which the Provider refuses for the state.
  it('a fault the Provider refuses for the state of the WIA counts at every request from the pushed request to the credential request', () => {
    const at = faultRequests('wia.client-status-missing', 'authorization_code') as string[];
    const redirect: IssuanceObservation = { exchanges: exchanges(['par', 201], ['authorization', 302, 'access_denied']), tokenIssued: false, credentials: [] };
    expect(evaluateRejected(redirect, undefined, false, { at })).toEqual({ verdict: 'PASS', reason: 'rejected at authorization: redirect with error access_denied' });
    const nonce: IssuanceObservation = { exchanges: exchanges(['token', 200], ['nonce', 400, 'invalid_request']), tokenIssued: true, credentials: [] };
    expect(evaluateRejected(nonce, undefined, false, { at: faultRequests('wia.status-uri-private', 'pre-authorized_code') as string[] }).verdict).toBe('PASS');
  });

  it('REJ:<code> requires the code of an error redirect of the authorization endpoint too', () => {
    const redirect: IssuanceObservation = { exchanges: exchanges(['par', 201], ['authorization', 302, 'access_denied']), tokenIssued: false, credentials: [] };
    const context = { at: ['authorization', 'token'] };
    expect(evaluateIssuance({ codes: ['REJ:invalid_request'], text: '' }, redirect, context)).toEqual({ verdict: 'FAIL', reason: 'rejected at authorization: redirect with error access_denied, expected invalid_request' });
    expect(evaluateIssuance({ codes: ['REJ:access_denied'], text: '' }, redirect, context).verdict).toBe('PASS');
    expect(evaluateIssuance({ codes: ['REJ'], text: '' }, redirect, context).verdict).toBe('PASS');
  });

  // `PP_WS_IA_Deferred_002_UF` to `_006_UF`: the fault is carried by the deferred credential request.
  it('is INCONCLUSIVE when the credential arrived without the request that carries the fault being sent', () => {
    const immediate: IssuanceObservation = { exchanges: exchanges(['token', 200], ['nonce', 200], ['credential', 200]), tokenIssued: true, credentials: [{ checks: passing }] };
    expect(evaluateRejected(immediate, undefined, false, { at: ['deferred'] })).toEqual({
      verdict: 'INCONCLUSIVE',
      reason: 'the Provider issued 1 credential(s) before the deferred request that carries the fault was sent: the flow ended at credential HTTP 200',
    });
    // The faulty deferred request was sent and answered with the credential: the Provider accepted it.
    const accepted: IssuanceObservation = { ...immediate, exchanges: exchanges(['token', 200], ['nonce', 200], ['credential', 202], ['deferred', 200]) };
    expect(evaluateRejected(accepted, undefined, false, { at: ['deferred'] })).toEqual({ verdict: 'FAIL', reason: 'the Provider issued 1 credential(s)' });
    // A step without a fault is judged as before.
    expect(evaluateRejected(immediate).verdict).toBe('FAIL');
  });

  // `access-token.deferred-expired`, `deferred.access-token-foreign`: "still pending" is no rejection of the fault.
  it('fails a deferred credential request answered "still pending", in the form of OpenID4VCI 1.0 and in the one before it', () => {
    const pending = (status: number, error?: string): IssuanceObservation => ({ exchanges: exchanges(['token', 200], ['nonce', 200], ['credential', 202], ['deferred', status, error]), tokenIssued: true, credentials: [] });
    expect(evaluateRejected(pending(400, 'issuance_pending'), undefined, false, { at: ['deferred'] })).toEqual({
      verdict: 'FAIL',
      reason: 'the Provider did not reject the request: it answered that the issuance is still pending (deferred HTTP 400 error issuance_pending)',
    });
    expect(evaluateRejected(pending(202), undefined, false, { at: ['deferred'] }).verdict).toBe('FAIL');
    expect(evaluateRejected(pending(401, 'invalid_token'), undefined, false, { at: ['deferred'] }).verdict).toBe('PASS');
    expect(evaluateRejected(pending(400, 'invalid_transaction_id'), 'invalid_transaction_id', false, { at: ['deferred'] }).verdict).toBe('PASS');
  });
});

// F6 of the coverage audit: the `error` of a framework's own HTTP error body is no OAuth error code.
describe('error object', () => {
  it('takes any error code of the specifications or of an extension, and no HTTP reason phrase', () => {
    for (const code of ['invalid_request', 'invalid_client', 'invalid_dpop_proof', 'use_dpop_nonce', 'invalid_encryption_parameters', 'unknown_credential_configuration', 'vendor.custom-code']) {
      expect(notAnErrorCode(code), code).toBeUndefined();
    }
    for (const phrase of ['Bad Request', 'Conflict', 'Unauthorized', 'Not Found', 'unsupported media type', 'Payload Too Large']) expect(notAnErrorCode(phrase), phrase).toMatch(/HTTP reason phrase/);
    expect(notAnErrorCode('invalid"request')).toMatch(/outside the set/);
    expect(notAnErrorCode('ungültig')).toMatch(/outside the set/);
  });

  // `PP_WS_SH_Encoding_001_UF` step 1 in the stored reference run: HTTP 400 with `{"statusCode":400,"error":"Bad Request"}`.
  it('REJ fails on a 4xx whose error is the reason phrase of a framework error body', () => {
    expect(evaluateRejected(rejectedAt('credential', 400, 'Bad Request', true), undefined, false, { at: ['credential'] })).toEqual({
      verdict: 'FAIL',
      reason:
        'HTTP 400 at credential without an OAuth or OpenID4VCI error object; the body\'s error "Bad Request" is no error code: it is the HTTP reason phrase of an error body a web framework writes, not an error code (RFC 6749 section 5.2)',
    });
    expect(evaluateRejected(rejectedAt('credential', 400, 'Bad Request', true), 'invalid_credential_request').verdict).toBe('FAIL');
  });

  it('REJ still passes where no error object is required: the authorization endpoint, and a step that says so', () => {
    const conflict: IssuanceObservation = { exchanges: [ok('metadata'), { step: 'authorization', status: 409, error: 'Conflict' }], tokenIssued: false, credentials: [] };
    expect(evaluateRejected(conflict, undefined, false, { at: ['authorization', 'token'] })).toEqual({
      verdict: 'PASS',
      reason: 'rejected at authorization: HTTP 409 (error page; the body\'s error "Conflict" is no error code: it is the HTTP reason phrase of an error body a web framework writes, not an error code (RFC 6749 section 5.2))',
    });
    expect(evaluateRejected(rejectedAt('credential', 413, 'Payload Too Large', true), undefined, true, { at: ['credential'] }).verdict).toBe('PASS');
  });
});

describe('observationOf', () => {
  it('reads status and OAuth error of every exchange, from the body or WWW-Authenticate', () => {
    const exchange = (step: 'token' | 'credential', status: number, body: string, headers: Record<string, string> = {}) => ({
      step,
      attempt: 1,
      at: '',
      request: { method: 'POST', url: 'https://pp.example/x', headers: {} },
      response: { status, headers, body },
    });
    const observation = observationOf(
      { exchanges: [exchange('token', 200, '{"access_token":"a"}'), exchange('credential', 401, '', { 'www-authenticate': 'DPoP error="invalid_dpop_proof"' })], token: { accessToken: 'a', tokenType: 'DPoP', response: {} } },
      [],
    );
    expect(observation.exchanges).toEqual([
      { step: 'token', status: 200 },
      { step: 'credential', status: 401, error: 'invalid_dpop_proof' },
    ]);
    expect(observation.tokenIssued).toBe(true);
  });

  // RFC 6750 section 3 and RFC 9449 section 7.1 put the error of a resource into the challenge; RFC 9110 section 11.2
  // has an auth-param value as a token or a quoted-string.
  it('reads the error code of the WWW-Authenticate challenge where the body has none, quoted or as a token', () => {
    const exchange = (body: string, challenge: string) => ({
      step: 'credential' as const,
      attempt: 1,
      at: '',
      request: { method: 'POST', url: 'https://pp.example/credential', headers: {} },
      response: { status: 401, headers: { 'www-authenticate': challenge }, body },
    });
    const errorOf = (body: string, challenge: string) => observationOf({ exchanges: [exchange(body, challenge)] }, []).exchanges[0].error;
    const framework = '{"statusCode":401,"message":"x","error":"Unauthorized"}';
    expect(errorOf(framework, 'DPoP error="invalid_token", algs="ES256"')).toBe('invalid_token');
    expect(errorOf('', 'DPoP error=invalid_token')).toBe('invalid_token');
    expect(errorOf('', 'DPoP algs="ES256", error = use_dpop_nonce, error_description="x"')).toBe('use_dpop_nonce');
    expect(errorOf('', 'DPoP error_description="no error=here", algs="ES256"')).toBeUndefined();
    // An error code of the body is the one recorded; a body that names the status only is kept where the challenge has no code.
    expect(errorOf('{"error":"invalid_dpop_proof"}', 'DPoP error="invalid_token"')).toBe('invalid_dpop_proof');
    expect(errorOf(framework, 'DPoP algs="ES256"')).toBe('Unauthorized');
    const observation = observationOf({ exchanges: [exchange(framework, 'DPoP error="invalid_token", algs="ES256"')] }, []);
    expect(evaluateRejected(observation, undefined, false, { at: ['credential'] })).toEqual({ verdict: 'PASS', reason: 'rejected at credential: HTTP 401, error invalid_token' });
  });
});

// Issue 20: the authorization endpoint, `CONF` on the authorization response.
describe('authorization endpoint', () => {
  const at = (status: number, error?: string): IssuanceObservation => ({
    exchanges: [ok('metadata'), ok('par'), { step: 'authorization', status, ...(error ? { error } : {}) }],
    tokenIssued: false,
    credentials: [],
  });

  it('REJ passes for a redirect with error, or an error page without an error object', () => {
    expect(evaluateRejected(at(302, 'invalid_request_uri'))).toMatchObject({ verdict: 'PASS', reason: expect.stringContaining('redirect with error invalid_request_uri') });
    expect(evaluateRejected(at(409))).toMatchObject({ verdict: 'PASS', reason: expect.stringContaining('error page') });
  });

  it('REJ fails for a redirect with a code, and REJ:<code> needs the error object', () => {
    expect(evaluateRejected(at(302)).verdict).toBe('FAIL');
    expect(evaluateRejected(at(400), 'invalid_request').verdict).toBe('FAIL');
  });

  it('observationOf reads the error from the redirect to the wallet', () => {
    const observation = observationOf(
      {
        exchanges: [
          {
            step: 'authorization',
            attempt: 1,
            at: '',
            request: { method: 'GET', url: 'https://pp.example/authorize', headers: {} },
            response: { status: 302, headers: { location: 'https://wallet.example/cb?error=access_denied&state=s' }, body: '' },
          },
        ],
      },
      [],
    );
    expect(observation.exchanges).toEqual([{ step: 'authorization', status: 302, error: 'access_denied' }]);
  });

  it('CONF passes when every named check passed, fails naming a failed one, and is INCONCLUSIVE when one was not captured', () => {
    const conformance: CheckResult[] = [
      { check: 'authorization-response-state', status: 'pass' },
      { check: 'authorization-response-iss', status: 'fail', detail: 'no iss' },
    ];
    const expectation = (checks: string[]) => ({ codes: ['CONF' as const], text: '', checks });
    const observation = { ...at(302), conformance };
    expect(evaluateIssuance(expectation(['authorization-response-state']), observation).verdict).toBe('PASS');
    expect(evaluateIssuance(expectation(['authorization-response-iss']), observation)).toMatchObject({ verdict: 'FAIL', reason: expect.stringContaining('no iss') });
    expect(evaluateIssuance(expectation(['authorization-response-code']), observation).verdict).toBe('INCONCLUSIVE');
  });
});

describe('CONF on an issuance step with output checks', () => {
  const named = (status: CheckResult['status'], detail = 'detail'): CheckResult => ({ check: 'pid-attributes', status, detail });

  it('passes when every check and the named check pass, and fails naming the named check', () => {
    expect(evaluateIssuance({ codes: ['CONF'], text: '', checks: ['pid-attributes'] }, issued([...passing, named('pass')])).verdict).toBe('PASS');
    expect(evaluateIssuance({ codes: ['CONF'], text: '', checks: ['pid-attributes'] }, issued([...passing, named('fail', 'birth_date is a text string')]))).toMatchObject({
      verdict: 'FAIL',
      reason: expect.stringContaining('pid-attributes failed (birth_date is a text string)'),
    });
  });

  it('judges a step check (pid-formats) on the step, not on each credential', () => {
    const both: IssuanceObservation = { ...issued(), credentials: [{ checks: passing }, { checks: passing }] };
    expect(evaluateIssuance({ codes: ['CONF'], text: '', checks: ['pid-formats'] }, { ...both, stepChecks: [{ check: 'pid-formats', status: 'pass' }] }).verdict).toBe('PASS');
    expect(
      evaluateIssuance({ codes: ['CONF'], text: '', checks: ['pid-formats'] }, { ...both, stepChecks: [{ check: 'pid-formats', status: 'fail', detail: 'given_name differs' }] }),
    ).toMatchObject({ verdict: 'FAIL', reason: expect.stringContaining('pid-formats failed on the step (given_name differs)') });
  });
});

// Review of 2026-12-18 (ISO-7): `dpop.*-jti-replayed` sends a valid proof again, not one whose step carried a fault.
describe('the DPoP proof a replay step sends again', () => {
  const sent = (step: 'notification' | 'token', proof: string, status: number) => ({
    step,
    attempt: 1,
    at: '',
    request: { method: 'POST', url: 'https://pp.example/x', headers: { DPoP: proof } },
    response: { status, headers: {}, body: '' },
  });
  const state = (exchanges: ReturnType<typeof sent>[], faultAt?: string[]) => ({ evidence: { walletUnit: 'CW-1', exchanges, credentials: [], plaintext: [] }, ...(faultAt ? { faultAt } : {}) });

  it('is the proof of the last accepted request of a step that carried no fault at that request', () => {
    const states = new Map([
      [1, state([sent('token', 'token-proof', 200)])],
      [2, state([sent('notification', 'valid-proof', 204)])],
      // `dpop.notification-htm-wrong`, wrongly accepted by the Provider: not a valid proof to replay.
      [3, state([sent('notification', 'proof-with-htm-GET', 204)], ['notification'])],
      // A refused request is not replayed either.
      [4, state([sent('notification', 'refused-proof', 401)])],
    ]);
    expect(earlierDpopProof(states, 'notification')).toBe('valid-proof');
    expect(earlierDpopProof(states, 'token')).toBe('token-proof');
    // A fault at another request of the step leaves its valid requests usable.
    expect(earlierDpopProof(new Map([[1, state([sent('token', 'token-proof', 200)], ['credential'])]]), 'token')).toBe('token-proof');
    expect(earlierDpopProof(new Map([[1, state([sent('notification', 'faulty', 204)], ['notification'])]]), 'notification')).toBeUndefined();
  });
});
