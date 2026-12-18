// The checks of what a Provider emits besides credentials (issuer catalogue section 8.7): the token response and the
// error response, judged on a recorded exchange. The run against a Provider is in issuer-token-run.test.ts.
import type { HttpExchange } from '@eudi-pcaf/issuer-wallet';
import { describe, expect, it } from 'vitest';
import { challengeSchemes, checkErrorResponse, checkParResponse, checkTokenResponse, internalDetailOf, MIN_SECRET_CHARACTERS } from '../src/issuer/responses';

const TOKEN = 'c1f7a0f2-7d2b-4f3e-9c55-0a4f8f3f2b61';
const exchange = (step: HttpExchange['step'], status: number, body: unknown, headers: Record<string, string> = {}, requestBody = ''): HttpExchange => ({
  step,
  attempt: 1,
  at: new Date().toISOString(),
  request: { method: 'POST', url: `https://issuer.rp-test/${step}`, headers: {}, body: requestBody },
  response: { status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store', ...headers }, body: typeof body === 'string' ? body : JSON.stringify(body) },
});
const tokenResponse = (body: Record<string, unknown> = {}, headers: Record<string, string> = {}, requestBody = 'grant_type=authorization_code&code=5b1d9a40-0d0c-4e58-8a5c-7f3e3f0c1a22') =>
  exchange('token', 200, { access_token: TOKEN, token_type: 'DPoP', expires_in: 300, ...body }, headers, requestBody);

describe('token-response', () => {
  it('passes the token response of RFC 6749 section 5.1, with or without Pragma, and with a charset parameter', () => {
    expect(checkTokenResponse(tokenResponse())).toEqual({ ok: true, detail: 'token response: application/json, Cache-Control no-store, token_type DPoP, access token of 36 characters, expires_in 300; no Pragma: no-cache (recorded)' });
    expect(checkTokenResponse(tokenResponse({}, { pragma: 'no-cache', 'content-type': 'application/json;charset=UTF-8', 'cache-control': 'no-cache, no-store' })).ok).toBe(true);
    expect(checkTokenResponse(tokenResponse({}, { pragma: 'no-cache' })).detail).not.toMatch(/recorded/);
  });

  it('fails a token, refresh token or authorization code of fewer than 20 characters, and records a short pre-authorized code', () => {
    expect(MIN_SECRET_CHARACTERS).toBe(20);
    // 19 characters of the 95 RFC 6749 allows hold less than 125 bits; 20 hold more than 131.
    expect(19 * Math.log2(95)).toBeLessThan(128);
    expect(20 * Math.log2(95)).toBeGreaterThan(128);
    expect(checkTokenResponse(tokenResponse({ access_token: 'x'.repeat(19) }))).toEqual({ ok: false, detail: 'access_token has 19 characters, which cannot hold 128 bits of entropy' });
    expect(checkTokenResponse(tokenResponse({ access_token: 'x'.repeat(20) })).ok).toBe(true);
    expect(checkTokenResponse(tokenResponse({ refresh_token: 'short' })).detail).toBe('refresh_token has 5 characters, which cannot hold 128 bits of entropy');
    expect(checkTokenResponse(tokenResponse({}, {}, 'grant_type=authorization_code&code=1234567')).detail).toBe('the authorization code has 7 characters, which cannot hold 128 bits of entropy');
    const preAuthorized = checkTokenResponse(tokenResponse({}, {}, 'grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Apre-authorized_code&pre-authorized_code=123456'));
    expect(preAuthorized).toMatchObject({ ok: true, detail: expect.stringContaining('the pre-authorized code has 6 characters (recorded)') });
  });

  it('fails a response of the wrong type, and says when there is none', () => {
    expect(checkTokenResponse(tokenResponse({ access_token: 7 })).detail).toBe('access_token is not a string');
    expect(checkTokenResponse(tokenResponse({ expires_in: 1.5 })).detail).toMatch(/expires_in is 1.5, not a positive integer/);
    expect(checkTokenResponse(tokenResponse({ expires_in: -1 })).ok).toBe(false);
    expect(checkTokenResponse(tokenResponse({ scope: ['a'] })).detail).toBe('scope is not a string');
    expect(checkTokenResponse(exchange('token', 200, '[]')).detail).toBe('the body is not a JSON object');
    expect(checkTokenResponse(exchange('token', 400, { error: 'invalid_grant' })).detail).toBe('the token endpoint answered HTTP 400, not a token response');
    expect(checkTokenResponse(undefined).detail).toBe('no token response was received');
  });
});

describe('error-response', () => {
  it('an Authorization Server endpoint: RFC 6749 section 5.2', () => {
    expect(checkErrorResponse(exchange('token', 400, { error: 'invalid_grant', error_description: 'unknown code', error_uri: 'https://issuer.rp-test/errors#grant' }), 'authorization-server')).toEqual({ ok: true, detail: 'token HTTP 400, error invalid_grant' });
    expect(checkErrorResponse(exchange('par', 401, { error: 'invalid_client' }, { 'www-authenticate': 'Basic realm="issuer"' }), 'authorization-server').ok).toBe(true);
    expect(checkErrorResponse(exchange('par', 401, { error: 'invalid_client' }), 'authorization-server').detail).toMatch(/HTTP 401 without a WWW-Authenticate challenge/);
    expect(checkErrorResponse(exchange('refresh', 400, {}), 'authorization-server').detail).toBe('refresh HTTP 400: error is absent (REQUIRED, RFC 6749 section 5.2)');
    expect(checkErrorResponse(exchange('token', 400, { error: ['invalid_grant'] }), 'authorization-server').detail).toMatch(/error is not a string/);
    expect(checkErrorResponse(exchange('token', 400, { error: 'Conflict' }), 'authorization-server').detail).toMatch(/error "Conflict" is no error code/);
    expect(checkErrorResponse(exchange('token', 400, { error: 'invalid_grant', error_description: 'größer' }), 'authorization-server').detail).toMatch(/error_description has a character outside/);
    expect(checkErrorResponse(exchange('token', 400, { error: 'invalid_grant', error_uri: 'https://issuer.rp-test/a b' }), 'authorization-server').detail).toMatch(/error_uri is not a URI/);
    expect(checkErrorResponse(exchange('token', 422, { error: 'invalid_grant' }), 'authorization-server').detail).toMatch(/HTTP 422, not the 400/);
    // An error code a specification does not register passes: it is in the detail (decision 1).
    expect(checkErrorResponse(exchange('token', 400, { error: 'x_custom_code' }), 'authorization-server')).toEqual({ ok: true, detail: 'token HTTP 400, error x_custom_code' });
  });

  it('a resource refused for the access token: a 401 carries a challenge; status and scheme are recorded', () => {
    const answer = (status: number, challenge?: string) => checkErrorResponse(exchange('credential', status, '', challenge ? { 'www-authenticate': challenge } : {}), 'resource-authorization');
    expect(answer(401, 'DPoP algs="ES256 PS256"')).toEqual({ ok: true, detail: 'credential HTTP 401; WWW-Authenticate challenge(s) DPoP (recorded)' });
    expect(answer(401, 'Bearer, DPoP algs="ES256"').detail).toBe('credential HTTP 401; WWW-Authenticate challenge(s) Bearer, DPoP (recorded)');
    expect(answer(401)).toEqual({ ok: false, detail: 'credential HTTP 401: HTTP 401 without a WWW-Authenticate challenge (RFC 9110 section 15.5.2)' });
    expect(answer(400)).toEqual({ ok: true, detail: 'credential HTTP 400; HTTP 400 without WWW-Authenticate, not the 401 challenge of RFC 6750 section 3 and RFC 9449 section 7.1 (recorded)' });
  });

  it('a resource refused for the request: OpenID4VCI 1.0 section 8.3.1.2', () => {
    expect(checkErrorResponse(exchange('credential', 400, { error: 'invalid_proof' }), 'resource-request')).toEqual({ ok: true, detail: 'credential HTTP 400, error invalid_proof' });
    expect(checkErrorResponse(exchange('credential', 422, { error: 'invalid_proof' }), 'resource-request').detail).toBe('credential HTTP 422, error invalid_proof; HTTP 422, not 400 (recorded)');
    // The media type is recorded like the status: section 8.3.1.2 has its MUST for both in the sentence about an unsupported Credential.
    expect(checkErrorResponse(exchange('credential', 400, { error: 'invalid_proof' }, { 'content-type': 'application/problem+json' }), 'resource-request')).toEqual({
      ok: true,
      detail: 'credential HTTP 400, error invalid_proof; the media type is application/problem+json, not application/json (recorded)',
    });
    // At the Authorization Server the media type is required (RFC 6749 section 5.2).
    expect(checkErrorResponse(exchange('token', 400, { error: 'invalid_dpop_proof' }, { 'content-type': 'application/problem+json' }), 'authorization-server').ok).toBe(false);
    expect(checkErrorResponse(exchange('credential', 400, 'Bad Request', { 'content-type': 'text/plain' }), 'resource-request')).toEqual({ ok: false, detail: 'credential HTTP 400: the body is not a JSON object' });
    expect(checkErrorResponse(exchange('credential', 400, { message: 'Bad Request' }), 'resource-request').ok).toBe(false);
  });

  it('gives no verdict where the request was not refused, and fails HTTP 5xx', () => {
    expect(checkErrorResponse(exchange('credential', 200, { credentials: [] }), 'resource-request')).toEqual({ ok: undefined, detail: 'the credential request that carried the fault was answered HTTP 200: there is no error response to judge' });
    expect(checkErrorResponse(undefined, 'resource-request').ok).toBeUndefined();
    expect(checkErrorResponse(exchange('token', 502, 'Bad Gateway'), 'authorization-server')).toEqual({ ok: false, detail: 'the Provider answered with a server error: token HTTP 502' });
  });
});

describe('helpers', () => {
  it('challengeSchemes reads the schemes of a WWW-Authenticate header', () => {
    expect(challengeSchemes(undefined)).toEqual([]);
    expect(challengeSchemes('DPoP')).toEqual(['DPoP']);
    expect(challengeSchemes('DPoP error="invalid_token", error_description="expired, or revoked", algs="ES256 PS256"')).toEqual(['DPoP']);
    expect(challengeSchemes('Bearer realm="a, b", DPoP algs="ES256"')).toEqual(['Bearer', 'DPoP']);
    expect(challengeSchemes('Basic dXNlcjpwYXNz')).toEqual(['Basic']);
    expect(challengeSchemes('error="invalid_token"')).toEqual([]);
  });

  it('internalDetailOf finds stack traces, source paths and SQL, and nothing in an ordinary error', () => {
    expect(internalDetailOf('{"error":"invalid_proof","error_description":"the proof is signed by another key"}')).toEqual([]);
    expect(internalDetailOf('{"error":"invalid_request","error_description":"at least one proof is required"}')).toEqual([]);
    expect(internalDetailOf('TypeError: x is undefined\n    at CredentialService.issue (/app/dist/credential.service.js:42:11)')).toEqual(['a JavaScript stack trace', 'a path of a source file']);
    expect(internalDetailOf('java.lang.NullPointerException\n\tat eu.example.issuer.TokenEndpoint.handle(TokenEndpoint.java:88)')).toEqual(['a Java stack trace']);
    expect(internalDetailOf('Traceback (most recent call last):\n  File "/srv/app/views.py", line 3')).toEqual(['a Python traceback', 'a path of a source file']);
    expect(internalDetailOf('{"message":"fail","stack":"Error"}')).toEqual(['a stack member']);
    expect(internalDetailOf('QueryFailedError: SELECT "id" FROM "session" WHERE token = $1')).toEqual(['an SQL statement']);
    expect(internalDetailOf('Cannot find module ./node_modules/jose/dist/index.js')).toEqual(['a path into node_modules']);
  });
});

// Issuer catalogue section 8.8: the response to a pushed authorization request (RFC 9126 section 2.2).
describe('par-response', () => {
  const REQUEST_URI = 'urn:ietf:params:oauth:request_uri:6esc_11ACC5bwc014ltc14eY22c';
  const parResponse = (body: Record<string, unknown> = {}, status = 201, headers: Record<string, string> = {}) => exchange('par', status, { request_uri: REQUEST_URI, expires_in: 60, ...body }, headers);

  it('passes HTTP 201 with application/json, a request_uri and a positive integer expires_in, and records Cache-Control', () => {
    expect(checkParResponse(parResponse())).toEqual({ ok: true, detail: `PAR response: HTTP 201, application/json, request_uri of ${REQUEST_URI.length} characters, expires_in 60; Cache-Control no-store (recorded)` });
    expect(checkParResponse(parResponse({}, 201, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-cache, no-store' })).ok).toBe(true);
  });

  it('fails each single defect: the status, the media type, request_uri, expires_in', () => {
    expect(checkParResponse(parResponse({}, 200)).detail).toBe('the status is HTTP 200, not 201 (RFC 9126 section 2.2)');
    expect(checkParResponse(parResponse({}, 201, { 'content-type': 'text/plain' })).detail).toBe('the media type is text/plain, not application/json');
    expect(checkParResponse(parResponse({ request_uri: undefined })).detail).toBe('request_uri is absent');
    expect(checkParResponse(parResponse({ request_uri: 7 })).detail).toBe('request_uri is not a non-empty string');
    expect(checkParResponse(parResponse({ expires_in: undefined })).detail).toBe('expires_in is absent');
    expect(checkParResponse(parResponse({ expires_in: '60' })).detail).toBe('expires_in is "60", not a positive integer as a JSON number');
    expect(checkParResponse(parResponse({ expires_in: 0 })).ok).toBe(false);
    expect(checkParResponse(parResponse({ expires_in: 1.5 })).ok).toBe(false);
    expect(checkParResponse(exchange('par', 201, '[]')).detail).toBe('the body is not a JSON object');
  });

  it('says when there is no successful response to judge', () => {
    expect(checkParResponse(exchange('par', 400, { error: 'invalid_request' })).detail).toBe('the pushed authorization request endpoint answered HTTP 400, not a successful response');
    expect(checkParResponse(undefined).detail).toBe('no response to a pushed authorization request was received');
  });
});
