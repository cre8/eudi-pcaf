// What a Provider emits besides credentials (issuer catalogue section 8.7): the token response, and the error response
// to a request the Conformance Wallet made faulty. Both are judged on the recorded exchange, by the `CONF` checks
// `token-response` and `error-response` of the session steps (session.ts). Section 8.8 adds the response to a pushed
// authorization request (`par-response`), which the runner judges with the authorization response (runner.ts).
import type { HttpExchange } from '@eudi-pcaf/issuer-wallet';
import { notAnErrorCode } from './evaluate';

export interface ResponseCheck {
  ok: boolean;
  detail: string;
}

const isJson = (contentType: string | undefined) => /^application\/json\s*(;|$)/i.test((contentType ?? '').trim());
const directive = (header: string | undefined, name: string) => new RegExp(`(^|,)\\s*${name}\\s*(,|$)`, 'i').test(header ?? '');

function bodyOf(exchange: HttpExchange): Record<string, unknown> | undefined {
  try {
    const value = JSON.parse(exchange.response?.body ?? '') as unknown;
    return value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : undefined;
  } catch {
    return undefined;
  }
}

/**
 * The characters a value of the kind can use (RFC 6749 Appendix A.12 `access-token`, A.11 `code`, A.17 `refresh-token`:
 * `1*VSCHAR`, 95 characters): a value of fewer than 20 of them cannot hold the 128 bits of entropy the FAPI 2.0
 * Security Profile section 5.4.1 requires ("shall be created with at least 128 bits of entropy", with RFC 6749 section
 * 10.10: the probability of guessing "MUST be less than or equal to 2^(-128)"), since 19 × log2(95) is below 125.
 */
export const MIN_SECRET_CHARACTERS = 20;

const tooShort = (name: string, value: string) => (value.length < MIN_SECRET_CHARACTERS ? `${name} has ${value.length} characters, which cannot hold 128 bits of entropy` : undefined);

/**
 * `token-response` (`PP_WS_SM_TokenBinding_013`): the successful token response as RFC 6749 section 5.1 defines it.
 *
 * Fails: a media type other than `application/json`; no `Cache-Control: no-store` ("The authorization server MUST
 * include the HTTP "Cache-Control" response header field with a value of "no-store" in any response containing tokens");
 * `access_token` or `token_type` absent or no string; an `expires_in` or `refresh_token` of the wrong JSON type
 * ("numerical values are included as JSON numbers") or an `expires_in` that is no positive integer; an access token,
 * refresh token or authorization code too short to hold 128 bits (`MIN_SECRET_CHARACTERS`).
 *
 * Recorded: an absent `expires_in` (RECOMMENDED), an absent `Pragma: no-cache` (RFC 6749 section 5.1 names it with the
 * same MUST; RFC 9111 section 5.4 deprecates the header and the OAuth 2.1 draft no longer asks for it, so the suite
 * records it, issuer catalogue section 8.2), and the length of the pre-authorized code, for which no specification
 * names an entropy.
 */
export function checkTokenResponse(exchange: HttpExchange | undefined): ResponseCheck {
  const response = exchange?.response;
  if (!exchange || !response) return { ok: false, detail: 'no token response was received' };
  if (response.status !== 200) return { ok: false, detail: `the token endpoint answered HTTP ${response.status}, not a token response` };
  const problems: string[] = [];
  const notes: string[] = [];
  if (!isJson(response.headers['content-type'])) problems.push(`the media type is ${response.headers['content-type'] || 'absent'}, not application/json`);
  if (!directive(response.headers['cache-control'], 'no-store')) problems.push(`Cache-Control is ${response.headers['cache-control'] ? `"${response.headers['cache-control']}"` : 'absent'}, without no-store`);
  if (!directive(response.headers.pragma, 'no-cache')) notes.push('no Pragma: no-cache');
  const body = bodyOf(exchange);
  if (!body) return { ok: false, detail: [...problems, 'the body is not a JSON object'].join('; ') };
  for (const name of ['access_token', 'token_type']) if (typeof body[name] !== 'string' || !body[name]) problems.push(`${name} is ${body[name] === undefined ? 'absent' : 'not a string'}`);
  if (body.expires_in === undefined) notes.push('no expires_in (RECOMMENDED)');
  else if (typeof body.expires_in !== 'number' || !Number.isInteger(body.expires_in) || body.expires_in <= 0) problems.push(`expires_in is ${JSON.stringify(body.expires_in)}, not a positive integer as a JSON number`);
  if (body.refresh_token !== undefined && (typeof body.refresh_token !== 'string' || !body.refresh_token)) problems.push('refresh_token is not a string');
  if (body.scope !== undefined && typeof body.scope !== 'string') problems.push('scope is not a string');
  for (const name of ['access_token', 'refresh_token']) {
    const short = typeof body[name] === 'string' && body[name] ? tooShort(name, body[name] as string) : undefined;
    if (short) problems.push(short);
  }
  const form = new URLSearchParams(exchange.request.body ?? '');
  const code = form.get('code');
  if (code) {
    const short = tooShort('the authorization code', code);
    if (short) problems.push(short);
  }
  const preAuthorized = form.get('pre-authorized_code');
  if (preAuthorized && preAuthorized.length < MIN_SECRET_CHARACTERS) notes.push(`the pre-authorized code has ${preAuthorized.length} characters`);
  const summary = `token response: application/json, Cache-Control ${response.headers['cache-control'] ?? 'absent'}, token_type ${String(body.token_type)}, access token of ${typeof body.access_token === 'string' ? body.access_token.length : 0} characters${typeof body.expires_in === 'number' ? `, expires_in ${body.expires_in}` : ''}${typeof body.refresh_token === 'string' ? `, refresh token of ${body.refresh_token.length} characters` : ''}`;
  return problems.length ? { ok: false, detail: problems.join('; ') } : { ok: true, detail: `${summary}${notes.length ? `; ${notes.join('; ')} (recorded)` : ''}` };
}

/**
 * `par-response` (`PP_WS_IA_AuthorizationCode_011`, issuer catalogue section 8.8): the successful response to a pushed
 * authorization request as RFC 9126 section 2.2 defines it.
 *
 * Fails: a status other than 201 ("the server MUST generate a request URI and provide it in the response with a 201
 * HTTP status code"); a media type other than `application/json` ("included as top-level members in the message body of
 * the HTTP response using the application/json media type"); `request_uri` absent, empty or no string; `expires_in`
 * absent, or not a positive integer as a JSON number ("A JSON number that represents the lifetime of the request URI in
 * seconds as a positive integer"). Section 2.2 lists both members without marking either optional.
 *
 * Recorded: `Cache-Control` (the example of section 2.2 shows `no-cache, no-store`; no sentence requires it), and the
 * length of the `request_uri`, whose format "is at the discretion of the authorization server" as long as a part of it
 * is "generated using a cryptographically strong pseudorandom algorithm" (which cannot be judged on one value).
 */
export function checkParResponse(exchange: HttpExchange | undefined): ResponseCheck {
  const response = exchange?.response;
  if (!exchange || !response) return { ok: false, detail: 'no response to a pushed authorization request was received' };
  if (response.status >= 400) return { ok: false, detail: `the pushed authorization request endpoint answered HTTP ${response.status}, not a successful response` };
  const problems: string[] = [];
  if (response.status !== 201) problems.push(`the status is HTTP ${response.status}, not 201 (RFC 9126 section 2.2)`);
  if (!isJson(response.headers['content-type'])) problems.push(`the media type is ${response.headers['content-type'] || 'absent'}, not application/json`);
  const body = bodyOf(exchange);
  if (!body) return { ok: false, detail: [...problems, 'the body is not a JSON object'].join('; ') };
  if (typeof body.request_uri !== 'string' || !body.request_uri) problems.push(`request_uri is ${body.request_uri === undefined ? 'absent' : 'not a non-empty string'}`);
  if (body.expires_in === undefined) problems.push('expires_in is absent');
  else if (typeof body.expires_in !== 'number' || !Number.isInteger(body.expires_in) || body.expires_in <= 0) problems.push(`expires_in is ${JSON.stringify(body.expires_in)}, not a positive integer as a JSON number`);
  if (problems.length) return { ok: false, detail: problems.join('; ') };
  const cache = response.headers['cache-control'];
  return {
    ok: true,
    detail: `PAR response: HTTP 201, application/json, request_uri of ${(body.request_uri as string).length} characters, expires_in ${String(body.expires_in)}; Cache-Control ${cache ?? 'absent'} (recorded)`,
  };
}

/** RFC 6749 section 5.2 (and OpenID4VCI 1.0 section 8.3.1.2): `error_description` "MUST NOT include characters outside the set %x20-21 / %x23-5B / %x5D-7E". */
const DESCRIPTION = /^[\x20-\x21\x23-\x5B\x5D-\x7E]*$/;
/** RFC 6749 section 5.2: `error_uri` "MUST NOT include characters outside the set %x21 / %x23-5B / %x5D-7E". */
const ERROR_URI = /^[\x21\x23-\x5B\x5D-\x7E]*$/;

/**
 * Signs that an error body shows the inside of the Provider: a stack trace of a common runtime, a path of its source
 * tree, or an SQL statement. No specification the suite cites forbids it (OWASP API Security Top 10 2023, API8, names
 * "stack traces" in error messages as a misconfiguration), so it is recorded, never failed.
 */
const INTERNAL_DETAIL: [RegExp, string][] = [
  [/\bat\s+[\w$.<>\[\] ]+\s*\((?:[^()\n]*[\\/])?[^()\n]+:\d+:\d+\)/, 'a JavaScript stack trace'],
  [/\bat\s+(?:[A-Za-z_$][\w$]*\.)+[\w$<>]+\([\w$]+\.java:\d+\)/, 'a Java stack trace'],
  [/Traceback \(most recent call last\)/, 'a Python traceback'],
  [/\bgoroutine \d+ \[/, 'a Go stack trace'],
  [/"stack(?:trace|Trace)?"\s*:/, 'a stack member'],
  [/node_modules[\\/]/, 'a path into node_modules'],
  [/(?:^|[\s"'(])(?:[A-Za-z]:)?[\\/](?:usr|home|var|opt|app|src|srv|Users)[\\/][\w.\\/-]+\.(?:js|ts|mjs|cjs|py|java|kt|go|rb|php|cs)\b/, 'a path of a source file'],
  [/\b(?:SELECT\s[\s\S]{1,200}\sFROM|INSERT\s+INTO|UPDATE\s[\s\S]{1,100}\sSET|DELETE\s+FROM)\s/i, 'an SQL statement'],
];

/** What of `INTERNAL_DETAIL` a response body shows. */
export const internalDetailOf = (body: string): string[] => INTERNAL_DETAIL.filter(([pattern]) => pattern.test(body)).map(([, what]) => what);

/** The scheme names of the challenges of a `WWW-Authenticate` header (RFC 9110 section 11.6.1). */
export function challengeSchemes(header: string | undefined): string[] {
  if (!header) return [];
  // The elements of the list, split at the commas outside quoted strings. An element is an `auth-param` (`name=value`)
  // of the challenge before it, or starts a challenge with its scheme, alone or followed by a space.
  const elements = header.match(/(?:[^,"]|"(?:[^"\\]|\\.)*")+/g) ?? [];
  const schemes = elements.flatMap((element) => {
    const match = /^\s*([A-Za-z][A-Za-z0-9!#$%&'*+.^_`|~-]*)(\s+\S|\s*$)/.exec(element);
    return match && !/^\s*[^\s=]+\s*=/.test(element) ? [match[1]] : [];
  });
  return [...new Set(schemes)];
}

/** What kind of error response a request must be answered with, by the endpoint and by what the fault broke. */
export type ErrorResponseKind =
  /** An endpoint of the Authorization Server (token, refresh, pushed authorization): RFC 6749 section 5.2, RFC 9126 section 2.3. */
  | 'authorization-server'
  /** A resource of the Credential Issuer refused for the access token or its DPoP proof: OpenID4VCI 1.0 section 8.3.1.1. */
  | 'resource-authorization'
  /** A resource of the Credential Issuer refused for the content of the request: OpenID4VCI 1.0 section 8.3.1.2. */
  | 'resource-request';

/**
 * `error-response` (`PP_WS_SH_Encoding_006_UF`): the answer to a request that carried a fault, as an error response.
 *
 * - Authorization Server: RFC 6749 section 5.2. HTTP 400, or 401 for a failed client authentication; the parameters
 *   "are included in the entity-body of the HTTP response using the "application/json" media type"; `error` is
 *   REQUIRED and an error code; `error_description` and `error_uri` stay within their character sets.
 * - A resource, refused for the access token or the DPoP proof: an HTTP 401 carries `WWW-Authenticate` (RFC 9110
 *   section 15.5.2: "The server generating a 401 response MUST send a WWW-Authenticate header field containing at least
 *   one challenge"). Whether a challenge names the scheme `DPoP` is recorded (RFC 9449 section 7.1: the server "can
 *   respond with a challenge"), as is another status than 401.
 * - A resource, refused for the request itself: OpenID4VCI 1.0 section 8.3.1.2. A JSON object with `error`, an error
 *   code ("the specific error codes from this section MUST be used"); `error_description` within its character set.
 *   Another status than 400 and another media type than `application/json` are recorded: the section has its MUST for
 *   both in the sentence about a Credential that is not supported.
 *
 * In every case the internal detail a body shows is recorded (`internalDetailOf`). `ok` undefined: the request was not
 * answered with HTTP 4xx, so there is no error response to judge.
 */
export function checkErrorResponse(exchange: HttpExchange | undefined, kind: ErrorResponseKind): { ok: boolean | undefined; detail: string } {
  const response = exchange?.response;
  if (!exchange || !response) return { ok: undefined, detail: 'the request that carried the fault was not answered' };
  if (response.status >= 500) return { ok: false, detail: `the Provider answered with a server error: ${exchange.step} HTTP ${response.status}` };
  if (response.status < 400) return { ok: undefined, detail: `the ${exchange.step} request that carried the fault was answered HTTP ${response.status}: there is no error response to judge` };
  const problems: string[] = [];
  const notes: string[] = [];
  const body = bodyOf(exchange);
  const formOf = (spec: string, mediaType: string[] = problems) => {
    if (!isJson(response.headers['content-type'])) mediaType.push(`the media type is ${response.headers['content-type'] || 'absent'}, not application/json${mediaType === problems ? ` (${spec})` : ''}`);
    if (!body) problems.push('the body is not a JSON object');
    else {
      const error = body.error;
      if (typeof error !== 'string' || !error) problems.push(`error is ${error === undefined ? 'absent' : 'not a string'} (REQUIRED, ${spec})`);
      else {
        const invalid = notAnErrorCode(error);
        if (invalid) problems.push(`error "${error}" is no error code: ${invalid}`);
      }
      if (body.error_description !== undefined && (typeof body.error_description !== 'string' || !DESCRIPTION.test(body.error_description))) {
        problems.push(`error_description ${typeof body.error_description === 'string' ? 'has a character outside %x20-21 / %x23-5B / %x5D-7E' : 'is not a string'} (${spec})`);
      }
      if (body.error_uri !== undefined && (typeof body.error_uri !== 'string' || !ERROR_URI.test(body.error_uri))) problems.push(`error_uri is not a URI of the characters ${spec} allows`);
    }
  };
  const schemes = challengeSchemes(response.headers['www-authenticate']);
  if (kind === 'authorization-server') {
    formOf('RFC 6749 section 5.2');
    if (response.status !== 400 && response.status !== 401) problems.push(`HTTP ${response.status}, not the 400 (or the 401 of a failed client authentication) of RFC 6749 section 5.2`);
    if (response.status === 401 && schemes.length === 0) problems.push('HTTP 401 without a WWW-Authenticate challenge (RFC 9110 section 15.5.2)');
  } else if (kind === 'resource-authorization') {
    if (response.status === 401) {
      if (schemes.length === 0) problems.push('HTTP 401 without a WWW-Authenticate challenge (RFC 9110 section 15.5.2)');
      else notes.push(`WWW-Authenticate challenge(s) ${schemes.join(', ')}${schemes.some((s) => s.toLowerCase() === 'dpop') ? '' : ', none of the scheme DPoP (RFC 9449 section 7.1)'}`);
    } else {
      notes.push(`HTTP ${response.status}${schemes.length ? ` with WWW-Authenticate ${schemes.join(', ')}` : ' without WWW-Authenticate'}, not the 401 challenge of RFC 6750 section 3 and RFC 9449 section 7.1`);
    }
  } else {
    formOf('OpenID4VCI 1.0 section 8.3.1.2', notes);
    if (response.status !== 400) notes.push(`HTTP ${response.status}, not 400`);
  }
  const internal = internalDetailOf(response.body);
  if (internal.length) notes.push(`the body shows ${internal.join(', ')}`);
  const code = typeof body?.error === 'string' ? `, error ${body.error}` : '';
  if (problems.length) return { ok: false, detail: `${exchange.step} HTTP ${response.status}: ${problems.join('; ')}` };
  return { ok: true, detail: `${exchange.step} HTTP ${response.status}${code}${notes.length ? `; ${notes.join('; ')} (recorded)` : ''}` };
}
