// Evaluators of the issuer expected results (issuer harness design section 6.3). They are pure: the runner hands them
// what the step saw (the HTTP exchanges with the Provider, what it issued, the reference validator's results) and they
// return a verdict with its reason.
import { type CheckResult, type IssuerExpectation, type IssuerExpectationCode, isGrantRequest, issuanceRequestIndex } from '@eudi-pcaf/core';
import { type Evaluation, worst } from '../evaluate';

/** One request of the step to the Provider and its answer, as the evaluators need it. */
export interface ObservedExchange {
  /** `offer`, `metadata`, `metadata-jwt`, `token`, `nonce`, `credential`. */
  step: string;
  /** HTTP status; undefined when no response arrived. */
  status?: number;
  /** The OAuth or OpenID4VCI `error` of the response (JSON body or `WWW-Authenticate`), if any. */
  error?: string;
  /** Why no response arrived. */
  transportError?: string;
}

/** A credential the Provider issued, with the reference validator's result over it (`OBS-CRED`). */
export interface ObservedCredential {
  checks: CheckResult[];
}

/** What an issuance step observed (`OBS-HTTP`, `OBS-CRED`). */
export interface IssuanceObservation {
  exchanges: ObservedExchange[];
  /** The Provider issued an access token in the step. */
  tokenIssued: boolean;
  credentials: ObservedCredential[];
  /** Checks over all credentials of the step, for example `pid-formats`. */
  stepChecks?: CheckResult[];
  /** Why the flow stopped before a credential arrived, as the issuance client reports it. */
  error?: string;
  /** The `CONF` checks of what the step captured besides credentials: the authorization response (RFC 9207). */
  conformance?: CheckResult[];
}

const describe = (exchange: ObservedExchange) =>
  `${exchange.step} ${exchange.status !== undefined ? `HTTP ${exchange.status}` : `no response (${exchange.transportError ?? 'unknown'})`}${exchange.error ? ` error ${exchange.error}` : ''}`;

/** The first answer with HTTP 5xx: a Provider never answers a request of the suite with a server error. */
const serverError = (observation: IssuanceObservation) => observation.exchanges.find((e) => e.status !== undefined && e.status >= 500);

/** The last request of the step, at which the flow ended. */
const last = (observation: IssuanceObservation) => observation.exchanges.at(-1);

/**
 * `ISS`: the credential endpoint answered HTTP 200 (202 with a later credential once deferred issuance is implemented),
 * at least one credential arrived, and every check of the reference validator passed on each of them; the checks the
 * expectation names must also have run. A request without any response is INCONCLUSIVE: the harness could not reach
 * the Provider.
 */
export function evaluateIssued(observation: IssuanceObservation, named: string[] = []): Evaluation {
  const failed = serverError(observation);
  if (failed) return { verdict: 'FAIL', reason: `the Provider answered with a server error: ${describe(failed)}` };
  const end = last(observation);
  if (observation.credentials.length === 0) {
    if (!end) return { verdict: 'INCONCLUSIVE', reason: `the issuance did not start: ${observation.error ?? 'no request was sent'}` };
    if (end.status === undefined) return { verdict: 'INCONCLUSIVE', reason: `the Provider did not answer: ${describe(end)}` };
    return { verdict: 'FAIL', reason: `no credential was issued: ${describe(end)}${observation.error ? ` (${observation.error})` : ''}` };
  }
  const problems: string[] = [];
  // A named check of the step as a whole (`pid-formats`, over both formats of one issuance) is judged on the step's
  // checks; every other named check on each credential.
  const stepChecks = observation.stepChecks ?? [];
  const onStep = named.filter((check) => stepChecks.some((c) => c.check === check));
  for (const [index, credential] of observation.credentials.entries()) {
    const label = observation.credentials.length > 1 ? `credential ${index + 1}: ` : '';
    const failures = credential.checks.filter((c) => c.status === 'fail');
    if (failures.length) problems.push(`${label}${failures.map((c) => `${c.check} failed (${c.detail ?? 'no detail'})`).join('; ')}`);
    const missing = named.filter((check) => !onStep.includes(check) && !credential.checks.some((c) => c.check === check && c.status === 'pass'));
    if (missing.length && !failures.length) problems.push(`${label}named checks did not pass: ${missing.join(', ')}`);
  }
  for (const check of stepChecks.filter((c) => onStep.includes(c.check) && c.status !== 'pass')) {
    problems.push(`${check.check} ${check.status === 'fail' ? 'failed' : 'was skipped'} on the step (${check.detail ?? 'no detail'})`);
  }
  if (problems.length) return { verdict: 'FAIL', reason: problems.join('; ') };
  const passed = [...new Set([...observation.credentials, { checks: stepChecks }].flatMap((c) => c.checks.filter((r) => r.status === 'pass').map((r) => r.check)))];
  return { verdict: 'PASS', reason: `issued ${observation.credentials.length} credential(s); every check passed (${passed.join(', ')})` };
}

/**
 * The reason phrases of the HTTP status codes a Provider answers a refused request with (IANA HTTP Status Code Registry,
 * RFC 9110 section 15.5 and the earlier names of 413 and 422). A web framework writes one of them as `error` into the
 * body of an HTTP error it raises itself (`{"statusCode":400,"message":"…","error":"Bad Request"}`).
 */
const HTTP_REASON_PHRASES = new Set(
  [
    'Bad Request',
    'Unauthorized',
    'Payment Required',
    'Forbidden',
    'Not Found',
    'Method Not Allowed',
    'Not Acceptable',
    'Proxy Authentication Required',
    'Request Timeout',
    'Conflict',
    'Gone',
    'Length Required',
    'Precondition Failed',
    'Content Too Large',
    'Payload Too Large',
    'Request Entity Too Large',
    'URI Too Long',
    'Unsupported Media Type',
    'Range Not Satisfiable',
    'Expectation Failed',
    "I'm a teapot",
    'Misdirected Request',
    'Unprocessable Content',
    'Unprocessable Entity',
    'Locked',
    'Failed Dependency',
    'Too Early',
    'Upgrade Required',
    'Precondition Required',
    'Too Many Requests',
    'Request Header Fields Too Large',
    'Unavailable For Legal Reasons',
  ].map((phrase) => phrase.toLowerCase()),
);

/**
 * Why an `error` value is no error code of an OAuth or OpenID4VCI error response, or undefined when it is one.
 *
 * RFC 6749 section 5.2 has `error` carry "A single ASCII error code" of its list or of an extension (section 8.5), with
 * no character outside `%x20-21 / %x23-5B / %x5D-7E`; RFC 6750 section 3 and OpenID4VCI 1.0 section 8.3.1.2 define it
 * the same way. That set includes the space, so the characters alone do not tell `Bad Request` from a code. What is no
 * error code is the HTTP reason phrase a framework writes into the body of an HTTP error of its own: it names the
 * status, not the reason an OAuth error response gives. Decision 1 of the catalogue stays: any error code passes `REJ`,
 * the specifications' or an extension's, and only `REJ:<code>` requires one.
 */
export function notAnErrorCode(error: string): string | undefined {
  if (!/^[\x20-\x21\x23-\x5B\x5D-\x7E]+$/.test(error)) return 'it has a character outside the set RFC 6749 section 5.2 allows';
  if (HTTP_REASON_PHRASES.has(error.trim().toLowerCase())) return 'it is the HTTP reason phrase of an error body a web framework writes, not an error code (RFC 6749 section 5.2)';
  return undefined;
}

/** Where the rejection of a step must be evidenced (`faultRequests`, `REUSED_ARTIFACT_REQUESTS`). */
export interface RejectionContext {
  /**
   * The requests that carried the fault (or the reused artifact) of the step, as the evidence names them (`token`,
   * `credential`, …). Left out for a step without a fault, whose rejection may come at any request of the flow.
   */
  at?: string[];
}

/**
 * `REJ` and `REJ:<code>`: the Provider issued no credential, and the request at which the flow ended was answered with
 * HTTP 4xx and an OAuth or OpenID4VCI error object; no answer of the step was HTTP 5xx. The error code is recorded;
 * `REJ:<code>` requires that code.
 *
 * The rejection must be evidenced at a request that carried the fault (`context.at`). A flow that ended before it was
 * sent is INCONCLUSIVE: the answer says nothing about the fault. A flow that ended later is a FAIL: the Provider
 * accepted the faulty request and refused only a later one. Where every such request belongs to the grant (pushed
 * authorization request, authorization request, token request, refresh request), the step must leave no access token:
 * "no token for the request" (issuer catalogue section 2.5). A token issued for an earlier, valid request of the step
 * (the token request before a faulty key proof) is not a token for the faulty request.
 *
 * An `error` that is no error code (`notAnErrorCode`) is no error object.
 */
export function evaluateRejected(observation: IssuanceObservation, code?: string, errorObjectOptional = false, context: RejectionContext = {}): Evaluation {
  const failed = serverError(observation);
  if (failed) return { verdict: 'FAIL', reason: `the Provider answered with a server error: ${describe(failed)}` };
  const at = context.at?.length ? context.at : undefined;
  const carried = at ? `the ${at.join(' or ')} request` : 'the request';
  if (observation.credentials.length > 0) {
    // A credential that arrived although no request that carries the fault was sent (a deferred credential request that
    // the Provider made unnecessary by answering the credential request with the credential) says nothing about the fault.
    if (at && !observation.exchanges.some((exchange) => at.includes(exchange.step))) {
      return {
        verdict: 'INCONCLUSIVE',
        reason: `the Provider issued ${observation.credentials.length} credential(s) before ${carried} that carries the fault was sent: the flow ended at ${describe(last(observation) as ObservedExchange)}`,
      };
    }
    return { verdict: 'FAIL', reason: `the Provider issued ${observation.credentials.length} credential(s)` };
  }
  const end = last(observation);
  if (!end) return { verdict: 'INCONCLUSIVE', reason: `the faulty request was not sent: ${observation.error ?? 'no request'}` };
  if (end.status === undefined) return { verdict: 'INCONCLUSIVE', reason: `the Provider did not answer: ${describe(end)}` };
  if (at && observation.tokenIssued && at.every(isGrantRequest)) {
    return { verdict: 'FAIL', reason: `the Provider issued an access token although ${carried} carried the fault; the flow ended at ${describe(end)}` };
  }
  if (at && !at.includes(end.step)) {
    const position = issuanceRequestIndex(end.step);
    if (position >= 0 && at.every((request) => position < issuanceRequestIndex(request))) {
      return { verdict: 'INCONCLUSIVE', reason: `the flow ended at ${describe(end)}, before ${carried} that carries the fault was sent${observation.error ? ` (${observation.error})` : ''}` };
    }
    const refused = end.status >= 400 || (end.step === 'authorization' && end.error !== undefined);
    return {
      verdict: 'FAIL',
      reason: refused
        ? `the Provider did not reject ${carried} that carried the fault; it refused only a later request: ${describe(end)}`
        : `the Provider did not reject ${carried} that carried the fault: the flow went on to ${describe(end)}`,
    };
  }
  // The authorization endpoint rejects with a redirect carrying `error` (RFC 6749 section 4.1.2.1), or, where it cannot
  // redirect (no valid `request_uri`, `client_id` or `redirect_uri`), with an error page: a 4xx without an error object.
  const authorization = end.step === 'authorization';
  const invalid = end.error === undefined ? undefined : notAnErrorCode(end.error);
  const error = invalid ? undefined : end.error;
  const noted = invalid ? `; the body's error "${end.error}" is no error code: ${invalid}` : '';
  if (authorization && end.status >= 300 && end.status < 400 && error) {
    // `REJ:<code>` requires the code in the redirect too (RFC 6749 section 4.1.2.1 carries `error` in its query).
    if (code && error !== code) return { verdict: 'FAIL', reason: `rejected at authorization: redirect with error ${error}, expected ${code}` };
    return { verdict: 'PASS', reason: `rejected at authorization: redirect with error ${error}` };
  }
  // A deferred credential request answered "still pending" is not refused: OpenID4VCI 1.0 section 9.2 answers a pending
  // transaction with HTTP 202, the drafts before 1.0 with HTTP 400 and `issuance_pending`. Either says that the Provider
  // looked up the transaction for the request, not that it refused the request for its fault.
  if (end.step === 'deferred' && (end.status === 202 || end.error === 'issuance_pending')) {
    return { verdict: 'FAIL', reason: `the Provider did not reject the request: it answered that the issuance is still pending (${describe(end)})` };
  }
  if (end.status < 400) return { verdict: 'FAIL', reason: `the Provider did not reject the request: ${describe(end)}` };
  if (authorization && !code) return { verdict: 'PASS', reason: `rejected at authorization: HTTP ${end.status}${error ? `, error ${error}` : ` (error page${noted})`}` };
  if (!error && errorObjectOptional && !code) return { verdict: 'PASS', reason: `rejected at ${end.step}: HTTP ${end.status} (no error object, which this step does not require${noted})` };
  if (!error) return { verdict: 'FAIL', reason: `HTTP ${end.status} at ${end.step} without an OAuth or OpenID4VCI error object${noted}` };
  if (code && error !== code) return { verdict: 'FAIL', reason: `rejected at ${end.step} with error ${error}, expected ${code}` };
  return { verdict: 'PASS', reason: `rejected at ${end.step}: HTTP ${end.status}, error ${error}` };
}

/**
 * `CONF` on what an issuance step captured besides credentials, the authorization response (issue 20): every check the
 * expectation names ran and passed.
 */
export function evaluateConformance(observation: IssuanceObservation, named: string[]): Evaluation {
  const results = observation.conformance ?? [];
  if (!named.length) return { verdict: 'INCONCLUSIVE', reason: 'CONF names no check' };
  const missing = named.filter((check) => !results.some((r) => r.check === check));
  if (missing.length) return { verdict: 'INCONCLUSIVE', reason: `not captured: ${missing.join(', ')}${observation.error ? ` (${observation.error})` : ''}` };
  const failed = results.filter((r) => named.includes(r.check) && r.status !== 'pass');
  if (failed.length) return { verdict: 'FAIL', reason: failed.map((r) => `${r.check} failed (${r.detail ?? 'no detail'})`).join('; ') };
  // `par-response` records what it does not judge (`Cache-Control`, the length of the `request_uri`) in its detail.
  const passed = named.map((check) => {
    const detail = check === 'par-response' ? results.find((r) => r.check === check)?.detail : undefined;
    return detail ? `${check} passed (${detail})` : undefined;
  });
  return { verdict: 'PASS', reason: passed.every((p) => p === undefined) ? `${named.join(', ')} passed` : named.map((check, i) => passed[i] ?? `${check} passed`).join('; ') };
}

/** What an issuance step ended with, for `INFO`. */
function outcomeOf(observation: IssuanceObservation): string {
  const failed = serverError(observation);
  if (failed) return `the Provider answered with a server error: ${describe(failed)}`;
  if (observation.credentials.length) return `issued ${observation.credentials.length} credential(s)`;
  const end = last(observation);
  return end ? `ended at ${describe(end)}` : `no request was sent${observation.error ? ` (${observation.error})` : ''}`;
}

/**
 * Evaluates the codes of an issuance step; the step's verdict is the worst of them, or with `oneOf` the best (the
 * catalogue's "REJ or CONF"). `CONF` on an issuance step is `ISS` whose named checks must also pass. `INFO` records
 * the outcome and passes, unless the Provider answered with HTTP 5xx. `rejection` says where a `REJ` must be evidenced.
 */
export function evaluateIssuance(expectation: IssuerExpectation, observation: IssuanceObservation, rejection: RejectionContext = {}): Evaluation {
  const evaluations = expectation.codes.map((code: IssuerExpectationCode): Evaluation => {
    // `CONF` on the authorization response (`authorization-response-*`, issue 20) needs no credential.
    // The same for the response to the pushed authorization request (`par-response`, issuer catalogue section 8.8).
    if (code === 'CONF' && expectation.checks?.length && expectation.checks.every((c) => c.startsWith('authorization-response-') || c === 'par-response')) return evaluateConformance(observation, expectation.checks);
    if (code === 'ISS' || code === 'CONF') return evaluateIssued(observation, expectation.checks);
    if (code === 'REJ') return evaluateRejected(observation, undefined, expectation.errorObjectOptional === true, rejection);
    if (code.startsWith('REJ:')) return evaluateRejected(observation, code.slice('REJ:'.length), false, rejection);
    if (code === 'INFO') return serverError(observation) ? { verdict: 'FAIL', reason: outcomeOf(observation) } : { verdict: 'PASS', reason: `recorded: ${outcomeOf(observation)}` };
    return { verdict: 'INCONCLUSIVE', reason: `expected result ${code} is not implemented for an issuance step` };
  });
  if (expectation.oneOf) {
    const passed = evaluations.find((e) => e.verdict === 'PASS');
    if (passed) return passed;
    return { verdict: worst(evaluations.map((e) => e.verdict)), reason: `none of ${expectation.codes.join(', ')}: ${evaluations.map((e) => e.reason).join('; ')}` };
  }
  return { verdict: worst(evaluations.map((e) => e.verdict)), reason: evaluations.map((e) => e.reason).join('; ') };
}
