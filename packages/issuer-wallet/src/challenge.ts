// The challenges of Attestation-Based Client Authentication (draft 12 section 6, draft 07 section 8): an Authorization
// Server may ask for a value of its own in the `challenge` claim of the WIA's PoP. The client takes it from the
// `challenge_endpoint` of the Authorization Server metadata, or from the `OAuth-Client-Attestation-Challenge` header of
// any response, and answers `use_attestation_challenge` with one retry.
import { bodyErrorOf, type HttpExchange, type HttpRequestMessage, type HttpResponseRecord, jsonOf, type RequestHook, send, wwwAuthenticateErrorOf } from './http';

export const ATTESTATION_CHALLENGE_HEADER = 'oauth-client-attestation-challenge';

/** Challenge request (draft 12 section 6.3): a POST without body. */
export function challengeRequest(challengeEndpoint: string): HttpRequestMessage {
  return { method: 'POST', url: challengeEndpoint, headers: { accept: 'application/json' } };
}

/**
 * Whether a response asks for a challenge and gives one. Draft 12 section 6.1 has the fresh Challenge in the header as a
 * MUST (as draft 07 section 6.2 has it), so an answer without it leaves nothing to retry with.
 */
export const asksForAttestationChallenge = (response: HttpResponseRecord): boolean =>
  (response.status === 400 || response.status === 401) &&
  (bodyErrorOf(response) === 'use_attestation_challenge' || wwwAuthenticateErrorOf(response) === 'use_attestation_challenge') &&
  Boolean(response.headers[ATTESTATION_CHALLENGE_HEADER]);

/** The most recent challenge of each Authorization Server, by issuer identifier. */
export class AttestationChallenges {
  private readonly held = new Map<string, { value: string; used: boolean }>();

  /** Keeps the challenge a response of the Authorization Server carries in its header, if any (draft 12 section 6.2). */
  remember(issuer: string, response: HttpResponseRecord): void {
    const value = response.headers[ATTESTATION_CHALLENGE_HEADER];
    if (value) this.held.set(issuer, { value, used: false });
  }

  /**
   * The challenge for the next PoP: the most recently received one ("A Client MUST include the most recently received
   * Challenge", draft 12 section 6). Whether a challenge serves more than one PoP is the server's policy, so where there
   * is a challenge endpoint every PoP gets a challenge that no earlier one carried.
   *
   * Undefined where the server gives none. A challenge endpoint that fails does not stop the flow: its answer is in the
   * evidence, and a server that needs the challenge refuses the request that follows.
   */
  async next(issuer: string, server: object | undefined, log: HttpExchange[], options: { hook?: RequestHook; received?: (url: string, response: HttpResponseRecord) => void } = {}): Promise<string | undefined> {
    const endpoint = (server as { challenge_endpoint?: unknown } | undefined)?.challenge_endpoint;
    if (typeof endpoint === 'string' && (this.held.get(issuer)?.used ?? true)) {
      const request = challengeRequest(endpoint);
      try {
        const response = await send('challenge', options.hook ? await options.hook('challenge', request) : request, log);
        // Draft 12 section 6.3: the endpoint may give a DPoP nonce as well.
        options.received?.(endpoint, response);
        const value = jsonOf(response)?.attestation_challenge;
        if (response.status === 200 && typeof value === 'string' && value) this.held.set(issuer, { value, used: false });
        else this.remember(issuer, response);
      } catch {
        // No answer: `send` recorded the error with the exchange.
      }
    }
    const challenge = this.held.get(issuer);
    if (challenge) challenge.used = true;
    return challenge?.value;
  }
}
