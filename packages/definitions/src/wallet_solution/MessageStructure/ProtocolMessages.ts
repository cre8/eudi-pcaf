// RP_WS_MS_ProtocolMessages: the Authorization Request the Relying Party sends, by reference via redirects or through
// the W3C Digital Credentials API. `RP_WS_MS_ProtocolMessages_006` (ISO/IEC 18013-7 Annex C) is not written: the
// harness has no Annex C flow.
import { ics, relevancy } from '@eudi-pcaf/core';
import { requestTestCase } from '../requests';

/** The precondition of the test cases about transaction data (ICS RP.P.19). */
export const TRANSACTION_DATA_CONFIGURED =
  'The Relying Party is configured so that its request for a variant of `default_query_pid` in SD-JWT VC format, which has the DCQL query of `default_query_pid`, also carries `transaction_data` with one transaction data object of a type the Relying Party supports. The object names the credential query `pid` in `credential_ids`, and its type returns the hashes of the transaction data in the KB-JWT ([OpenID4VP] Appendix B.3.3.1).';

const protocolMessages = (testCase: Omit<Parameters<typeof requestTestCase>[0], 'layer' | 'area'>) =>
  requestTestCase({ layer: 'MS', area: 'ProtocolMessages', ...testCase });

export const definitions = [
  protocolMessages({
    number: 1,
    flow: 'redirect',
    objective: 'Verify that the Relying Party passes its Authorization Request by reference: the invocation URI carries only the Client Identifier and the `request_uri`.',
    references: ['[HAIP] section 5.1', '[RFC9101] section 5.2', '[OpenID4VP] section 5'],
    checks: ['request-by-reference'],
    rule: 'The invocation URI carries `client_id` and `request_uri`, optionally `request_uri_method` with the value `get` or `post` in lower case, and no other request parameter, and the `request_uri` is an https URL.',
    comments: ['[OpenID4VP] section 5.1 defines "Two case-sensitive valid values" of `request_uri_method`, `get` and `post`; a Wallet answers another value with the error `invalid_request_uri_method` (section 8.5).'],
  }),
  protocolMessages({
    number: 2,
    flow: 'redirect',
    objective: 'Verify that the request object of the Relying Party carries the parameters of a request for response mode `direct_post.jwt`.',
    references: ['[HAIP] section 5, 5.1', '[OpenID4VP] section 5.2, 5.8, 8.2, 8.3.1'],
    checks: ['request-object'],
    rule: 'The request object carries `response_type` `vp_token`, `response_mode` `direct_post.jwt`, an https `response_uri`, no `redirect_uri`, the `client_id` of the invocation URI, a `nonce`, a `dcql_query` and `aud` `https://self-issued.me/v2`.',
  }),
  protocolMessages({
    number: 3,
    count: 20,
    objective: 'Verify that the Relying Party uses a fresh `nonce` of sufficient entropy in every request.',
    references: ['[OpenID4VP] section 5.2, 14.1'],
    checks: ['nonce'],
    rule: 'Every request carries a `nonce` of at least 22 characters from the base64url alphabet (at least 128 bits), and no two requests carry the same `nonce`.',
  }),
  protocolMessages({
    number: 4,
    flow: 'redirect',
    count: 20,
    relevancy: relevancy.genericOptional,
    objective: 'Verify that a `state` the Relying Party uses is fresh and unguessable, and that a request for a presentation without holder binding carries one.',
    references: ['[OpenID4VP] section 5.2, 5.3, 14.3.2'],
    checks: ['state'],
    rule: 'If the requests carry a `state`, each one is at least 22 characters from the base64url alphabet (at least 128 bits), and no two requests carry the same `state`. A request whose DCQL query sets `require_cryptographic_holder_binding` to false for a credential query carries a `state`.',
    comments: [
      '[OpenID4VP] section 5.3: the Verifier MUST include a `state` "if at least one Presentation without Holder Binding is requested and unless the Digital Credentials API is used", since without a holder binding proof the `nonce` does not return in the response. `default_query_pid` requires holder binding, so this part of the rule applies to a Relying Party whose own configuration of the query does not.',
    ],
  }),
  protocolMessages({
    number: 5,
    flow: 'dc-api',
    objective: 'Verify that the Relying Party sends a signed request with response mode `dc_api.jwt` through the W3C Digital Credentials API.',
    references: ['[OpenID4VP] section A.2, A.3.2, A.3.2.2', '[HAIP] section 5, 5.2', '[ARF] Annex 2, OIA_08, OIA_08a'],
    checks: ['dc-api-request'],
    rule: 'The request uses the protocol `openid4vp-v1-signed` or `openid4vp-v1-multisigned`, and carries `response_type` `vp_token`, `response_mode` `dc_api.jwt` and `expected_origins`. In a multi-signed request `client_id` and `verifier_info` are in the protected header of a signature and not in the payload, the protected header of every signature carries a `client_id`, and no protected header carries a request parameter that belongs in the payload. A `response_uri` is recorded in the check detail, not failed: OpenID4VP 1.0 Appendix A.2 allows additional parameters, which the Wallet MUST ignore (spec review 2026-11-20, catalogue section 8.3).',
    comments: [
      '[HAIP] section 5: "The Response type MUST be `vp_token`." [OpenID4VP] Appendix A.3.2.2, for a request in JWS JSON Serialization: `client_id`, `verifier_info` and the parameters of a Client Identifier Prefix "MUST be present only in the protected header of the respective signature object", and "All other request parameters MUST be present in the payload element of the JWS object."',
    ],
  }),
  // Coverage audit of 2026-12-18 (catalogue section 8.10). `_006` stays reserved for ISO/IEC 18013-7 Annex C.
  protocolMessages({
    number: 7,
    objective: 'Verify that the request object of the Relying Party carries no parameter that a request object must not carry: no `request` or `request_uri`, and no `scope` that represents a DCQL query besides the `dcql_query`.',
    references: ['[RFC9101] section 4', '[OpenID4VP] section 5.1, 8.5'],
    checks: ['request-parameters'],
    rule: 'The request object has no `request` and no `request_uri` member, and no `scope` member whose value represents a DCQL query besides `dcql_query`.',
    comments: [
      '[RFC9101] section 4: "`request` and `request_uri` parameters MUST NOT be included in Request Objects." [OpenID4VP] section 5.1: "Either a `dcql_query` or a `scope` parameter representing a DCQL Query MUST be present in the Authorization Request, but not both"; a Wallet answers a request with both with the error `invalid_request` (section 8.5).',
      'Which `scope` values represent a DCQL query is agreed outside the request ([OpenID4VP] section 5.5: "Such a scope parameter value MUST be an alias for a well-defined DCQL query"), and the Conformance Wallet defines no such alias. A `scope` with another value besides `dcql_query` (for example `openid`) is therefore reported in the detail of the check and not judged: the clause does not forbid it.',
    ],
  }),
  protocolMessages({
    number: 8,
    relevancy: relevancy.genericOptional,
    profile: [ics.requestsSdJwtVc, ics.usesTransactionData],
    query: 'default_query_pid_transaction_data',
    queryText: 'the variant of `default_query_pid` named in the preconditions',
    preconditions: [TRANSACTION_DATA_CONFIGURED],
    objective: 'Verify that the `transaction_data` of the Relying Party\'s request is well-formed and names the credential query that authorises the transaction.',
    references: ['[OpenID4VP] section 5.1, 8.4, B.3.3.1'],
    checks: ['transaction-data'],
    rule: 'The request carries `transaction_data`, a non-empty array of strings, each the base64url encoding of a JSON object with a `type` (a non-empty string) and `credential_ids` (a non-empty array of strings, each the `id` of a credential query of the DCQL query); `transaction_data_hashes_alg`, where present, is a non-empty array of strings.',
    comments: [
      'What a transaction data type defines beyond `type`, `credential_ids` and `transaction_data_hashes_alg` is not checked: the types are out of scope for [OpenID4VP] (section 5.1), and the Conformance Wallet takes any type. A Wallet returns the error `invalid_transaction_data` when "the `credential_ids` does not match" (section 8.5).',
    ],
  }),
];
