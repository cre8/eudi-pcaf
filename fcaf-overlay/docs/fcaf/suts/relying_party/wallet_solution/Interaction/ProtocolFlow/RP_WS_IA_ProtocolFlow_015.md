# RP_WS_IA_ProtocolFlow_015

## Objective

Verify that the Relying Party ends a transaction as failed, and acknowledges it with HTTP status 200, for each further error code an Authorization Error Response of the wallet can carry.

## References

- [OpenID4VP] section 8.2, 8.3.1, 8.5
- [RFC6749] section 4.1.2.1
- [CIR 2024/2982 amended] Article 5(1), 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-05, clause 6.4.1 OIDFVP-HAIP-REDIRECTS-01

## Profile applicability

- Relying Party requests credentials in IETF SD-JWT VC format.
- Relying Party supports presentations via redirects.

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Technology

- Presentation of a credential in IETF SD-JWT VC format.
- Presentation via redirects with response mode `direct_post.jwt`.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001a` passed in the same environment.

## Test Scenario

1. Start a presentation for `default_query_pid` via redirects; the Conformance Wallet answers with an unencrypted Authorization Error Response with `error` `invalid_scope` and the `state` of the request, posted to the `response_uri`.
2. Start a presentation for `default_query_pid` via redirects; the Conformance Wallet answers with an unencrypted Authorization Error Response with `error` `invalid_client` and the `state` of the request, posted to the `response_uri`.
3. Start a presentation for `default_query_pid` via redirects; the Conformance Wallet answers with an unencrypted Authorization Error Response with `error` `vp_formats_not_supported` and the `state` of the request, posted to the `response_uri`.
4. Start a presentation for `default_query_pid` via redirects; the Conformance Wallet answers with an unencrypted Authorization Error Response with `error` `invalid_request_uri_method` and the `state` of the request, posted to the `response_uri`.
5. Start a presentation for `default_query_pid` via redirects; the Conformance Wallet answers with an unencrypted Authorization Error Response with `error` `invalid_transaction_data` and the `state` of the request, posted to the `response_uri`.
6. Start a presentation for `default_query_pid` via redirects; the Conformance Wallet answers with an unencrypted Authorization Error Response with `error` `wallet_unavailable` and the `state` of the request, posted to the `response_uri`.

## Expected results

1. The `response_uri` answers with HTTP status 200 and `Content-Type` `application/json`. The verification result of the transaction reports a failure and releases no attribute value.
2. The `response_uri` answers with HTTP status 200 and `Content-Type` `application/json`. The verification result of the transaction reports a failure and releases no attribute value.
3. The `response_uri` answers with HTTP status 200 and `Content-Type` `application/json`. The verification result of the transaction reports a failure and releases no attribute value.
4. The `response_uri` answers with HTTP status 200 and `Content-Type` `application/json`. The verification result of the transaction reports a failure and releases no attribute value.
5. The `response_uri` answers with HTTP status 200 and `Content-Type` `application/json`. The verification result of the transaction reports a failure and releases no attribute value.
6. The `response_uri` answers with HTTP status 200 and `Content-Type` `application/json`. The verification result of the transaction reports a failure and releases no attribute value.

## Comments

`RP_WS_IA_ProtocolFlow_010` sends `access_denied` and `invalid_request`; these are the other error codes of [OpenID4VP] section 8.5. The request of the Relying Party gives no cause for any of them: the test case shows how the Relying Party handles the error response, not that the error applies.

The test case is gated by `RP_WS_IA_MainInteraction_001a`: every step expects a failed transaction, which a Relying Party that reports every transaction as failed shows as well.
