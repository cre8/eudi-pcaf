# RP_WS_IA_ProtocolFlow_018

## Objective

Verify that the Relying Party ends a transaction via the W3C Digital Credentials API as failed for each further error code the error object of the wallet can carry.

## References

- [OpenID4VP] section 8.5, A.4
- [CIR 2024/2982 amended] Article 5(1), 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-05, clause 6.5.1 OIDFVP-HAIP-API-01

## Profile applicability

- Relying Party requests credentials in IETF SD-JWT VC format.
- Relying Party supports presentations via the W3C Digital Credentials API.

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Technology

- Presentation of a credential in IETF SD-JWT VC format.
- Presentation via the W3C Digital Credentials API with response mode `dc_api.jwt`.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001a` passed in the same environment.

## Test Scenario

1. Start a presentation for `default_query_pid` via the W3C Digital Credentials API; the Conformance Wallet resolves the request and returns the `data` object `{"error": "invalid_request"}` to the page.
2. Start a presentation for `default_query_pid` via the W3C Digital Credentials API; the Conformance Wallet resolves the request and returns the `data` object `{"error": "invalid_scope"}` to the page.
3. Start a presentation for `default_query_pid` via the W3C Digital Credentials API; the Conformance Wallet resolves the request and returns the `data` object `{"error": "invalid_client"}` to the page.
4. Start a presentation for `default_query_pid` via the W3C Digital Credentials API; the Conformance Wallet resolves the request and returns the `data` object `{"error": "vp_formats_not_supported"}` to the page.
5. Start a presentation for `default_query_pid` via the W3C Digital Credentials API; the Conformance Wallet resolves the request and returns the `data` object `{"error": "invalid_transaction_data"}` to the page.

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
3. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
4. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
5. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

`RP_WS_IA_ProtocolFlow_014` returns `access_denied`; these are further error codes of [OpenID4VP] section 8.5.

The test case is gated by `RP_WS_IA_MainInteraction_001a`: every step expects a failed transaction, which a Relying Party that reports every transaction as failed shows as well.
