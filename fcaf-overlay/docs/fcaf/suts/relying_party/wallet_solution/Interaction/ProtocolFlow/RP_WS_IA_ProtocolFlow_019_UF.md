# RP_WS_IA_ProtocolFlow_019_UF

## Objective

Verify that the Relying Party does not report a transaction via the W3C Digital Credentials API as verified when the wallet returns an error object whose error code no specification defines.

## References

- [OpenID4VP] section 8.5, A.4
- [CIR 2024/2982 amended] Article 5(1), 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-05, clause 6.5.1 OIDFVP-HAIP-API-01

## Profile applicability

- Relying Party requests credentials in IETF SD-JWT VC format.
- Relying Party supports presentations via the W3C Digital Credentials API.

## EUDI-wallet relevancy

EUDI_generic | EUDI_optional

## Technology

- Presentation of a credential in IETF SD-JWT VC format.
- Presentation via the W3C Digital Credentials API with response mode `dc_api.jwt`.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_ProtocolFlow_014` passed in the same environment.

## Test Scenario

1. Perform a presentation for `default_query_pid` via the W3C Digital Credentials API in which the Conformance Wallet presents `default_credential_pid` in a valid Authorization Response.
2. Start a second presentation for `default_query_pid` via the W3C Digital Credentials API; the Conformance Wallet resolves the request and returns the `data` object `{"error": "rp_conformance_unknown_error"}` to the page.

## Expected results

1. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in `default_query_pid`, with the values of `default_credential_pid`.
2. The verification result of the transaction does not report success and releases no attribute value, and the endpoint that received the error response does not answer with HTTP status 5xx.

## Comments

Whether the transaction ends as failed or stays open is not judged; reporting it as verified, or an HTTP status 5xx of the back end, fails (catalogue section 8.9).

Step 1 shows that the Relying Party reports a valid presentation as verified. `RP_WS_IA_ProtocolFlow_014`, the positive control, expects a failed transaction, which a Relying Party that reports every transaction as failed shows as well; without step 1 such a Relying Party would pass this test case.
