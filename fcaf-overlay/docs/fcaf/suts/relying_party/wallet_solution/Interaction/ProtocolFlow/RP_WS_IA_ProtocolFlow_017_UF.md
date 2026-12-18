# RP_WS_IA_ProtocolFlow_017_UF

## Objective

Verify that the Relying Party does not report a transaction as verified when an Authorization Error Response carries another `state` than that of its request, or none.

## References

- [OpenID4VP] section 8.5
- [RFC6749] section 4.1.2.1, 10.12
- [CIR 2024/2982 amended] Article 5(1), 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-05, clause 6.4.1 OIDFVP-HAIP-REDIRECTS-01

## Profile applicability

- Relying Party requests credentials in IETF SD-JWT VC format.
- Relying Party supports presentations via redirects.

## EUDI-wallet relevancy

EUDI_generic | EUDI_optional

## Technology

- Presentation of a credential in IETF SD-JWT VC format.
- Presentation via redirects with response mode `direct_post.jwt`.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_ProtocolFlow_010` passed in the same environment.
4. The requests of the Relying Party via redirects carry a `state`.

## Test Scenario

1. Perform a presentation for `default_query_pid` via redirects in which the Conformance Wallet presents `default_credential_pid` in a valid Authorization Response.
2. Start a second presentation for `default_query_pid` via redirects; the Conformance Wallet answers with an unencrypted Authorization Error Response with `error` `access_denied` and a newly generated random `state` instead of the `state` of the request, posted to the `response_uri`.
3. Start a third presentation for `default_query_pid` via redirects; the Conformance Wallet answers it in the same way with `error` `access_denied` and without `state`.

## Expected results

1. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in `default_query_pid`, with the values of `default_credential_pid`.
2. The verification result of the transaction does not report success and releases no attribute value, and the endpoint that received the error response does not answer with HTTP status 5xx.
3. The verification result of the transaction does not report success and releases no attribute value, and the endpoint that received the error response does not answer with HTTP status 5xx.

## Comments

[RFC6749] section 4.1.2.1 requires the `state` of the request in an error response; it does not say what a client does with an error response that lacks it. Ending the transaction as failed, refusing the error response and leaving the transaction open all pass (catalogue section 8.9).

Step 1 shows that the Relying Party reports a valid presentation as verified. `RP_WS_IA_ProtocolFlow_010`, the positive control, expects a failed transaction, which a Relying Party that reports every transaction as failed shows as well; without step 1 such a Relying Party would pass this test case.

A Relying Party whose requests carry no `state` does not meet the precondition, and the test case does not apply to it.
