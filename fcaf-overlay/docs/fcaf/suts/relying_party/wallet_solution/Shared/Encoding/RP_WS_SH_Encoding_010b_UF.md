# RP_WS_SH_Encoding_010b_UF

## Objective

Verify that the Relying Party rejects a `vp_token` whose entry for the credential query of a credential in mdoc format is not a non-empty array of presentations.

## References

- [OpenID4VP] section 8.1, 8.6
- [OpenID4VP] section B.2.5
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01

## Profile applicability

- Relying Party requests credentials in ISO/IEC 18013-5 mdoc format.

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Technology

- Presentation of a credential in ISO/IEC 18013-5 mdoc format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001b` passed in the same environment.

## Test Scenario

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that the entry of its `vp_token` for the credential query `pid` is the presentation itself, a JSON string, instead of an array.
2. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that the entry of its `vp_token` for the credential query `pid` is an empty array.
3. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that the array of the entry of its `vp_token` for the credential query `pid` holds, instead of the presentation as a JSON string, a JSON object with the member `presentation` whose value is the presentation.

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
3. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

In the first and third step the presentation is the valid one, in another JSON shape than [OpenID4VP] section 8.1 gives it: "the value is an array of one or more Presentations", each of them a string for this credential format.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
