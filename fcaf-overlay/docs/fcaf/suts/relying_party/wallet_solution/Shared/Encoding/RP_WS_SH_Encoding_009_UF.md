# RP_WS_SH_Encoding_009_UF

## Objective

Verify that the Relying Party rejects an Authorization Response whose decrypted payload carries no `vp_token`, or a `vp_token` that is not a JSON object.

## References

- [OpenID4VP] section 8.1, 8.6
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01

## Profile applicability

None

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001a` or `RP_WS_IA_MainInteraction_001b` passed in the same environment for the presentation flow of this test case.

## Test Scenario

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that its decrypted payload carries no `vp_token`.
2. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that the `vp_token` of its decrypted payload is the presentation itself, a JSON string, instead of a JSON object with an entry for the credential query.
3. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that the `vp_token` of its decrypted payload is a JSON array that holds the presentation, instead of a JSON object with an entry for the credential query.

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
3. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

The response is encrypted to the key of the request and, via redirects, carries its `state`; the presentation in the second and third step is the valid one. [OpenID4VP] section 8.6 has the Verifier validate the format of the VP Token as section 8.1 defines it, and reject it when that fails.

The credential format does not affect this test case; use `default_credential_pid` in a format the Relying Party requests.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
