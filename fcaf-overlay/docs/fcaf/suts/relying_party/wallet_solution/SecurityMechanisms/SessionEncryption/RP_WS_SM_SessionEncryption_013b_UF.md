# RP_WS_SM_SessionEncryption_013b_UF

## Objective

Verify that the Relying Party rejects an Authorization Response via the W3C Digital Credentials API whose JWE lacks a required header parameter: `alg`, `enc` or `epk`.

## References

- [HAIP] section 5, 5.2
- [OpenID4VP] section 8.3, A.4
- [RFC7516] section 4.1.1, 4.1.2
- [RFC7518] section 4.6.1.1
- [ARF] Annex 2, OIA_08, OIA_08a
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, clause 6.5.1 OIDFVP-HAIP-API-01

## Profile applicability

- Relying Party supports presentations via the W3C Digital Credentials API.

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Technology

- Presentation via the W3C Digital Credentials API with response mode `dc_api.jwt`.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001a` or `RP_WS_IA_MainInteraction_001b` passed in the same environment for the presentation flow of this test case.

## Test Scenario

1. Perform a presentation for `default_query_pid` via the W3C Digital Credentials API in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that the protected header of its JWE carries no `alg`, while the JWE is encrypted with `ECDH-ES` as the valid one.
2. Perform a presentation for `default_query_pid` via the W3C Digital Credentials API in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that the protected header of its JWE carries no `enc`, while the JWE is encrypted with the content encryption algorithm of the valid one.
3. Perform a presentation for `default_query_pid` via the W3C Digital Credentials API in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that the protected header of its JWE carries no `epk`.

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
3. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

The credential format does not affect this test case; use `default_credential_pid` in a format the Relying Party requests.
