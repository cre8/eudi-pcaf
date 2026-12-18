# RP_WS_SM_SessionEncryption_006b_UF

## Objective

Verify that the Relying Party rejects an Authorization Response via the W3C Digital Credentials API encrypted with a key management algorithm other than `ECDH-ES`.

## References

- [HAIP] section 5, 5.2
- [OpenID4VP] section 8.3, A.4
- [RFC7518] section 4.5, 4.6
- [RFC8725] section 3.1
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

1. Perform a presentation for `default_query_pid` via the W3C Digital Credentials API in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that its JWE uses `alg` `ECDH-ES+A128KW` with the Relying Party's encryption key.
2. Perform a presentation for `default_query_pid` via the W3C Digital Credentials API in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that its JWE uses `alg` `ECDH-ES+A256KW` with the Relying Party's encryption key.
3. Perform a presentation for `default_query_pid` via the W3C Digital Credentials API in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that its JWE uses `alg` `RSA-OAEP-256` and is encrypted to a newly generated 2048-bit RSA key, while its header carries the `kid` of the Relying Party's encryption key.
4. Perform a presentation for `default_query_pid` via the W3C Digital Credentials API in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that its JWE uses `alg` `dir` (direct encryption) with a content encryption key that everyone who saw the request can compute: the SHA-256 hash of the `x` coordinate of the Relying Party's public encryption key, cut to the key length of `enc`.

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
3. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
4. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

The credential format does not affect this test case; use `default_credential_pid` in a format the Relying Party requests.
