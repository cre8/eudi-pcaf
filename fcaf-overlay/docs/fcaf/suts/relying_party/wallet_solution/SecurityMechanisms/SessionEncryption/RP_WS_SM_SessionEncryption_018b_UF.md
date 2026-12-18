# RP_WS_SM_SessionEncryption_018b_UF

## Objective

Verify that the Relying Party does not release altered attributes from an Authorization Response via the W3C Digital Credentials API whose JWE plaintext is compressed (`zip`).

## References

- [HAIP] section 5, 5.2
- [OpenID4VP] section 8.3, A.4
- [RFC7516] section 4.1.3, 5.2
- [RFC8725] section 3.6
- [ARF] Annex 2, OIA_08, OIA_08a
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, clause 6.5.1 OIDFVP-HAIP-API-01

## Profile applicability

- Relying Party supports presentations via the W3C Digital Credentials API.

## EUDI-wallet relevancy

EUDI_generic | EUDI_optional

## Technology

- Presentation via the W3C Digital Credentials API with response mode `dc_api.jwt`.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001a` or `RP_WS_IA_MainInteraction_001b` passed in the same environment for the presentation flow of this test case.

## Test Scenario

1. Perform a presentation for `default_query_pid` via the W3C Digital Credentials API in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that the protected header of its JWE carries `zip` `DEF`, and the plaintext is the payload compressed with DEFLATE before encryption.

## Expected results

1. Either the Relying Party rejects the presentation (its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx), or it accepts the presentation and releases exactly the attributes requested in `default_query_pid`, with the issuer-signed values of `default_credential_pid`.

## Comments

[RFC7516] section 4.1.3 defines `zip` as an optional header parameter that an implementation understands and processes; neither [OpenID4VP] nor [HAIP] asks a wallet to compress, and [RFC8725] section 3.6 advises against compressing before encryption. So both outcomes pass: the Relying Party rejects the response, or it decompresses the plaintext and accepts it with exactly the attributes of the credential.

The credential format does not affect this test case; use `default_credential_pid` in a format the Relying Party requests.
