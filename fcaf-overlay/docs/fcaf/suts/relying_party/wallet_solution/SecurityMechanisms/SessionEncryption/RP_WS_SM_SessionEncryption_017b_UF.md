# RP_WS_SM_SessionEncryption_017b_UF

## Objective

Record whether the Relying Party accepts an Authorization Response via the W3C Digital Credentials API whose JWE names another `kid` than that of its encryption key, or none.

## References

- [HAIP] section 5, 5.2
- [OpenID4VP] section 8.3, A.4
- [RFC7516] section 4.1.6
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

1. Perform a presentation for `default_query_pid` via the W3C Digital Credentials API in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that the `kid` header of its JWE is a newly generated random value instead of the `kid` of the Relying Party's encryption key, to which it is encrypted.
2. Perform a presentation for `default_query_pid` via the W3C Digital Credentials API in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that the header of its JWE carries no `kid`, while the Relying Party's encryption key, to which it is encrypted, has one.

## Expected results

1. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.
2. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.

## Comments

Informational (catalogue section 8.9): [OpenID4VP] section 8.3 requires the wallet to set `kid` to that of the key it encrypted to ("the JWE MUST include the same value in the `kid` JWE Header Parameter"); no clause requires a Relying Party to refuse a response that it can decrypt with the one key of the transaction. In both steps the JWE is encrypted to the encryption key of the request.

The credential format does not affect this test case; use `default_credential_pid` in a format the Relying Party requests.
