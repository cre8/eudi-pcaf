# RP_WS_SM_IssuerIntegrity_062

## Objective

Verify that the Relying Party accepts a credential in mdoc format whose value digests are computed with SHA-384 or SHA-512.

## References

- [ISO/IEC 18013-5] section 9.1.2.5 (not verified)
- [HAIP] section 8
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-04

## Profile applicability

- Relying Party requests credentials in ISO/IEC 18013-5 mdoc format.
- Relying Party accepts credentials whose digests are computed with SHA-384 or SHA-512.

## EUDI-wallet relevancy

EUDI_generic | EUDI_optional

## Technology

- Presentation of a credential in ISO/IEC 18013-5 mdoc format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001b` passed in the same environment.

## Test Scenario

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the `digestAlgorithm` of its MSO is `SHA-384`, and every value digest is computed with SHA-384.
2. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the `digestAlgorithm` of its MSO is `SHA-512`, and every value digest is computed with SHA-512.

## Expected results

1. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in `default_query_pid`, with the values of `default_credential_pid`.
2. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in `default_query_pid`, with the values of `default_credential_pid`.

## Comments

[HAIP] section 8 requires SHA-256 of every entity and lets an ecosystem mandate further hash algorithms, so the test case applies to a Relying Party that declares SHA-384 and SHA-512 (ICS RP.P.15).

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
