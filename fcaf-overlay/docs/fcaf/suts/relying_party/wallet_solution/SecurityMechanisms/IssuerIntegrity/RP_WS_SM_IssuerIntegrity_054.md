# RP_WS_SM_IssuerIntegrity_054

## Objective

Verify that the Relying Party accepts a credential in SD-JWT VC format whose digests, and the `sd_hash` of its KB-JWT, are computed with SHA-384 or SHA-512.

## References

- [RFC9901] section 4.1.1, 4.3.1, 7.1
- [HAIP] section 8
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-05

## Profile applicability

- Relying Party requests credentials in IETF SD-JWT VC format.
- Relying Party accepts credentials whose digests are computed with SHA-384 or SHA-512.

## EUDI-wallet relevancy

EUDI_generic | EUDI_optional

## Technology

- Presentation of a credential in IETF SD-JWT VC format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001a` passed in the same environment.

## Test Scenario

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that its `_sd_alg` claim is `sha-384`, and every digest is computed with SHA-384, as is the `sd_hash` of the KB-JWT.
2. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that its `_sd_alg` claim is `sha-512`, and every digest is computed with SHA-512, as is the `sd_hash` of the KB-JWT.

## Expected results

1. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in `default_query_pid`, with the values of `default_credential_pid`.
2. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in `default_query_pid`, with the values of `default_credential_pid`.

## Comments

[HAIP] section 8 requires SHA-256 of every entity and lets an ecosystem mandate further hash algorithms, so the test case applies to a Relying Party that declares SHA-384 and SHA-512 (ICS RP.P.15). The `sd_hash` uses the algorithm of `_sd_alg` ([RFC9901] section 4.3.1), so a Relying Party that verifies the disclosures with it and computes `sd_hash` with SHA-256 rejects.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
