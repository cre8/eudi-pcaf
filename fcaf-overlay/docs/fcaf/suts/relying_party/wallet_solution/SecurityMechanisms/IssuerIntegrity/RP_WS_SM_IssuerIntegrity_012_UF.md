# RP_WS_SM_IssuerIntegrity_012_UF

## Objective

Verify that the Relying Party rejects a credential in SD-JWT VC format whose digests use an insecure hash algorithm.

## References

- [RFC9901] section 4.1.1, 7.1
- [HAIP] section 8
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-05

## Profile applicability

- Relying Party requests credentials in IETF SD-JWT VC format.

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Technology

- Presentation of a credential in IETF SD-JWT VC format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001a` passed in the same environment.

## Test Scenario

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that its `_sd_alg` claim is `md5`, and every digest is computed with MD5, as is the `sd_hash` of the KB-JWT.
2. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that its `_sd_alg` claim is `sha-1`, and every digest is computed with SHA-1, as is the `sd_hash` of the KB-JWT.

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
