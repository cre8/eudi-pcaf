# RP_WS_MS_CredentialFormats_007b

## Objective

Verify that the Relying Party's DCQL query for a credential in mdoc format that allows several presentations is valid.

## References

- [OpenID4VP] section 6.1
- [CIR 2024/2982 amended] Article 5(1), Annex II point (14) OIDFVP-HAIP-GEN-01

## Profile applicability

- Relying Party requests credentials in ISO/IEC 18013-5 mdoc format.
- Relying Party sets `multiple` to `true` in a credential query of a DCQL query.

## EUDI-wallet relevancy

EUDI_generic | EUDI_optional

## Technology

- Presentation of a credential in ISO/IEC 18013-5 mdoc format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. The Relying Party is configured with a variant of `default_query_pid` in mdoc format that differs from it only in that its credential query sets `multiple` to `true`.

## Test Scenario

1. Start a presentation for the variant of `default_query_pid` named in the preconditions and capture the request the Conformance Wallet receives, without answering it.

## Expected results

1. `multiple` is the boolean `true`, not a string or a number. The credential query itself follows the rule of `RP_WS_MS_CredentialFormats_001`.

## Comments

A Wallet may refuse a DCQL query that breaks a rule of [OpenID4VP] section 6, or evaluate it in another way than the Relying Party intends: section 6.1 for example requires that `claims`, where present, is "A non-empty array" and that "Verifiers MUST NOT point to the same claim more than once in a single query". The Conformance Wallet answers such a query all the same in the other test cases, so this check is the place where it shows.

The Conformance Wallet does not answer the requests; the test case checks only what the Relying Party sends.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
