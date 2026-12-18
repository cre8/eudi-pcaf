# RP_WS_MS_CredentialFormats_006b

## Objective

Verify that the `claim_sets` and claim `id`s of the Relying Party's DCQL query for a credential in mdoc format are valid.

## References

- [OpenID4VP] section 6.1, 6.3, 6.4.1
- [CIR 2024/2982 amended] Article 5(1), Annex II point (14) OIDFVP-HAIP-GEN-01

## Profile applicability

- Relying Party requests credentials in ISO/IEC 18013-5 mdoc format.
- Relying Party uses `claim_sets` in the credential queries of a DCQL query.

## EUDI-wallet relevancy

EUDI_generic | EUDI_optional

## Technology

- Presentation of a credential in ISO/IEC 18013-5 mdoc format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. The Relying Party is configured with a variant of `default_query_pid` in mdoc format whose claims `family_name`, `given_name`, `birth_date` and `nationality` carry the `id`s `fn`, `gn`, `bd` and `nat`, with `claim_sets` `[["fn", "gn", "bd", "nat"], ["fn", "gn", "bd"]]`.

## Test Scenario

1. Start a presentation for the variant of `default_query_pid` named in the preconditions and capture the request the Conformance Wallet receives, without answering it.

## Expected results

1. `claim_sets` is a non-empty array of arrays that name only `id`s of claims of the same credential query; every claim of that credential query has an `id`, a non-empty string of alphanumeric, underscore or hyphen characters that no other claim of it has. The credential query itself follows the rule of `RP_WS_MS_CredentialFormats_001`.

## Comments

A Wallet may refuse a DCQL query that breaks a rule of [OpenID4VP] section 6, or evaluate it in another way than the Relying Party intends: section 6.1 for example requires that `claims`, where present, is "A non-empty array" and that "Verifiers MUST NOT point to the same claim more than once in a single query". The Conformance Wallet answers such a query all the same in the other test cases, so this check is the place where it shows.

The Conformance Wallet does not answer the requests; the test case checks only what the Relying Party sends.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
