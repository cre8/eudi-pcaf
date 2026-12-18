# RP_WS_MS_CredentialFormats_001b

## Objective

Verify that the DCQL query of the Relying Party's request for a credential in mdoc format is valid.

## References

- [OpenID4VP] section 6, 6.1, 6.1.1, 6.3, 7, B.2.3, B.3.5
- [HAIP] section 5.3.1, 5.3.2
- [CIR 2024/2982 amended] Article 5(1), Annex II point (14) OIDFVP-HAIP-GEN-01

## Profile applicability

- Relying Party requests credentials in ISO/IEC 18013-5 mdoc format.

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Technology

- Presentation of a credential in ISO/IEC 18013-5 mdoc format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.

## Test Scenario

1. Start a presentation for `default_query_pid` and capture the request the Conformance Wallet receives, without answering it.

## Expected results

1. `dcql_query` is a JSON object with a non-empty `credentials` array. Every credential query has an `id` (a non-empty string of alphanumeric, underscore or hyphen characters) that no other has, a `meta` object and the format `mso_mdoc` with `meta.doctype_value`, a string. `multiple` and `require_cryptographic_holder_binding`, where present, are booleans; `trusted_authorities`, `claims` and each `values`, where present, are non-empty arrays; every `trusted_authorities` entry has a `type` and a non-empty `values` array of strings; every claims path pointer is a non-empty array of strings, nulls and non-negative integers, of the form `[namespace, element]`, and no two claims of a credential query have the same path; every `values` element is a string, an integer or a boolean.

## Comments

A Wallet may refuse a DCQL query that breaks a rule of [OpenID4VP] section 6, or evaluate it in another way than the Relying Party intends: section 6.1 for example requires that `claims`, where present, is "A non-empty array" and that "Verifiers MUST NOT point to the same claim more than once in a single query". The Conformance Wallet answers such a query all the same in the other test cases, so this check is the place where it shows.

The Conformance Wallet does not answer the requests; the test case checks only what the Relying Party sends.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
