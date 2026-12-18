# RP_WS_MS_CredentialFormats_005b

## Objective

Verify that the `credential_sets` of the Relying Party's DCQL query for credentials in mdoc format are valid.

## References

- [OpenID4VP] section 6, 6.2
- [CIR 2024/2982 amended] Article 5(1), Annex II point (14) OIDFVP-HAIP-GEN-01

## Profile applicability

- Relying Party requests credentials in ISO/IEC 18013-5 mdoc format.
- Relying Party requests non-qualified EAAs.
- Relying Party requests PuB-EAAs.

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Technology

- Presentation of a credential in ISO/IEC 18013-5 mdoc format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.

## Test Scenario

1. Start a presentation for `default_query_pid_or_eaa` and capture the request the Conformance Wallet receives, without answering it.

## Expected results

1. `credential_sets` is a non-empty array of objects; the `options` of each is a non-empty array of non-empty arrays that name only `id`s of credential queries of the same DCQL query; `required`, where present, is a boolean. The credential queries themselves follow the rule of `RP_WS_MS_CredentialFormats_001`.

## Comments

`default_query_pid_or_eaa` has a required credential set with the options `pid` and `eaa`, and an optional credential set with the option `pubeaa`.

A Wallet may refuse a DCQL query that breaks a rule of [OpenID4VP] section 6, or evaluate it in another way than the Relying Party intends: section 6.1 for example requires that `claims`, where present, is "A non-empty array" and that "Verifiers MUST NOT point to the same claim more than once in a single query". The Conformance Wallet answers such a query all the same in the other test cases, so this check is the place where it shows.

The Conformance Wallet does not answer the requests; the test case checks only what the Relying Party sends.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
