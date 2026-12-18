# RP_WS_SM_RpIntegrity_012

## Objective

Verify that the `verifier_info` of the Relying Party's request is well-formed, and that the `credential_ids` of its entries name credential queries of the request.

## References

- [OpenID4VP] section 5.1, 5.11
- [ETSI TS 119 472-2] clause 6.3.2.2 OIDFVP-HAIP-COMMON-REQ-RO-01
- [CIR 2024/2982 amended] Article 3(4), Annex II point (16) OIDFVP-HAIP-COMMON-REQ-RO-13, clause 6.3.2.2 OIDFVP-HAIP-COMMON-REQ-RO-01

## Profile applicability

None

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.

## Test Scenario

1. Start a presentation for `default_query_pid` and capture the request the Conformance Wallet receives, without answering it.

## Expected results

1. `verifier_info`, where present, is a non-empty array of objects, each with a `format` (a non-empty string) and `data` (a string or an object); `credential_ids`, where an entry carries it, is a non-empty array of strings, each the `id` of a credential query of the DCQL query.

## Comments

[OpenID4VP] section 5.1: `credential_ids` is "A non-empty array of strings each referencing a Credential requested by the Verifier for which the attestation is relevant. Each string matches the id field in a DCQL Credential Query. If omitted, the attestation is relevant to all requested Credentials." A request without `verifier_info` passes this check and fails `RP_WS_SM_RpIntegrity_005`.

Not checked here: OIDFVP-HAIP-COMMON-REQ-RO-14 of ETSI TS 119 472-2, clause 6.3.2.2, by which the entry that encloses the registration certificate "shall not contain the `credential_ids` member". This test case accepts a well-formed `credential_ids` on every entry, as [OpenID4VP] section 5.1 defines it.

The Conformance Wallet does not answer the requests; the test case checks only what the Relying Party sends.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
