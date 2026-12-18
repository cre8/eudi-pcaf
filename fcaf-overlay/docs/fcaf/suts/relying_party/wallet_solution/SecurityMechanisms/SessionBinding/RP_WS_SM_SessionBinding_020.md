# RP_WS_SM_SessionBinding_020

## Objective

Verify that the Relying Party accepts a presentation in SD-JWT VC format whose KB-JWT carries the hashes of the transaction data of its request.

## References

- [OpenID4VP] section 5.1, 8.4, 8.6, B.3.3, B.3.3.1
- [RFC9901] section 7.3
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-05

## Profile applicability

- Relying Party requests credentials in IETF SD-JWT VC format.
- Relying Party sends `transaction_data` of a type that returns its hashes in the KB-JWT of an SD-JWT VC.

## EUDI-wallet relevancy

EUDI_generic | EUDI_optional

## Technology

- Presentation of a credential in IETF SD-JWT VC format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001a` passed in the same environment.
4. The Relying Party is configured so that its request for a variant of `default_query_pid` in SD-JWT VC format, which has the DCQL query of `default_query_pid`, also carries `transaction_data` with one transaction data object of a type the Relying Party supports. The object names the credential query `pid` in `credential_ids`, and its type returns the hashes of the transaction data in the KB-JWT ([OpenID4VP] Appendix B.3.3.1).

## Test Scenario

1. Perform a presentation for the variant of `default_query_pid` named in the preconditions in which the Conformance Wallet presents `default_credential_pid` in a valid Authorization Response: its KB-JWT carries, in `transaction_data_hashes`, the hash of each string of the `transaction_data` of the request that names the credential query, and, when the request names `transaction_data_hashes_alg`, the algorithm used in `transaction_data_hashes_alg`.

## Expected results

1. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in the variant of `default_query_pid` named in the preconditions, with the values of `default_credential_pid`.

## Comments

The Conformance Wallet hashes with the first of SHA-256, SHA-384 and SHA-512 that the `transaction_data_hashes_alg` of the request lists, and with SHA-256 when the request names none. A request without `transaction_data` for the credential query makes the step inconclusive: `RP_WS_MS_ProtocolMessages_008` checks the request.

This test case is the positive control of `RP_WS_SM_SessionBinding_021_UF` and `_022_UF`.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
