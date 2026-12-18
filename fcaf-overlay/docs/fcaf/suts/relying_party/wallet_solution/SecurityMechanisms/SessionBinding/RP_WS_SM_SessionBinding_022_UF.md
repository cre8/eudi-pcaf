# RP_WS_SM_SessionBinding_022_UF

## Objective

Record how the Relying Party handles a presentation in SD-JWT VC format whose KB-JWT carries the SHA-256 hashes of the transaction data without naming the hash algorithm, although the request names it.

## References

- [OpenID4VP] section 5.1, 8.4, 8.6, B.3.3, B.3.3.1
- [RFC9901] section 7.3
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-05

## Profile applicability

- Relying Party requests credentials in IETF SD-JWT VC format.
- Relying Party sends `transaction_data` of a type that returns its hashes in the KB-JWT of an SD-JWT VC.

## EUDI-wallet relevancy

EUDI_generic | EUDI_undefined

## Technology

- Presentation of a credential in IETF SD-JWT VC format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_SM_SessionBinding_020` passed in the same environment.
4. The Relying Party is configured so that its request for a variant of `default_query_pid` in SD-JWT VC format, which has the DCQL query of `default_query_pid`, also carries `transaction_data` with one transaction data object of a type the Relying Party supports. The object names the credential query `pid` in `credential_ids`, and its type returns the hashes of the transaction data in the KB-JWT ([OpenID4VP] Appendix B.3.3.1).
5. The transaction data object of the request names `transaction_data_hashes_alg`.

## Test Scenario

1. Perform a presentation for the variant of `default_query_pid` named in the preconditions in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that its KB-JWT carries no `transaction_data_hashes_alg`, while its `transaction_data_hashes` holds the SHA-256 hash and the request names `transaction_data_hashes_alg`.

## Expected results

1. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.

## Comments

Informational (catalogue section 8.10): [OpenID4VP] Appendix B.3.3.1 makes `transaction_data_hashes_alg` in the KB-JWT "REQUIRED when this parameter was present in the `transaction_data` request parameter". The hashes of this step are those of the transaction data of the request, computed with SHA-256, which the request lists, so the binding can still be verified by a Relying Party that tries the default algorithm; no clause says what a Verifier does with a KB-JWT that lacks the name. A request whose transaction data names no `transaction_data_hashes_alg` makes the step inconclusive.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
