# RP_WS_MS_ProtocolMessages_008

## Objective

Verify that the `transaction_data` of the Relying Party's request is well-formed and names the credential query that authorises the transaction.

## References

- [OpenID4VP] section 5.1, 8.4, B.3.3.1
- [CIR 2024/2982 amended] Article 5(1), Annex II point (14) OIDFVP-HAIP-GEN-01

## Profile applicability

- Relying Party requests credentials in IETF SD-JWT VC format.
- Relying Party sends `transaction_data` of a type that returns its hashes in the KB-JWT of an SD-JWT VC.

## EUDI-wallet relevancy

EUDI_generic | EUDI_optional

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. The Relying Party is configured so that its request for a variant of `default_query_pid` in SD-JWT VC format, which has the DCQL query of `default_query_pid`, also carries `transaction_data` with one transaction data object of a type the Relying Party supports. The object names the credential query `pid` in `credential_ids`, and its type returns the hashes of the transaction data in the KB-JWT ([OpenID4VP] Appendix B.3.3.1).

## Test Scenario

1. Start a presentation for the variant of `default_query_pid` named in the preconditions and capture the request the Conformance Wallet receives, without answering it.

## Expected results

1. The request carries `transaction_data`, a non-empty array of strings, each the base64url encoding of a JSON object with a `type` (a non-empty string) and `credential_ids` (a non-empty array of strings, each the `id` of a credential query of the DCQL query); `transaction_data_hashes_alg`, where present, is a non-empty array of strings.

## Comments

What a transaction data type defines beyond `type`, `credential_ids` and `transaction_data_hashes_alg` is not checked: the types are out of scope for [OpenID4VP] (section 5.1), and the Conformance Wallet takes any type. A Wallet returns the error `invalid_transaction_data` when "the `credential_ids` does not match" (section 8.5).

The Conformance Wallet does not answer the requests; the test case checks only what the Relying Party sends.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
