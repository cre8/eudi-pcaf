# RP_WS_SM_SessionBinding_021_UF

## Objective

Record how the Relying Party handles a presentation in SD-JWT VC format whose KB-JWT does not carry the hashes of the transaction data of its request.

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

## Test Scenario

1. Perform a presentation for the variant of `default_query_pid` named in the preconditions in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that its KB-JWT carries no `transaction_data_hashes`.
2. Perform a presentation for the variant of `default_query_pid` named in the preconditions in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that the `transaction_data_hashes` of its KB-JWT is an empty array.
3. Perform a presentation for the variant of `default_query_pid` named in the preconditions in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that the hash in the `transaction_data_hashes` of its KB-JWT is computed over other transaction data: the object of the request with the additional member `rp_conformance` `other`, base64url-encoded.
4. Perform a presentation for the variant of `default_query_pid` named in the preconditions in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that the hash in the `transaction_data_hashes` of its KB-JWT is computed over the base64url-decoded octets of the string in `transaction_data`, not over the string itself.
5. Perform a presentation for the variant of `default_query_pid` named in the preconditions in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that the hash in the `transaction_data_hashes` of its KB-JWT is computed with a hash algorithm that the request does not allow, and its `transaction_data_hashes_alg` names that algorithm: SHA-384 (`sha-384`), or SHA-512 when the `transaction_data_hashes_alg` of the request lists SHA-384.

## Expected results

1. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.
2. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.
3. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.
4. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.
5. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.

## Comments

Informational (catalogue section 8.10): [OpenID4VP] section 8.4: "The Wallet that received the `transaction_data` parameter in the request MUST include a representation or reference to the data in the respective Credential presentation." Appendix B.3.3.1, the profile the Relying Party declares for its transaction data type (ICS RP.P.19): `transaction_data_hashes` is "A non-empty array of strings where each element is a base64url-encoded hash. Each of these hashes is calculated using a hash function over the string received in the `transaction_data` request parameter (base64url decoding is not performed before hashing)", and "If `transaction_data_hashes_alg` was specified in the request, the hash function MUST be one of its values. If `transaction_data_hashes_alg` was not specified in the request, the hash function MUST be sha-256." These sentences bind the Wallet. Section 8.6, which lists what the Verifier MUST validate, does not name the transaction data, and no other sentence of [OpenID4VP] says what a Verifier does with a KB-JWT whose hashes are missing or wrong, so the outcome of each step is recorded and not judged.

In every step the presentation is valid in every other respect: the KB-JWT is signed by the key of the credential and carries the `nonce`, `aud` and `sd_hash` of a valid presentation. A Relying Party that accepts one of them takes a holder binding proof for a transaction the holder did not authorise with it: the hashes are the only part of the KB-JWT that ties the signature of the holder to the transaction data of the request. An acceptance is therefore a finding for the Relying Party to assess, although no clause makes it a failure of this test case.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
