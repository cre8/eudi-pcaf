# RP_Inf_SM_TrustMechanisms_038_UF

## Objective

Verify that the Relying Party does not use a version of the Trusted List of QTSPs signed with a certificate that has the subject name and the profile of the scheme operator certificate and another key, which the pointer of the list of trusted lists does not name.

## References

- [ETSI TS 119 612] Annex A
- [ARF] Annex 2, OIA_13, OIA_15b
- [ETSI TS 119 612] clause 5.7, Annex B
- [ETSI TS 119 612] clause 5.3.13

## Profile applicability

- Relying Party requests QEAAs.

## EUDI-wallet relevancy

EUDI_specific | EUDI_required

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_Inf_SM_TrustMechanisms_008` passed in the same environment.

## Test Scenario

1. The Test Trust Infrastructure publishes a new version of `TL-QEAA` in which the service of `QP-N` is a granted qualified service for the issuance of QEAAs. It is valid in every other respect, except that it is signed with a certificate newly issued with the subject name, key usage and extended key usage (`id-tsl-kp-tslSigning`) of the scheme operator certificate of `TL-QEAA` and a newly generated key, which is not the certificate the LOTL names in its pointer to `TL-QEAA`. Wait until the Relying Party has retrieved it, at most `T_refresh`.
2. Perform a presentation for `default_query_qeaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_qeaa` that differs from it only in that it is issued by `QP-N`.

## Expected results

1. The Test Trust Infrastructure logs a retrieval of the new version of `TL-QEAA` by the Relying Party.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

`RP_Inf_SM_TrustMechanisms_009_UF` presents a version whose signature was made with a certificate of `CA-X`, which differs from the scheme operator certificate in its subject name and its extensions too. The certificate of this version has the subject name and the extensions of the scheme operator certificate, and the signature verifies with the key in it: the key is the only difference. A Relying Party that verifies the signature with the certificate the list carries, and compares that certificate with the one it trusts by its subject name only, uses the version.

The pointer of the LOTL to `TL-QEAA` carries the certificates with which that list can be authenticated ([ETSI TS 119 612] clause 5.3.13); the certificate of this version is none of them.

Restore the previous version of `TL-QEAA` after the test case.

The credential format does not affect this test case; use the credentials in a format the Relying Party requests.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
