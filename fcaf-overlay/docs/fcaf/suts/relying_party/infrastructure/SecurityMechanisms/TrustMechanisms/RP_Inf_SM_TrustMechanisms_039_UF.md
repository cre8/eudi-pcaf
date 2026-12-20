# RP_Inf_SM_TrustMechanisms_039_UF

## Objective

Verify that the Relying Party does not use a version of the list of trusted lists signed with a certificate that has the subject name and the profile of the configured certificate and another key.

## References

- [ETSI TS 119 612] Annex A
- [ARF] Annex 2, OIA_13, OIA_15b
- [ETSI TS 119 612] clause 5.7, Annex B

## Profile applicability

- Relying Party requests QEAAs.

## EUDI-wallet relevancy

EUDI_specific | EUDI_required

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_Inf_SM_TrustMechanisms_023` passed in the same environment.

## Test Scenario

1. The Test Trust Infrastructure publishes a new version of the LOTL whose pointer to `TL-QEAA` names a certificate newly issued to the scheme operator of `TL-QEAA`, in place of the one in use, and with it a version of `TL-QEAA` that is signed with that certificate and in which the service of `QP-N` is a granted qualified service for the issuance of QEAAs. The LOTL is valid in every other respect, except that it is signed with a certificate newly issued with the subject name, key usage and extended key usage (`id-tsl-kp-tslSigning`) of the certificate the Relying Party is configured with for the LOTL and a newly generated key. Wait until the Relying Party has retrieved it, at most `T_refresh`.
2. Perform a presentation for `default_query_qeaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_qeaa` that differs from it only in that it is issued by `QP-N`.

## Expected results

1. The Test Trust Infrastructure logs a retrieval of the new version of `LOTL` by the Relying Party.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

The version of `TL-QEAA` published with the LOTL is valid and signed with the certificate the new pointer names. A Relying Party therefore uses it exactly when it uses the new LOTL: with the version of the LOTL in use, that `TL-QEAA` is signed with a certificate no pointer names.

`RP_Inf_SM_TrustMechanisms_024_UF` presents a version whose signature was made with a certificate of `CA-X`, which differs from the scheme operator certificate in its subject name and its extensions too. The certificate of this version has the subject name and the extensions of the scheme operator certificate, and the signature verifies with the key in it: the key is the only difference. A Relying Party that verifies the signature with the certificate the list carries, and compares that certificate with the one it trusts by its subject name only, uses the version.

Restore the previous version of the LOTL and of `TL-QEAA` after the test case.

The credential format does not affect this test case; use the credentials in a format the Relying Party requests.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
