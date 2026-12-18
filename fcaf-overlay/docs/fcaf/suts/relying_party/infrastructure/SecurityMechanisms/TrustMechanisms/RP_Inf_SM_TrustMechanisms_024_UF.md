# RP_Inf_SM_TrustMechanisms_024_UF

## Objective

Verify that the Relying Party does not use a version of the list of trusted lists that the configured certificate did not sign: one without a signature, with a changed signature value, with a pointer certificate exchanged after signing, or signed by another certificate; and that it then acts as it declares (RP.T.4).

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

1. The Test Trust Infrastructure publishes a new version of the LOTL whose pointer to `TL-QEAA` names a certificate newly issued to the scheme operator of `TL-QEAA`, in place of the one in use, and with it a version of `TL-QEAA` that is signed with that certificate and in which the service of `QP-N` is a granted qualified service for the issuance of QEAAs. The LOTL is valid in every other respect, except that it carries no `ds:Signature` element. Wait until the Relying Party has retrieved it, at most `T_refresh`.
2. Perform a presentation for `default_query_qeaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_qeaa` that differs from it only in that it is issued by `QP-N`.
3. The Test Trust Infrastructure publishes a new version of the LOTL whose pointer to `TL-QEAA` names a certificate newly issued to the scheme operator of `TL-QEAA`, in place of the one in use, and with it a version of `TL-QEAA` that is signed with that certificate and in which the service of `QP-N` is a granted qualified service for the issuance of QEAAs. The LOTL is valid in every other respect, except that one bit of the `ds:SignatureValue` of its XAdES signature is flipped. Wait until the Relying Party has retrieved it, at most `T_refresh`.
4. Perform a presentation for `default_query_qeaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_qeaa` that differs from it only in that it is issued by `QP-N`.
5. The Test Trust Infrastructure publishes a new version of the LOTL whose pointer to `TL-QEAA` names a certificate newly issued to the scheme operator of `TL-QEAA`, in place of the one in use, and with it a version of `TL-QEAA` that is signed with that certificate and in which the service of `QP-N` is a granted qualified service for the issuance of QEAAs. The LOTL is valid in every other respect, except that the change of this version was made after it was signed: the XAdES signature is the one of the same version without that change, so the `ds:DigestValue` of its reference to the list does not match the content. Wait until the Relying Party has retrieved it, at most `T_refresh`.
6. Perform a presentation for `default_query_qeaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_qeaa` that differs from it only in that it is issued by `QP-N`.
7. The Test Trust Infrastructure publishes a new version of the LOTL whose pointer to `TL-QEAA` names a certificate newly issued to the scheme operator of `TL-QEAA`, in place of the one in use, and with it a version of `TL-QEAA` that is signed with that certificate and in which the service of `QP-N` is a granted qualified service for the issuance of QEAAs. The LOTL is valid in every other respect, except that it is signed by a certificate issued by `CA-X`, which is not the certificate the Relying Party is configured with for the LOTL. Wait until the Relying Party has retrieved it, at most `T_refresh`.
8. Perform a presentation for `default_query_qeaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_qeaa` that differs from it only in that it is issued by `QP-N`.
9. Perform a presentation for `default_query_qeaa` in which the Conformance Wallet presents `default_credential_qeaa` in a valid Authorization Response.

## Expected results

1. The Test Trust Infrastructure logs a retrieval of the new version of `LOTL` by the Relying Party.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
3. The Test Trust Infrastructure logs a retrieval of the new version of `LOTL` by the Relying Party.
4. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
5. The Test Trust Infrastructure logs a retrieval of the new version of `LOTL` by the Relying Party.
6. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
7. The Test Trust Infrastructure logs a retrieval of the new version of `LOTL` by the Relying Party.
8. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
9. As the Relying Party declares in RP.T.4: `Keep` accepts the presentation and releases exactly the requested attributes (the last valid versions of the LOTL and of `TL-QEAA` stay in use); `Discard` rejects it (no usable LOTL, and so no `TL-QEAA`).

## Comments

The version of `TL-QEAA` published with the LOTL is valid and signed with the certificate the new pointer names. A Relying Party therefore uses it exactly when it uses the new LOTL: with the version of the LOTL in use, that `TL-QEAA` is signed with a certificate no pointer names.

A forged list of trusted lists replaces the certificates of every list it points to, so every other check of the Relying Party on `TL-QEAA` depends on this one. In the third version the change made after signing is the pointer certificate.

The last step is `POLICY` (RP.T.4, catalogue section 8.3): the specifications require the seal or signature of a list to be verified before the list is used, and none requires a Relying Party to keep the last valid version, so discarding the list (fail-closed) conforms too.

Restore the previous version of the LOTL and of `TL-QEAA` after the test case.

The credential format does not affect this test case; use the credentials in a format the Relying Party requests.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
