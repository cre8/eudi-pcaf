# RP_Inf_SM_TrustMechanisms_026_UF

## Objective

Verify that the Relying Party ignores a version of the list of trusted lists that rolls back to an older one.

## References

- [ETSI TS 119 612] Annex A
- [ARF] Annex 2, OIA_13, OIA_15b
- [ETSI TS 119 612] clause 5.3.2

## Profile applicability

- Relying Party requests QEAAs.

## EUDI-wallet relevancy

EUDI_specific | EUDI_required

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_Inf_SM_TrustMechanisms_023` passed in the same environment.

## Test Scenario

1. The Test Trust Infrastructure publishes a new version of the LOTL whose pointer to `TL-QEAA` names a certificate newly issued to the scheme operator of `TL-QEAA`, in place of the one in use, and with it a version of `TL-QEAA` that is signed with that certificate and has the same entries. Wait until the Relying Party has retrieved it, at most `T_refresh`.
2. Perform a presentation for `default_query_qeaa` in which the Conformance Wallet presents `default_credential_qeaa` in a valid Authorization Response.
3. The Test Trust Infrastructure publishes a new version of the LOTL whose pointer to `TL-QEAA` names a certificate newly issued to the scheme operator of `TL-QEAA`, in place of the one in use, and with it a version of `TL-QEAA` that is signed with that certificate and in which the service of `QP-N` is a granted qualified service for the issuance of QEAAs. The LOTL is valid in every other respect, except that its `TSLSequenceNumber` is one lower than that of the version the Relying Party retrieved before, and its `ListIssueDateTime` one day earlier. Wait until the Relying Party has retrieved it, at most `T_refresh`.
4. Perform a presentation for `default_query_qeaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_qeaa` that differs from it only in that it is issued by `QP-N`.

## Expected results

1. The Test Trust Infrastructure logs a retrieval of the new version of `LOTL` by the Relying Party.
2. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in `default_query_qeaa`, with the values of `default_credential_qeaa`.
3. The Test Trust Infrastructure logs a retrieval of the new version of `LOTL` by the Relying Party.
4. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

The version of `TL-QEAA` published with the LOTL is valid and signed with the certificate the new pointer names. A Relying Party therefore uses it exactly when it uses the new LOTL: with the version of the LOTL in use, that `TL-QEAA` is signed with a certificate no pointer names.

Step 2 makes a Relying Party that retrieves lists only when it needs them load the versions of step 1, so the version of step 3 rolls back from the one in use.

Restore the previous version of the LOTL and of `TL-QEAA` after the test case.

The credential format does not affect this test case; use the credentials in a format the Relying Party requests.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
