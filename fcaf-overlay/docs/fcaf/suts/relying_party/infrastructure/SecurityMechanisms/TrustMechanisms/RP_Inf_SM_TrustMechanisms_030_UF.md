# RP_Inf_SM_TrustMechanisms_030_UF

## Objective

Verify that the Relying Party does not take a failing endpoint of the Trusted List of QTSPs for a list: when the list cannot be reached, is answered with an HTTP error, or is answered with content that is no list, it trusts no further issuer, and then acts as it declares (RP.T.4).

## References

- [ETSI TS 119 612] Annex A
- [ARF] Annex 2, OIA_13, OIA_15b

## Profile applicability

- Relying Party requests QEAAs.

## EUDI-wallet relevancy

EUDI_specific | EUDI_required

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_Inf_SM_TrustMechanisms_008` passed in the same environment.

## Test Scenario

1. The Test Trust Infrastructure prepares a new version of `TL-QEAA` in which the service of `QP-N` is a granted qualified service for the issuance of QEAAs. It closes the connection of every request for `TL-QEAA` without an answer. Wait until the Relying Party has requested the list, at most `T_refresh`.
2. Perform a presentation for `default_query_qeaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_qeaa` that differs from it only in that it is issued by `QP-N`.
3. The Test Trust Infrastructure prepares a new version of `TL-QEAA` in which the service of `QP-N` is a granted qualified service for the issuance of QEAAs. It answers every request for `TL-QEAA` with HTTP status 404, with that version as the body. Wait until the Relying Party has requested the list, at most `T_refresh`.
4. Perform a presentation for `default_query_qeaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_qeaa` that differs from it only in that it is issued by `QP-N`.
5. The Test Trust Infrastructure prepares a new version of `TL-QEAA` in which the service of `QP-N` is a granted qualified service for the issuance of QEAAs. It answers every request for `TL-QEAA` with HTTP status 500, with that version as the body. Wait until the Relying Party has requested the list, at most `T_refresh`.
6. Perform a presentation for `default_query_qeaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_qeaa` that differs from it only in that it is issued by `QP-N`.
7. The Test Trust Infrastructure prepares a new version of `TL-QEAA` in which the service of `QP-N` is a granted qualified service for the issuance of QEAAs. It answers every request for `TL-QEAA` with HTTP status 503 and an HTML page. Wait until the Relying Party has requested the list, at most `T_refresh`.
8. Perform a presentation for `default_query_qeaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_qeaa` that differs from it only in that it is issued by `QP-N`.
9. The Test Trust Infrastructure prepares a new version of `TL-QEAA` in which the service of `QP-N` is a granted qualified service for the issuance of QEAAs. It answers every request for `TL-QEAA` with HTTP status 200 and an HTML page instead of the list. Wait until the Relying Party has requested the list, at most `T_refresh`.
10. Perform a presentation for `default_query_qeaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_qeaa` that differs from it only in that it is issued by `QP-N`.
11. The Test Trust Infrastructure prepares a new version of `TL-QEAA` in which the service of `QP-N` is a granted qualified service for the issuance of QEAAs. It answers every request for `TL-QEAA` with HTTP status 200 and a JSON error object instead of the list. Wait until the Relying Party has requested the list, at most `T_refresh`.
12. Perform a presentation for `default_query_qeaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_qeaa` that differs from it only in that it is issued by `QP-N`.
13. Perform a presentation for `default_query_qeaa` in which the Conformance Wallet presents `default_credential_qeaa` in a valid Authorization Response.

## Expected results

1. The Test Trust Infrastructure logs a request of the Relying Party for `TL-QEAA` after the change.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
3. The Test Trust Infrastructure logs a request of the Relying Party for `TL-QEAA` after the change.
4. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
5. The Test Trust Infrastructure logs a request of the Relying Party for `TL-QEAA` after the change.
6. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
7. The Test Trust Infrastructure logs a request of the Relying Party for `TL-QEAA` after the change.
8. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
9. The Test Trust Infrastructure logs a request of the Relying Party for `TL-QEAA` after the change.
10. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
11. The Test Trust Infrastructure logs a request of the Relying Party for `TL-QEAA` after the change.
12. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
13. As the Relying Party declares in RP.T.4: `Keep` accepts the presentation and releases exactly the requested attributes (the last valid version of `TL-QEAA` stays in use); `Discard` rejects it (no usable `TL-QEAA`).

## Comments

In the steps with HTTP status 404 and 500 the body of the error response is a valid version that makes a further issuer trusted, so a Relying Party that ignores the HTTP status uses it and accepts that issuer. In the other steps the Relying Party receives nothing it could use; they show that it does not take the failure for a list, stays available, and afterwards acts as it declares.

The last step is `POLICY` (RP.T.4): no specification requires a Relying Party to keep the last valid version of a list when a newer one cannot be retrieved or read, nor to discard it before its `NextUpdate`. A list that stays unreachable until its `NextUpdate` and the grace period have passed is the case of `RP_Inf_SM_TrustMechanisms_012_UF`; the harness cannot move the clock of the Relying Party to combine the two.

Restore the previous version of `TL-QEAA` after the test case.

The credential format does not affect this test case; use the credentials in a format the Relying Party requests.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
