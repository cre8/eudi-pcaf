# RP_Inf_SM_TrustMechanisms_028_UF

## Objective

Record whether the Relying Party uses a version of the Trusted List of QTSPs whose issue date lies in the future, or whose `NextUpdate` is empty.

## References

- [ETSI TS 119 612] Annex A
- [ARF] Annex 2, OIA_13, OIA_15b
- [ETSI TS 119 612] clause 5.3.14, 5.3.15

## Profile applicability

- Relying Party requests QEAAs.

## EUDI-wallet relevancy

EUDI_specific | EUDI_required

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_Inf_SM_TrustMechanisms_008` passed in the same environment.

## Test Scenario

1. The Test Trust Infrastructure publishes a new version of `TL-QEAA` in which the service of `QP-N` is a granted qualified service for the issuance of QEAAs. It is valid in every other respect, except that its `ListIssueDateTime` lies one day in the future, and its `NextUpdate` one month after that. Wait until the Relying Party has retrieved it, at most `T_refresh`.
2. Perform a presentation for `default_query_qeaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_qeaa` that differs from it only in that it is issued by `QP-N`.
3. The Test Trust Infrastructure publishes a new version of `TL-QEAA` in which the service of `QP-N` is a granted qualified service for the issuance of QEAAs. It is valid in every other respect, except that its `NextUpdate` element is empty, which marks a closed list ([ETSI TS 119 612] clause 5.3.15). Wait until the Relying Party has retrieved it, at most `T_refresh`.
4. Perform a presentation for `default_query_qeaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_qeaa` that differs from it only in that it is issued by `QP-N`.

## Expected results

1. The Test Trust Infrastructure logs a retrieval of the new version of `TL-QEAA` by the Relying Party.
2. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.
3. The Test Trust Infrastructure logs a retrieval of the new version of `TL-QEAA` by the Relying Party.
4. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.

## Comments

Informational (catalogue section 8.8). [ETSI TS 119 612] clause 5.3.14 requires nothing of a Relying Party that reads an issue date later than its own time. Clause 5.3.15 lets `NextUpdate` "be null to indicate a closed TL", which a scheme publishes as its final version "with all services' status shown as expired"; the version of this test case is closed and still lists a granted service, a combination the clause does not provide for.

When the Relying Party uses the first version, `QP-N` is trusted before the second is published; the second step pair then records whether the Relying Party loads a closed list at all.

Restore the previous version of `TL-QEAA` after the test case.

The credential format does not affect this test case; use the credentials in a format the Relying Party requests.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
