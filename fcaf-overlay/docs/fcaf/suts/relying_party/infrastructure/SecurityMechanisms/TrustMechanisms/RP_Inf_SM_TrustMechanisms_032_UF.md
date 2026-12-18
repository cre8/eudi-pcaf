# RP_Inf_SM_TrustMechanisms_032_UF

## Objective

Record whether the Relying Party accepts a QEAA whose issuer has a granted qualified service whose status starts in the future.

## References

- [ETSI TS 119 612] Annex A
- [ARF] Annex 2, OIA_13, OIA_15b
- [ETSI TS 119 612] clause 5.5.5

## Profile applicability

- Relying Party requests QEAAs.

## EUDI-wallet relevancy

EUDI_specific | EUDI_required

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_Inf_SM_TrustMechanisms_008` passed in the same environment.

## Test Scenario

1. The Test Trust Infrastructure publishes a new version of `TL-QEAA` in which the service of `QP-N` is a granted qualified service for the issuance of QEAAs whose `StatusStartingTime` lies one day in the future. Wait until the Relying Party has retrieved it, at most `T_refresh`.
2. Perform a presentation for `default_query_qeaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_qeaa` that differs from it only in that it is issued by `QP-N`.

## Expected results

1. The Test Trust Infrastructure logs a retrieval of the new version of `TL-QEAA` by the Relying Party.
2. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.

## Comments

Informational (catalogue section 8.8). [ETSI TS 119 612] clause 5.5.5 defines the field as the time "on which the current approval status became effective" and obliges the scheme operator to keep it consistent with the issue of the list; it does not say what a Relying Party does with a status that is not yet effective. The QEAA is issued now, before that time.

Restore the previous version of `TL-QEAA` after the test case.

The credential format does not affect this test case; use the credentials in a format the Relying Party requests.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
