# RP_Inf_SM_TrustMechanisms_027_UF

## Objective

Record whether the Relying Party uses a version of the PID Provider list whose issue date lies in the future, or whose `NextUpdate` is `null`.

## References

- [ETSI TS 119 602]
- [ARF] Annex 2, OIA_15a, OIA_15b
- [ETSI TS 119 602] clause 6.3.14, 6.3.15

## Profile applicability

None

## EUDI-wallet relevancy

EUDI_specific | EUDI_required

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_Inf_SM_TrustMechanisms_001` passed in the same environment.

## Test Scenario

1. The Test Trust Infrastructure publishes a new version of `TL-PID` that adds an entry for `PP-C` with a granted PID/Issuance and PID/Revocation service. It is valid in every other respect, except that its `ListIssueDateTime` lies one day in the future, and its `NextUpdate` one month after that. Wait until the Relying Party has retrieved it, at most `T_refresh`.
2. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that it is issued by `PP-C`.
3. The Test Trust Infrastructure publishes a new version of `TL-PID` that adds an entry for `PP-C` with a granted PID/Issuance and PID/Revocation service. It is valid in every other respect, except that its `NextUpdate` is `null`, which marks a closed list ([ETSI TS 119 602] clause 6.3.15). Wait until the Relying Party has retrieved it, at most `T_refresh`.
4. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that it is issued by `PP-C`.

## Expected results

1. The Test Trust Infrastructure logs a retrieval of the new version of `TL-PID` by the Relying Party.
2. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.
3. The Test Trust Infrastructure logs a retrieval of the new version of `TL-PID` by the Relying Party.
4. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.

## Comments

Informational (catalogue section 8.8). [ETSI TS 119 602] clause 6.3.14 defines `ListIssueDateTime` as the time at which the list was issued and requires nothing of a Relying Party that reads a later one. Clause 6.3.15 lets `NextUpdate` "be null to indicate a closed LoTE" and does not say whether a closed list is still to be used; the profile of a PID Providers list (Annex D) gives the field a date-time.

When the Relying Party uses the first version, `PP-C` is trusted before the second is published; the second step pair then records whether the Relying Party loads a closed list at all.

Restore the previous version of `TL-PID` after the test case.

The credential format does not affect this test case; use the credentials in a format the Relying Party requests.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
