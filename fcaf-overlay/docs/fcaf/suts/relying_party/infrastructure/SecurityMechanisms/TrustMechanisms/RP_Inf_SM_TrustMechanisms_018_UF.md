# RP_Inf_SM_TrustMechanisms_018_UF

## Objective

Verify that the Relying Party ignores a version of the PuB-EAA Provider list that rolls back to an older one.

## References

- [ETSI TS 119 602]
- [ARF] Annex 2, OIA_14, OIA_15a, PuBPNot_06
- [ETSI TS 119 602] clause 6.3.2

## Profile applicability

- Relying Party requests PuB-EAAs.

## EUDI-wallet relevancy

EUDI_specific | EUDI_required

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_Inf_SM_TrustMechanisms_013` passed in the same environment.

## Test Scenario

1. The Test Trust Infrastructure publishes a new version of `TL-PUB` with the same entries. Wait until the Relying Party has retrieved it, at most `T_refresh`.
2. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents `default_credential_pubeaa` in a valid Authorization Response.
3. The Test Trust Infrastructure publishes a new version of `TL-PUB` that adds an entry for `CA-X` with a PubEAA/Issuance and a PubEAA/Revocation service. It is valid in every other respect, except that its `LoTESequenceNumber` is one lower than that of the version the Relying Party retrieved before, and its `ListIssueDateTime` one day earlier. Wait until the Relying Party has retrieved it, at most `T_refresh`.
4. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pubeaa` that differs from it only in that it is issued by `CA-X`.

## Expected results

1. The Test Trust Infrastructure logs a retrieval of the new version of `TL-PUB` by the Relying Party.
2. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in `default_query_pubeaa`, with the values of `default_credential_pubeaa`.
3. The Test Trust Infrastructure logs a retrieval of the new version of `TL-PUB` by the Relying Party.
4. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

Step 2 makes a Relying Party that retrieves lists only when it needs them load the version of step 1, so the version of step 3 rolls back from the one in use.

The rolled back version would make `CA-X` a PuB-EAA Provider, so a Relying Party that used it would accept its PuB-EAA.

Restore the previous version of `TL-PUB` after the test case.

The credential format does not affect this test case; use the credentials in a format the Relying Party requests.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
