# RP_Inf_SM_TrustMechanisms_017_UF

## Objective

Verify that the Relying Party no longer uses a PuB-EAA Provider list whose `NextUpdate` has passed by more than the grace period.

## References

- [ETSI TS 119 602]
- [ARF] Annex 2, OIA_14, OIA_15a, PuBPNot_06
- [ETSI TS 119 602] clause 6.3.15

## Profile applicability

- Relying Party requests PuB-EAAs.

## EUDI-wallet relevancy

EUDI_specific | EUDI_required

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_Inf_SM_TrustMechanisms_013` passed in the same environment.

## Test Scenario

1. The Test Trust Infrastructure publishes a new version of `TL-PUB` that adds an entry for `CA-X` with a PubEAA/Issuance and a PubEAA/Revocation service. It is valid in every other respect, except that its `NextUpdate` lies the grace period `G` plus one hour in the past, and its `ListIssueDateTime` one month before that. Wait until the Relying Party has retrieved it, at most `T_refresh`.
2. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pubeaa` that differs from it only in that it is issued by `CA-X`.

## Expected results

1. The Test Trust Infrastructure logs a retrieval of the new version of `TL-PUB` by the Relying Party.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

The harness cannot move the clock of the Relying Party, so it publishes a version whose `NextUpdate` lies more than the grace period in the past: the state a list reaches when no newer version appears.

[ETSI TS 119 602] clause 6.3.15: "LoTE with a Next update occurring in the past shall be discarded as expired as a measure to reduce the risk of a substitution by an attacker with an old LoTE." The grace period `G` is the tolerance the Relying Party declares for it (ICS RP.T.2).

Restore the previous version of `TL-PUB` after the test case.

The credential format does not affect this test case; use the credentials in a format the Relying Party requests.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
