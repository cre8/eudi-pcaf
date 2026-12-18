# RP_Inf_SM_TrustMechanisms_016

## Objective

Verify that the Relying Party keeps using a PuB-EAA Provider list whose `NextUpdate` has passed during the grace period, and signals that it is stale.

## References

- [ETSI TS 119 602]
- [ARF] Annex 2, OIA_14, OIA_15a, PuBPNot_06
- [ETSI TS 119 602] clause 6.3.15

## Profile applicability

- Relying Party requests PuB-EAAs.
- Relying Party keeps using a trust list for a grace period greater than zero after its `NextUpdate`.

## EUDI-wallet relevancy

EUDI_specific | EUDI_optional

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_003a` or `RP_WS_IA_MainInteraction_003b` passed in the same environment for the presentation flow of this test case.

## Test Scenario

1. The Test Trust Infrastructure publishes a new version of `TL-PUB` that adds an entry for `CA-X` with a PubEAA/Issuance and a PubEAA/Revocation service. It is valid in every other respect, except that its `NextUpdate` lies half of the grace period `G` in the past, and its `ListIssueDateTime` one month before that. Wait until the Relying Party has retrieved it, at most `T_refresh`.
2. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pubeaa` that differs from it only in that it is issued by `CA-X`.

## Expected results

1. The Test Trust Infrastructure logs a retrieval of the new version of `TL-PUB` by the Relying Party.
2. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in `default_query_pubeaa`, with the values of `default_credential_pubeaa` issued by `CA-X`. Its verification result signals that `TL-PUB` is stale (`trust-list-stale`).

## Comments

The harness cannot move the clock of the Relying Party, so it publishes a version whose `NextUpdate` has already passed: the state a list reaches when no newer version appears.

[ETSI TS 119 602] clause 6.3.15 says: "LoTE with a Next update occurring in the past shall be discarded as expired as a measure to reduce the risk of a substitution by an attacker with an old LoTE." The grace period `G` is a tolerance on that rule which the Relying Party declares (ICS RP.T.2, RP.T.3; catalogue decision 4), and no specification provides for it: a Relying Party that discards a list at its `NextUpdate` follows the clause, declares RP.T.3 No, and this test case does not apply to it. For a Relying Party that declares a grace period, the test case holds it to its declaration: within `G` it uses the list and signals that the list is stale.

Restore the previous version of `TL-PUB` after the test case.

The credential format does not affect this test case; use the credentials in a format the Relying Party requests.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
