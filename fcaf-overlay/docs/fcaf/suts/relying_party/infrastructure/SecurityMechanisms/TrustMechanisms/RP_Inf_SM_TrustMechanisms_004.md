# RP_Inf_SM_TrustMechanisms_004

## Objective

Verify that the Relying Party keeps using a PID Provider list whose `NextUpdate` has passed during the grace period, and signals that it is stale.

## References

- [ETSI TS 119 602]
- [ARF] Annex 2, OIA_15a, OIA_15b
- [ARF] Annex 2, OIA_15a

## Profile applicability

- Relying Party keeps using a trust list for a grace period greater than zero after its `NextUpdate`.

## EUDI-wallet relevancy

EUDI_specific | EUDI_required

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001a` or `RP_WS_IA_MainInteraction_001b` passed in the same environment for the presentation flow of this test case.

## Test Scenario

1. The Test Trust Infrastructure publishes a new version of `TL-PID` that adds an entry for `PP-C` with a granted PID/Issuance and PID/Revocation service. It is valid in every other respect, except that its `NextUpdate` lies half of the grace period `G` in the past, and its `ListIssueDateTime` one month before that. Wait until the Relying Party has retrieved it, at most `T_refresh`.
2. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that it is issued by `PP-C`.

## Expected results

1. The Test Trust Infrastructure logs a retrieval of the new version of `TL-PID` by the Relying Party.
2. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in `default_query_pid`, with the values of the presented credential. Its verification result signals that `TL-PID` is stale (`trust-list-stale`).

## Comments

The harness cannot move the clock of the Relying Party, so it publishes a version whose `NextUpdate` has already passed: the state a list reaches when no newer version appears.

[ETSI TS 119 602] clause 6.3.15 says: "LoTE with a Next update occurring in the past shall be discarded as expired as a measure to reduce the risk of a substitution by an attacker with an old LoTE." The grace period `G` is a tolerance on that rule which the Relying Party declares (ICS RP.T.2, RP.T.3; catalogue decision 4), and no specification provides for it: a Relying Party that discards a list at its `NextUpdate` follows the clause, declares RP.T.3 No, and this test case does not apply to it. For a Relying Party that declares a grace period, the test case holds it to its declaration: within `G` it uses the list and signals that the list is stale.

Restore the previous version of `TL-PID` after the test case.

The credential format does not affect this test case; use the credentials in a format the Relying Party requests.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
