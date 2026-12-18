# RP_Inf_SM_TrustMechanisms_020

## Objective

Verify that the Relying Party keeps using a Trusted List of QTSPs whose `NextUpdate` has passed during the grace period, and signals that it is stale.

## References

- [ETSI TS 119 612] Annex A
- [ARF] Annex 2, OIA_13, OIA_15b
- [ETSI TS 119 612] clause 5.3.15

## Profile applicability

- Relying Party requests QEAAs.
- Relying Party keeps using a trust list for a grace period greater than zero after its `NextUpdate`.

## EUDI-wallet relevancy

EUDI_specific | EUDI_optional

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_002a` or `RP_WS_IA_MainInteraction_002b` passed in the same environment for the presentation flow of this test case.

## Test Scenario

1. The Test Trust Infrastructure publishes a new version of `TL-QEAA` in which the service of `QP-N` is a granted qualified service for the issuance of QEAAs. It is valid in every other respect, except that its `NextUpdate` lies half of the grace period `G` in the past, and its `ListIssueDateTime` one month before that. Wait until the Relying Party has retrieved it, at most `T_refresh`.
2. Perform a presentation for `default_query_qeaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_qeaa` that differs from it only in that it is issued by `QP-N`.

## Expected results

1. The Test Trust Infrastructure logs a retrieval of the new version of `TL-QEAA` by the Relying Party.
2. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in `default_query_qeaa`, with the values of `default_credential_qeaa` issued by `QP-N`. Its verification result signals that `TL-QEAA` is stale (`trust-list-stale`).

## Comments

The harness cannot move the clock of the Relying Party, so it publishes a version whose `NextUpdate` has already passed: the state a list reaches when no newer version appears.

[ETSI TS 119 612] clause 5.3.15 says: "TL with a Next update occurring in the past shall be discarded as expired as a measure to reduce the risk of a substitution by an attacker with an old TL." The grace period `G` is a tolerance on that rule which the Relying Party declares (ICS RP.T.2, RP.T.3; catalogue decision 4), and no specification provides for it: a Relying Party that discards a list at its `NextUpdate` follows the clause, declares RP.T.3 No, and this test case does not apply to it. For a Relying Party that declares a grace period, the test case holds it to its declaration: within `G` it uses the list and signals that the list is stale.

Restore the previous version of `TL-QEAA` after the test case.

The credential format does not affect this test case; use the credentials in a format the Relying Party requests.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
