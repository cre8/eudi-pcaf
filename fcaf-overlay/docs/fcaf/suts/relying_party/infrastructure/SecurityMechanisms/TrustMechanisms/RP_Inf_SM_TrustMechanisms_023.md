# RP_Inf_SM_TrustMechanisms_023

## Objective

Verify that the Relying Party loads a new version of the list of trusted lists, validates it with the certificate it is configured with, and follows its pointer: it validates the Trusted List of QTSPs with the certificate the new pointer names.

## References

- [ETSI TS 119 612] Annex A
- [ARF] Annex 2, OIA_13, OIA_15b
- [ETSI TS 119 612] clause 5.3.13

## Profile applicability

- Relying Party requests QEAAs.

## EUDI-wallet relevancy

EUDI_specific | EUDI_required

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_002a` or `RP_WS_IA_MainInteraction_002b` passed in the same environment for the presentation flow of this test case.

## Test Scenario

1. The Test Trust Infrastructure publishes a new version of the LOTL whose pointer to `TL-QEAA` names a certificate newly issued to the scheme operator of `TL-QEAA`, in place of the one in use, and with it a version of `TL-QEAA` that is signed with that certificate and in which the service of `QP-N` is a granted qualified service for the issuance of QEAAs. Wait until the Relying Party has retrieved it, at most `T_refresh`.
2. Perform a presentation for `default_query_qeaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_qeaa` that differs from it only in that it is issued by `QP-N`.

## Expected results

1. The Test Trust Infrastructure logs a retrieval of the new version of `LOTL` by the Relying Party.
2. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in `default_query_qeaa`, with the values of `default_credential_qeaa` issued by `QP-N`.

## Comments

The version of `TL-QEAA` published with the LOTL is valid and signed with the certificate the new pointer names. A Relying Party therefore uses it exactly when it uses the new LOTL: with the version of the LOTL in use, that `TL-QEAA` is signed with a certificate no pointer names.

This test case is the positive control for the unhappy-flow test cases that publish a version of the same list. When it fails, those test cases cannot produce a meaningful verdict in the same environment.

Restore the previous version of the LOTL and of `TL-QEAA` after the test case.

The credential format does not affect this test case; use the credentials in a format the Relying Party requests.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
