# RP_Inf_SM_TrustMechanisms_033_UF

## Objective

Verify that the Relying Party stops accepting QEAAs from a QTSP once a new version of the Trusted List lists its qualified service as withdrawn.

## References

- [ETSI TS 119 612] Annex A
- [ARF] Annex 2, OIA_13, OIA_15b
- [ETSI TS 119 612] clause 5.5.4

## Profile applicability

- Relying Party requests QEAAs.

## EUDI-wallet relevancy

EUDI_specific | EUDI_required

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_Inf_SM_TrustMechanisms_008` passed in the same environment.

## Test Scenario

1. Perform a presentation for `default_query_qeaa` in which the Conformance Wallet presents `default_credential_qeaa` in a valid Authorization Response.
2. The Test Trust Infrastructure publishes a new version of `TL-QEAA` in which the qualified service of `QP-A` has the status withdrawn from the time of publication on, with its granted status in the service history. Wait until the Relying Party has retrieved it, at most `T_refresh`.
3. Perform a presentation for `default_query_qeaa` in which the Conformance Wallet presents `default_credential_qeaa` in a valid Authorization Response.

## Expected results

1. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in `default_query_qeaa`, with the values of `default_credential_qeaa`.
2. The Test Trust Infrastructure logs a retrieval of the new version of `TL-QEAA` by the Relying Party.
3. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

`RP_WS_SM_TrustMechanisms_011_UF` presents the QEAA of `QP-W`, whose service is withdrawn in every version of the list. This test case shows that the Relying Party follows the change: a QEAA of the kind it accepted in step 1 is rejected in step 3.

The QEAA of step 3 is newly issued, no earlier than the time from which the service is withdrawn, so a Relying Party that evaluates the status of the service at the time of issuance rejects it as well.

Restore the previous version of `TL-QEAA` after the test case.

The credential format does not affect this test case; use the credentials in a format the Relying Party requests.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
