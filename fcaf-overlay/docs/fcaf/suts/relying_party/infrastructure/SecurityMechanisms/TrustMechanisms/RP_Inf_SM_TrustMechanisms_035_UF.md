# RP_Inf_SM_TrustMechanisms_035_UF

## Objective

Verify that the Relying Party stops accepting PuB-EAAs from a PuB-EAA Provider once the PuB-EAA Provider list lists its services with the status withdrawn.

## References

- [ETSI TS 119 602]
- [ARF] Annex 2, OIA_14, OIA_15a, PuBPNot_06
- [ETSI TS 119 602] Annex H

## Profile applicability

- Relying Party requests PuB-EAAs.

## EUDI-wallet relevancy

EUDI_specific | EUDI_required

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_Inf_SM_TrustMechanisms_013` passed in the same environment.

## Test Scenario

1. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents `default_credential_pubeaa` in a valid Authorization Response.
2. The Test Trust Infrastructure publishes a new version of `TL-PUB` in which the PubEAA/Issuance and PubEAA/Revocation services of `PB-A` carry the service status `http://uri.etsi.org/19602/PubEAAProvidersList/SvcStatus/withdrawn`. Wait until the Relying Party has retrieved it, at most `T_refresh`.
3. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents `default_credential_pubeaa` in a valid Authorization Response.

## Expected results

1. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in `default_query_pubeaa`, with the values of `default_credential_pubeaa`.
2. The Test Trust Infrastructure logs a retrieval of the new version of `TL-PUB` by the Relying Party.
3. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

[ETSI TS 119 602] Annex H defines the status: it indicates "that the listed entity may not issue electronic attestation of attributes through the listed service anymore". Unlike a PID Providers list (Annex D), a Pub-EAA Providers list carries a service status, so the entry stays and its status changes.

Restore the previous version of `TL-PUB` after the test case.

The credential format does not affect this test case; use the credentials in a format the Relying Party requests.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
