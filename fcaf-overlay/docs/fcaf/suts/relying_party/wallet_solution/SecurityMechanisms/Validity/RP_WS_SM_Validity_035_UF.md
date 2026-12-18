# RP_WS_SM_Validity_035_UF

## Objective

Verify that the Relying Party rejects a credential in mdoc format whose validity period ends before it starts.

## References

- [ISO/IEC 18013-5] section 9.1.2.4, 9.3.1 (not verified)
- [OpenID4VP] section 8.6
- [HAIP] section 5.3.1
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-04

## Profile applicability

- Relying Party requests credentials in ISO/IEC 18013-5 mdoc format.

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Technology

- Presentation of a credential in ISO/IEC 18013-5 mdoc format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001b` passed in the same environment.

## Test Scenario

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the `validUntil` value in the `validityInfo` of its MSO lies one day before its `validFrom` value: the validity period is empty, and `validUntil` lies in the past.

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

The validity period is empty: no time is both at or after `validFrom` and at or before `validUntil`. Here `validUntil` lies three days in the past, so the rule of `RP_WS_SM_Validity_010_UF` applies, and a Relying Party that passes that test case rejects this credential without comparing the two values; this test case adds that `validUntil` precedes `validFrom` and `signed`. An answer with HTTP status 5xx, for example from a negative duration, fails the test case.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
