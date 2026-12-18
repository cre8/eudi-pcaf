# RP_WS_SM_Validity_036b

## Objective

Verify that the Relying Party accepts a PID in mdoc format whose administrative expiry date lies in the future, and releases the date when it requests it.

## References

- [PID rulebook]
- [ARF] section 5
- [ISO/IEC 18013-5] section 9.1.2.4, 9.3.1 (not verified)
- [OpenID4VP] section 8.6
- [HAIP] section 5.3.1
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-04

## Profile applicability

- Relying Party requests credentials in ISO/IEC 18013-5 mdoc format.

## EUDI-wallet relevancy

EUDI_specific | EUDI_optional

## Technology

- Presentation of a credential in ISO/IEC 18013-5 mdoc format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001b` passed in the same environment.
4. The Relying Party is configured to request, with `default_query_pid` in mdoc format, also the administrative expiry date of the PID, `expiry_date`.

## Test Scenario

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents `default_credential_pid`, whose element `expiry_date` is the `full-date` `2031-08-31` (a date in the future), in a valid Authorization Response.

## Expected results

1. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in `default_query_pid`, with the values of `default_credential_pid`. The released attributes include `expiry_date` with the value `2031-08-31`.

## Comments

This test case is the positive control of `RP_WS_SM_Validity_020b` and `RP_WS_SM_Validity_037b_UF`, which present for the same query: a Relying Party that cannot process a PID with `expiry_date`, or the query that requests it, rejects every one of them.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
