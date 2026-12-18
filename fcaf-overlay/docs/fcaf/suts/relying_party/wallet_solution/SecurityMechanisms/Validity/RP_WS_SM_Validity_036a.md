# RP_WS_SM_Validity_036a

## Objective

Verify that the Relying Party accepts a PID in SD-JWT VC format whose administrative expiry date lies in the future, and releases the date when it requests it.

## References

- [PID rulebook]
- [ARF] section 5
- [RFC9901] section 7.1
- [SD-JWT VC draft-28] section 2.2.2.3
- [OpenID4VP] section 8.6
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-05

## Profile applicability

- Relying Party requests credentials in IETF SD-JWT VC format.

## EUDI-wallet relevancy

EUDI_specific | EUDI_optional

## Technology

- Presentation of a credential in IETF SD-JWT VC format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001a` passed in the same environment.
4. The Relying Party is configured to request, with `default_query_pid` in SD-JWT VC format, also the administrative expiry date of the PID, `date_of_expiry`.

## Test Scenario

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that it also carries the claim `date_of_expiry` with the value `2031-08-31`, a date in the future.

## Expected results

1. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in `default_query_pid`, with the values of `default_credential_pid`. The released attributes include `date_of_expiry` with the value `2031-08-31`.

## Comments

This test case is the positive control of `RP_WS_SM_Validity_020a` and `RP_WS_SM_Validity_037a_UF`, which present for the same query: a Relying Party that cannot process a PID with `date_of_expiry`, or the query that requests it, rejects every one of them.

`default_credential_pid` in SD-JWT VC format carries no administrative expiry date, so the presented credential is a variant that does.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
