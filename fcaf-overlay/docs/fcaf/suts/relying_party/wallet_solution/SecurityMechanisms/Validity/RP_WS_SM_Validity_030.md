# RP_WS_SM_Validity_030

## Objective

Verify that the Relying Party accepts a credential in mdoc format whose validity period starts in the future by less than the declared clock tolerance.

## References

- [ISO/IEC 18013-5] section 9.1.2.4, 9.3.1 (not verified)
- [OpenID4VP] section 8.6
- [HAIP] section 5.3.1
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-04

## Profile applicability

- Relying Party requests credentials in ISO/IEC 18013-5 mdoc format.
- Relying Party applies a clock tolerance greater than zero.
- Relying Party applies its clock tolerance also to time values that are not claims of a JWT.

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Technology

- Presentation of a credential in ISO/IEC 18013-5 mdoc format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001b` passed in the same environment.

## Test Scenario

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the `validFrom` value in the `validityInfo` of its MSO is set to the current time plus half of `T_skew`.

## Expected results

1. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in `default_query_pid`, with the values of `default_credential_pid`.

## Comments

The `signed` value of the MSO stays two days in the past, before `validFrom`.

[ISO/IEC 18013-5] section 9.3.1 names no tolerance, and the leeway of [RFC7519] is that of the time claims of a JWT. The test case therefore applies to a Relying Party that declares that it applies its clock tolerance to the validity period of an MSO as well (ICS RP.P.21); one that compares `validFrom` and `validUntil` with the current time as they are follows the standard, declares No, and rejects this credential.

The time value lies half of the declared `T_skew` inside the clock tolerance, so neither the difference of the two clocks nor the seconds until the Relying Party evaluates the artifact move it outside. No specification requires a tolerance ([RFC7519] section 4.1.4: "Implementers MAY provide for some small leeway, usually no more than a few minutes, to account for clock skew"); the Relying Party declares the one it applies (ICS RP.P.4, RP.P.5), and this test case holds it to that declaration.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
