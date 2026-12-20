# RP_AP_SM_Validity_021E_UF

## Objective

Verify that the Relying Party rejects a non-qualified EAA in SD-JWT VC format whose expiration time has passed by just more than the declared clock tolerance.

## References

- [RFC7519] section 4.1.4
- [RFC9901] section 7.1
- [SD-JWT VC draft-28] section 2.2.2.3
- [OpenID4VP] section 8.6
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-05

## Profile applicability

- Relying Party requests credentials in IETF SD-JWT VC format.
- Relying Party requests non-qualified EAAs.

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Technology

- Presentation of a credential in IETF SD-JWT VC format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_004a` passed in the same environment.

## Test Scenario

1. Perform a presentation for `default_query_eaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_eaa` that differs from it only in that the validity period of its Issuer-signed JWT has ended: `iat` and `nbf` lie one hour before `exp`, and its `exp` claim is the current time minus `T_skew` minus the boundary margin (the greater of `T_skew` and 60 seconds).

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

This test case applies `RP_WS_SM_Validity_021_UF` to a non-qualified EAA: the same stimulus and expected result, for `default_credential_eaa` issued by `EP-A`, which the Relying Party validates against the root of trust of that category. It is gated by the positive baseline of the category, `RP_WS_IA_MainInteraction_004a`.

`RP_WS_SM_Validity_001_UF` presents an `exp` one hour beyond the tolerance, which a Relying Party with a tolerance of many minutes rejects as well; `RP_WS_SM_Validity_002` an `exp` inside it. [RFC7519] section 4.1.4 allows "some small leeway, usually no more than a few minutes", and the Relying Party declares the leeway it applies.

The boundary margin is derived from the clock tolerance `T_skew` that the Relying Party declares (ICS RP.P.4): it is the greater of `T_skew` and 60 seconds, so the time value lies at twice the declared tolerance from the current time and at least one minute beyond the tolerance. That is far enough for a deterministic verdict: the clocks of the test environment and of the Relying Party are synchronised, a time in the past only moves further out while the step runs, and a time in the future comes closer only by the seconds between the moment the test environment builds the artifact and the moment the Relying Party evaluates it. It is close enough to show a tolerance more generous than the declared one: a Relying Party that tolerates twice the declared `T_skew` or more (one minute more, for a declared `T_skew` below one minute) accepts and fails, which the test cases with a value at `T_skew` plus one hour cannot show.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
