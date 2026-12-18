# RP_WS_SM_SessionBinding_019_UF

## Objective

Verify that the Relying Party rejects a presentation in SD-JWT VC format whose KB-JWT carries an `exp` claim that has passed, or an `nbf` claim that has not come, by just more than the declared clock tolerance.

## References

- [RFC7519] section 4.1.4, 4.1.5
- [RFC9901] section 7.3
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-05

## Profile applicability

- Relying Party requests credentials in IETF SD-JWT VC format.

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Technology

- Presentation of a credential in IETF SD-JWT VC format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001a` passed in the same environment.

## Test Scenario

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that its KB-JWT additionally carries an `exp` claim set to the current time minus `T_skew` minus the boundary margin (the greater of `T_skew` and 60 seconds), while its `iat` claim stays the current time.
2. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that its KB-JWT additionally carries an `nbf` claim set to the current time plus `T_skew` plus the boundary margin (the greater of `T_skew` and 60 seconds), while its `iat` claim stays the current time.

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

[RFC9901] section 7.3 step 5h: "Check that the Key Binding JWT is a valid JWT in all other respects, per [RFC7519] and [RFC8725]", and "If any step fails, the presentation is not valid and processing MUST be aborted." [RFC7519] section 4.1.4: the `exp` claim "identifies the expiration time on or after which the JWT MUST NOT be accepted for processing"; section 4.1.5: the `nbf` claim "identifies the time before which the JWT MUST NOT be accepted for processing". [RFC9901] section 4.3 requires neither claim in a KB-JWT and forbids neither.

In both steps the `iat` of the KB-JWT is the time of the presentation, as in a valid one, so the KB-JWT is inside the freshness window whatever `T_kb` the Relying Party declares and the added claim is the only reason to refuse it. In step 1 the `exp` therefore lies before the `iat`: a KB-JWT whose `iat` lay before that `exp` would be `T_skew` plus the boundary margin old, which a Relying Party with a short `T_kb` refuses for its age without reading `exp`.

The boundary margin is derived from the clock tolerance `T_skew` that the Relying Party declares (ICS RP.P.4): it is the greater of `T_skew` and 60 seconds, so the time value lies at twice the declared tolerance from the current time and at least one minute beyond the tolerance. That is far enough for a deterministic verdict: the clocks of the test environment and of the Relying Party are synchronised, a time in the past only moves further out while the step runs, and a time in the future comes closer only by the seconds between the moment the test environment builds the artifact and the moment the Relying Party evaluates it. It is close enough to show a tolerance more generous than the declared one: a Relying Party that tolerates twice the declared `T_skew` or more (one minute more, for a declared `T_skew` below one minute) accepts and fails, which the test cases with a value at `T_skew` plus one hour cannot show.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
