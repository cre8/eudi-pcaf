# RP_WS_SM_Validity_024_UF

## Objective

Verify that the Relying Party rejects a credential in SD-JWT VC format whose `exp` or `nbf` claim is a string instead of a NumericDate.

## References

- [RFC7519] section 2, 4.1.4, 4.1.5
- [RFC9901] section 7.1
- [SD-JWT VC draft-28] section 2.2.2.3
- [OpenID4VP] section 8.6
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

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the `exp` claim of its Issuer-signed JWT is a JSON string that holds the digits of the valid value instead of a JSON number, for example `"1893456000"`.
2. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the `nbf` claim of its Issuer-signed JWT is a JSON string that holds the digits of the valid value instead of a JSON number.

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

[RFC7519] section 4.1.4 and 4.1.5 say of `exp` and of `nbf`: "Its value MUST be a number containing a NumericDate value", and their processing requires that the current time "MUST be before the expiration date/time listed in the `exp` claim" and "MUST be after or equal to the not-before date/time listed in the `nbf` claim". [RFC9901] section 7.1 step 6 has the Verifier "Check that the SD-JWT is valid using claims such as nbf, exp, and aud in the processed payload, if present", and "If any step fails, the SD-JWT is not valid, and processing MUST be aborted". This test case reads the two together as `RP_WS_SM_SessionBinding_013_UF` reads them for the KB-JWT: a claim that is present and is no NumericDate lists no time the check can use, so the check fails.

The string holds the digits of the valid value, so a Relying Party that converts it accepts the presentation, and one that skips a claim of another type treats the credential as one without that claim: with `exp`, as a credential that never expires.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
