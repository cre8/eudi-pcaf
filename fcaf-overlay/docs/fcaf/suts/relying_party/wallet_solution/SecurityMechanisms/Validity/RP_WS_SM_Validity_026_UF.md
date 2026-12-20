# RP_WS_SM_Validity_026_UF

## Objective

Record how the Relying Party handles a credential in SD-JWT VC format whose `iat` claim is a string instead of a NumericDate.

## References

- [RFC7519] section 2, 4.1.6
- [RFC9901] section 7.1
- [SD-JWT VC draft-28] section 2.2.2.3
- [OpenID4VP] section 8.6
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-05

## Profile applicability

- Relying Party requests credentials in IETF SD-JWT VC format.

## EUDI-wallet relevancy

EUDI_generic | EUDI_undefined

## Technology

- Presentation of a credential in IETF SD-JWT VC format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001a` passed in the same environment.

## Test Scenario

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the `iat` claim of its Issuer-signed JWT is a JSON string that holds the digits of the valid value instead of a JSON number.

## Expected results

1. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.

## Comments

Informational (catalogue section 8.7): [RFC7519] section 4.1.6 says of `iat` that "Its value MUST be a number containing a NumericDate value" and attaches no processing rule to the claim, unlike `exp` and `nbf` (`RP_WS_SM_Validity_024_UF`); [RFC9901] section 7.1 step 6 names `nbf`, `exp` and `aud`. As for an `iat` in the future (`RP_WS_SM_Validity_004`, catalogue decision 5), the outcome is recorded.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
