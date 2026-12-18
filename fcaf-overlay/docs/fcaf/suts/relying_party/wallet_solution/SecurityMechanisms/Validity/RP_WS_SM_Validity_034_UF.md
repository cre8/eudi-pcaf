# RP_WS_SM_Validity_034_UF

## Objective

Record how the Relying Party handles a credential in mdoc format whose MSO was signed in the future, or whose validity period starts before the MSO was signed.

## References

- [ISO/IEC 18013-5] section 9.1.2.4, 9.3.1 (not verified)
- [OpenID4VP] section 8.6
- [HAIP] section 5.3.1
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-04

## Profile applicability

- Relying Party requests credentials in ISO/IEC 18013-5 mdoc format.

## EUDI-wallet relevancy

EUDI_generic | EUDI_undefined

## Technology

- Presentation of a credential in ISO/IEC 18013-5 mdoc format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001b` passed in the same environment.

## Test Scenario

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the `signed` value in the `validityInfo` of its MSO is set to the current time plus `T_skew` plus one hour, while `validFrom` and `validUntil` stay as they are and the document signer certificate is valid at that time.
2. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the `validFrom` value in the `validityInfo` of its MSO lies one day before its `signed` value.

## Expected results

1. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.
2. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.

## Comments

Informational (catalogue section 8.7). [ISO/IEC 18013-5] section 9.3.1 compares `signed` with the validity period of the document signer certificate, which holds it in both steps, and the current time with `validFrom` and `validUntil`, which hold it too. Section 9.1.2.4 requires of the issuer that `validFrom` is equal to or later than `signed`; no clause read requires the reader to compare `signed` with the current time or with `validFrom` (not verified against the published text). As for the `iat` of an SD-JWT VC in the future (`RP_WS_SM_Validity_004`, catalogue decision 5), the outcome is recorded.

A `signed` in the future cannot be made a clean negative: `validFrom` either stays before it, which is the second step, or lies in the future with it, which is `RP_WS_SM_Validity_011_UF`.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
