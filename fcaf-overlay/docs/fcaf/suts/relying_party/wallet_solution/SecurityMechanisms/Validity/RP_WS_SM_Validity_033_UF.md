# RP_WS_SM_Validity_033_UF

## Objective

Verify that the Relying Party rejects a credential in mdoc format whose `validUntil`, `validFrom` or `signed` names no time, and record how it handles a `validUntil` that names the valid time in another CBOR encoding than a tdate.

## References

- [RFC8949] section 3.4.1, 3.4.2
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

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the `validUntil` value in the `validityInfo` of its MSO is a tdate (tag 0) whose text is `not a date` instead of a date and time.
2. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the `validFrom` value in the `validityInfo` of its MSO is a tdate (tag 0) whose text is `not a date` instead of a date and time.
3. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the `signed` value in the `validityInfo` of its MSO is a tdate (tag 0) whose text is `not a date` instead of a date and time.
4. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the `validUntil` value in the `validityInfo` of its MSO is the text of the valid value without tag 0: a text string (tstr) and not a tdate.
5. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the `validUntil` value in the `validityInfo` of its MSO is the valid time as an epoch-based date and time (tag 1 over the number of seconds) instead of a tdate (tag 0 over text).

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
3. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
4. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.
5. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.

## Comments

In steps 1 to 3 one element of the `validityInfo` has the encoding of a tdate and no date in it, so the comparison [ISO/IEC 18013-5] section 9.3.1 requires for that element cannot be made, as in `RP_WS_SM_Validity_032_UF`; the two other elements are those of the valid credential.

Steps 4 and 5 are informational (catalogue section 8.7): the value names the valid time, as a text string without tag 0 or as an epoch-based date and time (tag 1), where [ISO/IEC 18013-5] section 9.1.2.4 defines a tdate. The standard was not available to verify whether it requires a reader to refuse an MSO that deviates from its CDDL in this way, and a reader that decodes the time finds the credential within its validity period.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
