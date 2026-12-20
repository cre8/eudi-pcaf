# RP_WS_SM_Validity_032_UF

## Objective

Verify that the Relying Party rejects a credential in mdoc format whose MSO lacks the `signed`, the `validFrom` or the `validUntil` element of its `validityInfo`.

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

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the `validityInfo` of its MSO has no `signed` element.
2. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the `validityInfo` of its MSO has no `validFrom` element.
3. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the `validityInfo` of its MSO has no `validUntil` element.

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
3. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

[ISO/IEC 18013-5] section 9.1.2.4 defines `validityInfo` with the three elements, and section 9.3.1 has the reader verify that `signed` lies within the validity period of the document signer certificate, that the current time is not before `validFrom` and not after `validUntil` (clauses cited from the first edition, not verified against the published text). Without the element the comparison cannot be made; a Relying Party that skips it accepts a credential that never expires, or one that was never valid.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
