# RP_WS_SM_IssuerIntegrity_028_UF

## Objective

Verify that the Relying Party rejects a credential in mdoc format whose MSO was signed outside the validity period of its document signer certificate.

## References

- [ISO/IEC 18013-5] section 9.1.2, 9.3.1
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

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that its document signer certificate, issued under the same anchor and valid now, became valid one day ago, one day after the `signed` time in the `validityInfo` of its MSO; the MSO itself is that of the valid credential (`signed` and `validFrom` two days ago, `validUntil` in the future).

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

The MSO is that of the valid credential, and the document signer certificate is valid at the time of the presentation: the `signed` time one day before the `notBefore` of the certificate is the only defect ([ISO/IEC 18013-5] section 9.3.1: the `signed` date is within the validity period of the certificate in the MSO header). The other direction is not tested: an MSO signed after the `notAfter` of its certificate either carries a `signed` time in the future or a certificate that has expired by now, and a Relying Party may reject it for either reason without comparing `signed` with the certificate.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
