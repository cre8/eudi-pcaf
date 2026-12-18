# RP_AP_SM_Revocation_054bE_UF

## Objective

Verify that the Relying Party does not treat a non-qualified EAA whose status in a valid Status List Token in CWT format is an application-specific value as VALID, unless it declared a meaning for that value.

## References

- [Token Status List] section 5.2, 7.1, 8.3
- [ARF] Annex 2, VCR_13
- [CIR 2024/2979 amended] Article 8, Annex II point (6) EAA-6.2.10.1-05, EAA-6.2.10.1-06.2.1, EAA-6.2.10.1-07, EAA-6.2.10.1-08

## Profile applicability

- Relying Party requests credentials in ISO/IEC 18013-5 mdoc format.
- Relying Party requests non-qualified EAAs.
- Relying Party checks the revocation status of QEAAs, PuB-EAAs and non-qualified EAAs.

## EUDI-wallet relevancy

EUDI_generic | EUDI_undefined

## Technology

- Presentation of a credential in ISO/IEC 18013-5 mdoc format.
- Status List Token in CWT format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_AP_SM_Revocation_001bE` passed in the same environment.
4. Every credential presented in this test case references a status list URI from which the Relying Party has not retrieved a status list before.

## Test Scenario

1. Perform a presentation for `default_query_eaa` in which the Conformance Wallet presents `default_credential_eaa` in a valid Authorization Response, while the status list referenced by the credential holds the value 0x03 (application-specific) at the credential's index.

## Expected results

1. If the Relying Party declares no meaning for the status value 0x03 in its ICS: the Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx. If it declares a meaning: it handles the presentation as declared.

## Comments

[Token Status List] section 7.1 reserves the value 0x03 as application specific: "The processing of Status Types using these values is application specific." Only the value 0x00 says that the credential is valid, so a Relying Party that has declared no meaning for 0x03 (ICS RP.R.3) has no ground to accept. This is the stimulus of `RP_WS_SM_Revocation_004b_UF`; it is repeated in this class so that the test case exists for every attestation category.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
