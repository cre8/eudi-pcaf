# RP_AP_SM_DeviceBinding_010E_UF

## Objective

Verify that the Relying Party rejects a presentation of a non-qualified EAA in mdoc format without device authentication.

## References

- [ISO/IEC 18013-5] section 9.1.3
- [OpenID4VP] section B.2.6
- [CIR 2024/2982 amended] Article 5(3), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-04

## Profile applicability

- Relying Party requests credentials in ISO/IEC 18013-5 mdoc format.
- Relying Party requests non-qualified EAAs.

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Technology

- Presentation of a credential in ISO/IEC 18013-5 mdoc format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_004b` passed in the same environment.

## Test Scenario

1. Perform a presentation for `default_query_eaa` in which the Conformance Wallet presents `default_credential_eaa` in an Authorization Response that is valid except that the `deviceSigned` structure of its document has no `deviceAuth`.
2. Perform a presentation for `default_query_eaa` in which the Conformance Wallet presents `default_credential_eaa` in an Authorization Response that is valid except that the `deviceAuth` of its document is present and empty, without a `deviceSignature`.

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

This test case applies `RP_WS_SM_DeviceBinding_010_UF` to a non-qualified EAA: the same stimulus and expected result, for `default_credential_eaa` issued by `EP-A`, which the Relying Party validates against the root of trust of that category. It is gated by the positive baseline of the category, `RP_WS_IA_MainInteraction_004b`.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
