# RP_WS_SH_Encoding_011_UF

## Objective

Verify that the Relying Party rejects a presentation in mdoc format whose `vp_token` entry is not base64url.

## References

- [OpenID4VP] section 2, 8.6, B.2.5
- [RFC4648] section 3.3, 5
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01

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

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that the `vp_token` entry, the base64url-encoded DeviceResponse, contains the characters `*` and `!`, which are not in the base64url alphabet.

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

[RFC4648] section 3.3: "Implementations MUST reject the encoded data if it contains characters outside the base alphabet when interpreting base-encoded data". A decoder that skips such characters reads the valid DeviceResponse from this entry, so only a Relying Party that validates the encoding rejects it.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
