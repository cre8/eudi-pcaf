# RP_WS_SM_DeviceBinding_019b_UF

## Objective

Verify that the Relying Party rejects a presentation in mdoc format whose device signature is empty or `nil` while its protected header keeps the signature algorithm.

## References

- [ISO/IEC 18013-5] section 9.1.3
- [OpenID4VP] section B.2.6
- [RFC9052] section 4.2, 4.4
- [CIR 2024/2982 amended] Article 5(3), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-04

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

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that the signature of its `DeviceSignature` is a byte string of length zero, while the protected header keeps `alg` -7 (`ES256`).
2. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that the signature of its `DeviceSignature` is `nil` instead of a byte string, while the protected header keeps `alg` -7 (`ES256`).

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

`DeviceBinding_010_UF` covers a document without `deviceAuth` or without a `deviceSignature`; here the `deviceSignature` is present with the header of a valid one.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
