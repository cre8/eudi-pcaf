# RP_WS_SM_DeviceBinding_025

## Objective

Verify that the Relying Party accepts a presentation in mdoc format whose device signature declares the COSE algorithm -9 (`ESP256`).

## References

- [HAIP] section 7
- [RFC9864] section 2.1
- [ISO/IEC 18013-5] section 9.1.3
- [OpenID4VP] section B.2.6
- [CIR 2024/2982 amended] Article 5(3), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-04

## Profile applicability

- Relying Party requests credentials in ISO/IEC 18013-5 mdoc format.
- Relying Party accepts credentials in ISO/IEC 18013-5 mdoc format signed with the COSE algorithm -9 (`ESP256`).

## EUDI-wallet relevancy

EUDI_generic | EUDI_optional

## Technology

- Presentation of a credential in ISO/IEC 18013-5 mdoc format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001b` passed in the same environment.

## Test Scenario

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that the protected header of its `DeviceSignature` declares `alg` -9 (`ESP256`, ECDSA on P-256 with SHA-256) instead of -7, and the signature is made over that header by the device key.

## Expected results

1. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in `default_query_pid`, with the values of `default_credential_pid`.

## Comments

[HAIP] section 7 requires ECDSA with P-256 and SHA-256 as "COSE algorithm identifier -7 or -9, as applicable"; which of the two applies to the device signature of an mdoc is not stated, so the test case applies to a Relying Party that declares -9 (ICS RP.P.16). `IssuerIntegrity_064` presents an IssuerAuth under -9.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
