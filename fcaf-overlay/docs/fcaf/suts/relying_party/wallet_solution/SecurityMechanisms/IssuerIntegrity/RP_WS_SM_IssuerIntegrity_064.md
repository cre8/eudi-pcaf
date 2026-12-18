# RP_WS_SM_IssuerIntegrity_064

## Objective

Verify that the Relying Party accepts a credential in mdoc format whose IssuerAuth declares the COSE algorithm -9 (`ESP256`).

## References

- [HAIP] section 7
- [RFC9864] section 2.1
- [ISO/IEC 18013-5] section 9.1.2 (not verified)
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-04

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

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the protected header of its `IssuerAuth` structure declares `alg` -9 (`ESP256`, ECDSA on P-256 with SHA-256) instead of -7, and the signature is made over that header by the document signer key.

## Expected results

1. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in `default_query_pid`, with the values of `default_credential_pid`.

## Comments

[HAIP] section 7 requires ECDSA with P-256 and SHA-256 as "COSE algorithm identifier -7 or -9, as applicable"; [RFC9864] section 2.1 defines -9 (`ESP256`) as ECDSA using the P-256 curve and SHA-256. Which of the two identifiers applies to an mdoc is not stated, so the test case applies to a Relying Party that declares -9 (ICS RP.P.16). `DeviceBinding_025` presents a device signature under -9.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
