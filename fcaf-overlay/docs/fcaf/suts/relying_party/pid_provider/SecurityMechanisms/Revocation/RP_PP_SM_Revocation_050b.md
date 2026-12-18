# RP_PP_SM_Revocation_050b

## Objective

Verify that the Relying Party uses a Status List Token in CWT format whose signer certificate is issued by an intermediate CA under the revocation anchor of the entity that issued the credential.

## References

- [Token Status List] section 5.2, 8.3
- [HAIP] section 6.1
- [RFC5280] section 6.1
- [Token Status List] section 11.3
- [ARF] Annex 2, PPNot_05, VCR_13, VCR_14
- [ETSI TS 119 602]
- [CIR 2024/2979 amended] Article 8, Annex II point (6) EAA-6.2.10.1-05, EAA-6.2.10.1-06.2.1, EAA-6.2.10.1-07, EAA-6.2.10.1-08

## Profile applicability

- Relying Party requests credentials in ISO/IEC 18013-5 mdoc format.
- Relying Party checks the revocation status of PIDs.

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Technology

- Presentation of a credential in ISO/IEC 18013-5 mdoc format.
- Status List Token in CWT format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001b` passed in the same environment.
4. Every credential presented in this test case references a status list URI from which the Relying Party has not retrieved a status list before.
5. The status list referenced by the presented credential holds the value 0x00 (VALID) at the credential's index.

## Test Scenario

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents a variant of `default_credential_pid` issued by `PP-I` in a valid Authorization Response, while the Test Status Provider serves a valid Status List Token for it that holds the value 0x00 at the credential's index, is signed by the status list signer of `PP-I`, and carries in its `x5chain` header that signer certificate and the certificate of the intermediate CA `CA-PP-I-INT` that issued it.

## Expected results

1. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in `default_query_pid`, with the values of `default_credential_pid` issued by `PP-I`. The Test Status Provider has logged a request from the Relying Party for the status list referenced by the credential.

## Comments

`PP-I` lists one anchor, `CA-PP-I`, under its PID/Issuance and its PID/Revocation service in `TL-PID`; the intermediate CA `CA-PP-I-INT` under it issues the signing certificates of its credentials and of its status lists.

This test case is the positive control for the unhappy-flow test cases that present a Status List Token whose signer is under an intermediate CA. When it fails, those test cases cannot produce a meaningful verdict in the same environment.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
