# RP_PP_SM_Revocation_037a_UF

## Objective

Verify that the Relying Party does not use a Status List Token in JWT format whose expiration time lies before its issuance time.

## References

- [Token Status List] section 5.1, 8.3, 13.7
- [RFC7519] section 4.1
- [ARF] Annex 2, PPNot_05, VCR_13, VCR_14
- [ETSI TS 119 602]
- [CIR 2024/2979 amended] Article 8, Annex II point (1) (Token Status List draft-20), point (5) EAA-5.2.10.1-06

## Profile applicability

- Relying Party requests credentials in IETF SD-JWT VC format.
- Relying Party checks the revocation status of PIDs.

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Technology

- Presentation of a credential in IETF SD-JWT VC format.
- Status List Token in JWT format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_PP_SM_Revocation_001a` passed in the same environment.
4. Every credential presented in this test case references a status list URI from which the Relying Party has not retrieved a status list before.

## Test Scenario

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents `default_credential_pid` in a valid Authorization Response, while the Test Status Provider serves, for the status list referenced by the credential, a Status List Token that holds the value 0x00 at the credential's index and is valid in every other respect, except that its `exp` claim lies one hour plus `T_skew` before its `iat` claim, which stays the current time: the validity period is empty, and `exp` lies in the past.

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

[Token Status List] section 8.3 step 4c: "If the expiration time is defined (exp or 4), it MUST be checked if the Status List Token is expired"; section 13.7: the claim marks "the point in time when the Status List expires and MUST NOT be relied upon any longer". The validity period is empty, and the `exp` lies in the past, so the rule of `RP_PP_SM_Revocation_004a_UF` applies; here the `iat` stays the current time, as a token issued with a negative lifetime has it. An answer with HTTP status 5xx fails the test case.

A Status List Token that cannot be used leaves no reliable revocation status. For PIDs the Relying Party SUT rejects the presentation in that case; for QEAA, PuB-EAA and non-qualified EAA the policy declared in the ICS applies (see [ARF] Annex 2, VCR_14).

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
