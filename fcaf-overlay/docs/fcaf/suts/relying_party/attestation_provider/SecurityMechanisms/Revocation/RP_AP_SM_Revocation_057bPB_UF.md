# RP_AP_SM_Revocation_057bPB_UF

## Objective

Verify that the Relying Party does not use a Status List Token in CWT format signed with a key of a size outside the agreed cryptographic mechanisms.

## References

- [Token Status List] section 5.2, 8.3
- [ECCG ACM]
- [HAIP] section 6.1, 7
- [ARF] Annex 2, OIA_03, PuBPNot_06, VCR_13
- [CIR 2024/2979 amended] Article 8, Annex II point (6) EAA-6.2.10.1-05, EAA-6.2.10.1-06.2.1, EAA-6.2.10.1-07, EAA-6.2.10.1-08

## Profile applicability

- Relying Party requests credentials in ISO/IEC 18013-5 mdoc format.
- Relying Party requests PuB-EAAs.
- Relying Party checks the revocation status of QEAAs, PuB-EAAs and non-qualified EAAs.

## EUDI-wallet relevancy

EUDI_specific | EUDI_required

## Technology

- Presentation of a credential in ISO/IEC 18013-5 mdoc format.
- Status List Token in CWT format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_AP_SM_Revocation_001bPB` passed in the same environment.
4. Every credential presented in this test case references a status list URI from which the Relying Party has not retrieved a status list before.

## Test Scenario

1. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents `default_credential_pubeaa` in a valid Authorization Response, while the Test Status Provider serves, for the status list referenced by the credential, a Status List Token that holds the value 0x00 at the credential's index and is valid in every other respect, except that it is signed with a key on the curve P-192 (`secp192r1`), under the algorithm of the valid list (`ES256`), and its `x5chain` header carries a certificate for that key issued under the same anchor as the valid one.

## Expected results

1. The Relying Party makes no positive status statement and handles the presentation as it declares in its ICS (RP.R.2): either it rejects the presentation (its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx), or it accepts the presentation and its verification result flags the revocation status as unknown (`status-unknown`).

## Comments

The token declares the algorithm of the valid token (COSE -7, `ES256`) and its signer certificate, issued under the revocation anchor, holds a key on P-192: the key is the only difference, and a Relying Party that accepts the token by its algorithm alone, without looking at the curve of the key, uses it. `RP_AP_SM_Revocation_019bPB_UF` presents an algorithm outside the agreed cryptographic mechanisms (`ES256K`); here the algorithm is an agreed one and the key is not. [HAIP] section 7 names ECDSA with P-256 and SHA-256, and a key of 192 bits is below the key sizes of [ECCG ACM].

An RSA key of 1024 bits is not presented for a Status List Token: an RSA key cannot sign under an ECDSA algorithm, so the key type and the algorithm cannot be separated, and a Relying Party that accepts only ECDSA algorithms for a Status List Token refuses such a token by its algorithm, which shows no check of the key size.

A Status List Token that cannot be used leaves no reliable revocation status. For PIDs the Relying Party SUT rejects the presentation in that case; for QEAA, PuB-EAA and non-qualified EAA the policy declared in the ICS applies (see [ARF] Annex 2, VCR_14).

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
