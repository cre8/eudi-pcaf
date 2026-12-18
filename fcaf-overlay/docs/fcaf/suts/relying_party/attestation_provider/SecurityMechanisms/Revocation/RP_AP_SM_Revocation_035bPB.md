# RP_AP_SM_Revocation_035bPB

## Objective

Record whether the Relying Party uses a Status List Token in CWT format that carries no expiration time, with or without a time to live.

## References

- [Token Status List] section 5.2, 8.3, 13.7
- [RFC8392] section 3.1
- [ISO/IEC 18013-5 ed2] section 12.3.6.3
- [ARF] Annex 2, PuBPNot_06, VCR_13, VCR_14
- [ETSI TS 119 602]
- [CIR 2024/2979 amended] Article 8, Annex II point (6) EAA-6.2.10.1-05, EAA-6.2.10.1-06.2.1, EAA-6.2.10.1-07, EAA-6.2.10.1-08

## Profile applicability

- Relying Party requests credentials in ISO/IEC 18013-5 mdoc format.
- Relying Party requests PuB-EAAs.
- Relying Party checks the revocation status of QEAAs, PuB-EAAs and non-qualified EAAs.

## EUDI-wallet relevancy

EUDI_generic | EUDI_optional

## Technology

- Presentation of a credential in ISO/IEC 18013-5 mdoc format.
- Status List Token in CWT format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_AP_SM_Revocation_001bPB` passed in the same environment.
4. Every credential presented in this test case references a status list URI from which the Relying Party has not retrieved a status list before.

## Test Scenario

1. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents `default_credential_pubeaa` in a valid Authorization Response, while the Test Status Provider serves, for the status list referenced by the credential, a Status List Token that holds the value 0x00 at the credential's index and is valid in every other respect, except that it has no expiration time (4).
2. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents `default_credential_pubeaa` in a valid Authorization Response, while the Test Status Provider serves, for the status list referenced by the credential, a Status List Token that holds the value 0x00 at the credential's index and is valid in every other respect, except that it has neither an expiration time (4) nor a time to live (65534).

## Expected results

1. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.
2. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.

## Comments

[Token Status List] section 5.2 makes the expiration time (4) and the time to live (65534) RECOMMENDED, not required; section 8.3 step 3b checks "for the existence of the required claims" (the subject, the issuance time and the status list), and step 4c applies "If the expiration time is defined". By [Token Status List] alone a token without them is valid.

Informational (catalogue section 8.12): the Status List Token of an mdoc is the revocation list of its MSO, and a draft of [ISO/IEC 18013-5 ed2] section 12.3.6.3 is cited with "The exp claim shall be present" for it, as for the identifier list (`RP_AP_SM_Revocation_042PB_UF` step 2). The text of the second edition was not available to verify the sentence, so neither using nor refusing the token is demanded until the clause is verified: a Relying Party that follows the draft makes no positive status statement, and one that uses the token treats it as one that never expires. `RP_AP_SM_Revocation_035aPB` demands the use of a token in JWT format, which no such profile governs.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
