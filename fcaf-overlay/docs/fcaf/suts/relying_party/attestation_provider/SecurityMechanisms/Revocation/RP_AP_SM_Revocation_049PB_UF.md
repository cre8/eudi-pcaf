# RP_AP_SM_Revocation_049PB_UF

## Objective

Record whether the Relying Party uses an identifier list in CWT format whose type header is not `application/identifierlist+cwt`, whose subject is not the `uri` of the MSO, that has no subject or no issued at claim, or whose `x5chain` also carries the certificate of the trust anchor.

## References

- [ISO/IEC 18013-5 ed2]
- [RFC8392] section 7.2
- [ARF] Annex 2, PuBPNot_06, VCR_11, VCR_12, VCR_14
- [ETSI TS 119 602]
- [CIR 2024/2979 amended] Article 8, Annex II point (6) EAA-6.2.10.1-01.1, EAA-6.2.10.1-05, EAA-6.2.10.1-06.2.1, EAA-6.2.10.1-08, EAA-6.2.10.1-09, EAA-6.2.10.1-10.1

## Profile applicability

- Relying Party requests credentials in ISO/IEC 18013-5 mdoc format.
- Relying Party requests PuB-EAAs.
- Relying Party checks the revocation status of QEAAs, PuB-EAAs and non-qualified EAAs.

## EUDI-wallet relevancy

EUDI_generic | EUDI_optional

## Technology

- Presentation of a credential in ISO/IEC 18013-5 mdoc format.
- Identifier list in CWT format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_AP_SM_Revocation_032PB` passed in the same environment.
4. Every credential presented in this test case references a status list URI from which the Relying Party has not retrieved a status list before.
5. The `status` element of the MSO of every presented credential carries an `identifier_list` entry (`id`, `uri`) that references an identifier list in CWT format (`application/identifierlist+cwt`) served by the Test Status Provider.
6. The identifier list served for each presented credential does not contain the credential's identifier.

## Test Scenario

1. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents `default_credential_pubeaa` in a valid Authorization Response, while the type header (16) of the referenced identifier list is `application/cwt`.
2. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents `default_credential_pubeaa` in a valid Authorization Response, while the type header (16) of the referenced identifier list is `application/statuslist+cwt`, the type of a Status List Token.
3. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents `default_credential_pubeaa` in a valid Authorization Response, while the subject (2) of the referenced identifier list is the URI of a different list.
4. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents `default_credential_pubeaa` in a valid Authorization Response, while the claims set of the referenced identifier list has no subject (2).
5. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents `default_credential_pubeaa` in a valid Authorization Response, while the claims set of the referenced identifier list has no issued at claim (6).
6. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents `default_credential_pubeaa` in a valid Authorization Response, while the `x5chain` header of the referenced identifier list carries, after the signer certificate, the certificate of the trust anchor that issued it.

## Expected results

1. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.
2. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.
3. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.
4. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.
5. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.
6. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.

## Comments

The identifier list of each step is the valid one, which does not contain the identifier of the credential: a Relying Party that uses it accepts the presentation.

Step 6 is the counterpart of `RP_AP_SM_Revocation_024bPB_UF`: [HAIP] section 6.1 keeps the trust anchor out of the `x5c` header of a Status List Token in JWT format and binds the party that builds the token; no clause read says what a Relying Party does with an identifier list that carries the anchor, and the path still ends in the anchor the Relying Party trusts.

Informational (catalogue section 8.8). [Token Status List] section 8.3 requires these checks for a Status List Token (`RP_AP_SM_Revocation_005bPB_UF` to `_007b_UF`). Whether ISO/IEC 18013-5 second edition requires them for an identifier list could not be established: its text was not available when this test case was written.

A Status List Token that cannot be used leaves no reliable revocation status. For PIDs the Relying Party SUT rejects the presentation in that case; for QEAA, PuB-EAA and non-qualified EAA the policy declared in the ICS applies (see [ARF] Annex 2, VCR_14).

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
