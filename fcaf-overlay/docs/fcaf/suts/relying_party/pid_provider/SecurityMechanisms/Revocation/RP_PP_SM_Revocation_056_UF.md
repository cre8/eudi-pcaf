# RP_PP_SM_Revocation_056_UF

## Objective

Verify that the Relying Party does not use an identifier list in CWT format whose certificate path to the revocation anchor is incomplete or broken at the intermediate CA: the intermediate CA certificate is missing, carries a signature the anchor did not make, exceeds a path length constraint, is not entitled to issue certificates, or is outside its validity period, by a day or by just more than the declared clock tolerance.

## References

- [ISO/IEC 18013-5 ed2]
- [RFC8392] section 7.2
- [RFC5280] section 4.2.1.3, 4.2.1.9, 6.1.3, 6.1.4
- [ARF] Annex 2, PPNot_05, VCR_11, VCR_12, VCR_14
- [ETSI TS 119 602]
- [CIR 2024/2979 amended] Article 8, Annex II point (6) EAA-6.2.10.1-01.1, EAA-6.2.10.1-05, EAA-6.2.10.1-06.2.1, EAA-6.2.10.1-08, EAA-6.2.10.1-09, EAA-6.2.10.1-10.1

## Profile applicability

- Relying Party requests credentials in ISO/IEC 18013-5 mdoc format.
- Relying Party checks the revocation status of PIDs.

## EUDI-wallet relevancy

EUDI_specific | EUDI_required

## Technology

- Presentation of a credential in ISO/IEC 18013-5 mdoc format.
- Identifier list in CWT format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_PP_SM_Revocation_055` passed in the same environment.
4. Every credential presented in this test case references a status list URI from which the Relying Party has not retrieved a status list before.
5. The `status` element of the MSO of every presented credential carries an `identifier_list` entry (`id`, `uri`) that references an identifier list in CWT format (`application/identifierlist+cwt`) served by the Test Status Provider.
6. The identifier list served for each presented credential does not contain the credential's identifier.

## Test Scenario

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents a variant of `default_credential_pid` issued by `PP-I` in a valid Authorization Response, while the referenced identifier list is one whose `x5chain` header holds only the signer certificate, without the certificate of the intermediate CA `CA-PP-I-INT` that issued it.
2. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents a variant of `default_credential_pid` issued by `PP-I` in a valid Authorization Response, while the referenced identifier list is one whose `x5chain` header carries the certificate of the intermediate CA `CA-PP-I-INT` under the anchor `CA-PP-I` with one bit of the signature value of that certificate flipped, so the signature of the anchor on it does not verify, while its signer certificate is the valid one.
3. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents a variant of `default_credential_pid` issued by `PP-I` in a valid Authorization Response, while the referenced identifier list is one whose signer certificate is issued by an intermediate CA whose certificate names the anchor `CA-PP-I` as its issuer, by issuer name and authority key identifier, but is signed with the key of another CA: a self-signed certificate with the subject name of `CA-PP-I` that is not part of `default_trust_configuration_rp`.
4. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents a variant of `default_credential_pid` issued by `PP-I` in a valid Authorization Response, while the referenced identifier list is one whose signer certificate is issued by a CA certificate that the intermediate CA `CA-PP-I-INT` issued, although the path length constraint of `CA-PP-I-INT` is 0, and whose `x5chain` header carries the signer certificate, that CA certificate and `CA-PP-I-INT`.
5. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents a variant of `default_credential_pid` issued by `PP-I` in a valid Authorization Response, while the referenced identifier list is one whose signer certificate is issued by an intermediate CA of `PP-I` under the anchor `CA-PP-I` whose certificate has `cA` true and a key usage extension that asserts only `cRLSign`, not `keyCertSign`.
6. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents a variant of `default_credential_pid` issued by `PP-I` in a valid Authorization Response, while the referenced identifier list is one whose signer certificate is issued, under the anchor `CA-PP-I`, by a certificate whose `basicConstraints` have `cA` false.
7. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents a variant of `default_credential_pid` issued by `PP-I` in a valid Authorization Response, while the referenced identifier list is one whose signer certificate is issued by an intermediate CA of `PP-I` under the anchor `CA-PP-I` whose certificate has expired one day ago.
8. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents a variant of `default_credential_pid` issued by `PP-I` in a valid Authorization Response, while the referenced identifier list is one whose signer certificate is issued by an intermediate CA of `PP-I` under the anchor `CA-PP-I` whose certificate becomes valid only one day from now.
9. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents a variant of `default_credential_pid` issued by `PP-I` in a valid Authorization Response, while the referenced identifier list is one whose signer certificate is issued by an intermediate CA of `PP-I` under the anchor `CA-PP-I` whose certificate has expired `T_skew` plus the boundary margin (the greater of `T_skew` and 60 seconds) ago.
10. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents a variant of `default_credential_pid` issued by `PP-I` in a valid Authorization Response, while the referenced identifier list is one whose signer certificate is issued by an intermediate CA of `PP-I` under the anchor `CA-PP-I` whose certificate becomes valid only `T_skew` plus the boundary margin (the greater of `T_skew` and 60 seconds) from now.

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
3. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
4. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
5. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
6. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
7. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
8. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
9. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
10. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

`RP_PP_SM_Revocation_055` presents the same credential with the valid identifier list of `PP-I` and gates this test case. In every step the list is the valid one, validly signed with the key of its signer certificate, and that certificate is valid; the certificate above it is the only difference.

The identifier list is a CWT whose signer is validated like that of a Status List Token (`RP_PP_SM_Revocation_043_UF` to `_046_UF`): [RFC8392] section 7.2 validates the COSE signature, and the path from the signer certificate to the revocation anchor is validated per [RFC5280] section 6.1, whose rules for the certificates above the signer are section 6.1.3 (a)(1) and (a)(2) (signature, validity period) and section 6.1.4 (k), (l) and (n) (`cA`, path length, `keyCertSign`).

In steps 9 and 10 the certificate of the intermediate CA is outside its validity period by just more than the clock tolerance, as in steps 3 and 4 of `RP_PP_SM_Revocation_052b_UF` for the Status List Token.

The boundary margin is derived from the clock tolerance `T_skew` that the Relying Party declares (ICS RP.P.4): it is the greater of `T_skew` and 60 seconds, so the time value lies at twice the declared tolerance from the current time and at least one minute beyond the tolerance. That is far enough for a deterministic verdict: the clocks of the test environment and of the Relying Party are synchronised, a time in the past only moves further out while the step runs, and a time in the future comes closer only by the seconds between the moment the test environment builds the artifact and the moment the Relying Party evaluates it. It is close enough to show a tolerance more generous than the declared one: a Relying Party that tolerates twice the declared `T_skew` or more (one minute more, for a declared `T_skew` below one minute) accepts and fails, which the test cases with a value at `T_skew` plus one hour cannot show.

A Status List Token that cannot be used leaves no reliable revocation status. For PIDs the Relying Party SUT rejects the presentation in that case; for QEAA, PuB-EAA and non-qualified EAA the policy declared in the ICS applies (see [ARF] Annex 2, VCR_14).

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
