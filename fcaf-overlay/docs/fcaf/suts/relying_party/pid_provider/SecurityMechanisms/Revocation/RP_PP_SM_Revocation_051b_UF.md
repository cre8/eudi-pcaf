# RP_PP_SM_Revocation_051b_UF

## Objective

Verify that the Relying Party does not use a Status List Token in CWT format whose certificate path to the revocation anchor is incomplete or broken at the intermediate CA: the intermediate CA certificate is missing, carries a signature the anchor did not make, exceeds a path length constraint, or is not entitled to issue certificates.

## References

- [Token Status List] section 5.2, 8.3
- [HAIP] section 6.1
- [RFC5280] section 4.2.1.3, 4.2.1.9, 6.1.3, 6.1.4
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
3. Test case `RP_PP_SM_Revocation_050b` passed in the same environment.
4. Every credential presented in this test case references a status list URI from which the Relying Party has not retrieved a status list before.

## Test Scenario

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents a variant of `default_credential_pid` issued by `PP-I` in a valid Authorization Response, while the Test Status Provider serves, for the status list referenced by the credential, a Status List Token that holds the value 0x00 at the credential's index and is valid in every other respect, except that its `x5chain` header holds only the signer certificate, without the certificate of the intermediate CA `CA-PP-I-INT` that issued it.
2. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents a variant of `default_credential_pid` issued by `PP-I` in a valid Authorization Response, while the Test Status Provider serves, for the status list referenced by the credential, a Status List Token that holds the value 0x00 at the credential's index and is valid in every other respect, except that its `x5chain` header carries the certificate of the intermediate CA `CA-PP-I-INT` under the anchor `CA-PP-I` with one bit of the signature value of that certificate flipped, so the signature of the anchor on it does not verify, while its signer certificate is the valid one.
3. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents a variant of `default_credential_pid` issued by `PP-I` in a valid Authorization Response, while the Test Status Provider serves, for the status list referenced by the credential, a Status List Token that holds the value 0x00 at the credential's index and is valid in every other respect, except that its signer certificate is issued by an intermediate CA whose certificate names the anchor `CA-PP-I` as its issuer, by issuer name and authority key identifier, but is signed with the key of another CA: a self-signed certificate with the subject name of `CA-PP-I` that is not part of `default_trust_configuration_rp`.
4. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents a variant of `default_credential_pid` issued by `PP-I` in a valid Authorization Response, while the Test Status Provider serves, for the status list referenced by the credential, a Status List Token that holds the value 0x00 at the credential's index and is valid in every other respect, except that its signer certificate is issued by a CA certificate that the intermediate CA `CA-PP-I-INT` issued, although the path length constraint of `CA-PP-I-INT` is 0, and its `x5chain` header carries the signer certificate, that CA certificate and `CA-PP-I-INT`.
5. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents a variant of `default_credential_pid` issued by `PP-I` in a valid Authorization Response, while the Test Status Provider serves, for the status list referenced by the credential, a Status List Token that holds the value 0x00 at the credential's index and is valid in every other respect, except that its signer certificate is issued by an intermediate CA of `PP-I` under the anchor `CA-PP-I` whose certificate has `cA` true and a key usage extension that asserts only `cRLSign`, not `keyCertSign`.
6. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents a variant of `default_credential_pid` issued by `PP-I` in a valid Authorization Response, while the Test Status Provider serves, for the status list referenced by the credential, a Status List Token that holds the value 0x00 at the credential's index and is valid in every other respect, except that its signer certificate is issued, under the anchor `CA-PP-I`, by a certificate whose `basicConstraints` have `cA` false.

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
3. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
4. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
5. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
6. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

`RP_PP_SM_Revocation_050b` presents the same credential with the valid Status List Token of `PP-I` and gates this test case, so a Relying Party that can use no token whose signer is under an intermediate CA does not pass it for that reason. In every step the token is validly signed with the key of its signer certificate; the certificate above it is the only difference.

[RFC5280] section 6.1.3 (a)(1) requires of every certificate of the path: "The signature on the certificate can be verified using `working_public_key_algorithm`, the `working_public_key`, and the `working_public_key_parameters`." Section 6.1.4 (k): "If certificate i is a version 3 certificate, verify that the basicConstraints extension is present and that cA is set to TRUE"; (l): "verify that `max_path_length` is greater than zero and decrement `max_path_length` by 1"; (n): "If a key usage extension is present, verify that the keyCertSign bit is set." [HAIP] section 6.1 puts the key of a Status List Token in the certificate chain of its `x5c` header; for the token in CWT format the suite applies the same rule to `x5chain`.

In step 3 the intermediate CA certificate names the anchor `CA-PP-I` as its issuer and is signed by another CA with that subject name, so only the signature on it shows that the anchor did not issue it. In step 4 the anchor allows two intermediate CA certificates and `CA-PP-I-INT` allows none below it, so the constraint of `CA-PP-I-INT` is the only one the path exceeds.

A Status List Token that cannot be used leaves no reliable revocation status. For PIDs the Relying Party SUT rejects the presentation in that case; for QEAA, PuB-EAA and non-qualified EAA the policy declared in the ICS applies (see [ARF] Annex 2, VCR_14).

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
