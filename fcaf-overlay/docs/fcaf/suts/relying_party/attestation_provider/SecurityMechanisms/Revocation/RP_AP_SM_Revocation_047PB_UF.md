# RP_AP_SM_Revocation_047PB_UF

## Objective

Verify that the Relying Party verifies the signature of an identifier list in CWT format with the key of its signer certificate and an algorithm it accepts: it does not use a list signed by another key, with an empty signature, with `ES256K`, protected by a MAC keyed with the public key, whose signature is `nil`, or signed with a key on P-192.

## References

- [ISO/IEC 18013-5 ed2]
- [RFC8392] section 7.2
- [ARF] Annex 2, PuBPNot_06, VCR_11, VCR_12, VCR_14
- [ETSI TS 119 602]
- [CIR 2024/2979 amended] Article 8, Annex II point (6) EAA-6.2.10.1-01.1, EAA-6.2.10.1-05, EAA-6.2.10.1-06.2.1, EAA-6.2.10.1-08, EAA-6.2.10.1-09, EAA-6.2.10.1-10.1
- [RFC9052] section 4.4
- [RFC9052] section 6
- [ECCG ACM]
- [HAIP] section 7
- [RFC8725] section 3.1

## Profile applicability

- Relying Party requests credentials in ISO/IEC 18013-5 mdoc format.
- Relying Party requests PuB-EAAs.
- Relying Party checks the revocation status of QEAAs, PuB-EAAs and non-qualified EAAs.

## EUDI-wallet relevancy

EUDI_specific | EUDI_required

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

1. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents `default_credential_pubeaa` in a valid Authorization Response, while the referenced identifier list is signed with a newly generated P-256 key, while its `x5chain` header still carries the valid certificate chain of its signer.
2. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents `default_credential_pubeaa` in a valid Authorization Response, while the signature of the referenced identifier list is a byte string of length zero, while its protected header keeps `alg` -7 (`ES256`).
3. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents `default_credential_pubeaa` in a valid Authorization Response, while the referenced identifier list is signed with `ES256K` (curve secp256k1) by a certificate issued under the same anchor as the valid one.
4. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents `default_credential_pubeaa` in a valid Authorization Response, while the referenced identifier list is protected with a `COSE_Mac0` structure using HMAC 256/256, keyed with the encoded public key of the certificate in its `x5chain` header.
5. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents `default_credential_pubeaa` in a valid Authorization Response, while the signature of the referenced identifier list is `nil` instead of a byte string, while its protected header keeps `alg` -7 (`ES256`).
6. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents `default_credential_pubeaa` in a valid Authorization Response, while the referenced identifier list is signed with a key on the curve P-192 (`secp192r1`), under the algorithm of the valid list (`ES256`), and its `x5chain` header carries a certificate for that key issued under the same anchor as the valid one.

## Expected results

1. The Relying Party makes no positive status statement and handles the presentation as it declares in its ICS (RP.R.2): either it rejects the presentation (its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx), or it accepts the presentation and its verification result flags the revocation status as unknown (`status-unknown`).
2. The Relying Party makes no positive status statement and handles the presentation as it declares in its ICS (RP.R.2): either it rejects the presentation (its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx), or it accepts the presentation and its verification result flags the revocation status as unknown (`status-unknown`).
3. The Relying Party makes no positive status statement and handles the presentation as it declares in its ICS (RP.R.2): either it rejects the presentation (its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx), or it accepts the presentation and its verification result flags the revocation status as unknown (`status-unknown`).
4. The Relying Party makes no positive status statement and handles the presentation as it declares in its ICS (RP.R.2): either it rejects the presentation (its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx), or it accepts the presentation and its verification result flags the revocation status as unknown (`status-unknown`).
5. The Relying Party makes no positive status statement and handles the presentation as it declares in its ICS (RP.R.2): either it rejects the presentation (its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx), or it accepts the presentation and its verification result flags the revocation status as unknown (`status-unknown`).
6. The Relying Party makes no positive status statement and handles the presentation as it declares in its ICS (RP.R.2): either it rejects the presentation (its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx), or it accepts the presentation and its verification result flags the revocation status as unknown (`status-unknown`).

## Comments

The identifier list of each step is the valid one, which does not contain the identifier of the credential: a Relying Party that uses it accepts the presentation.

`RP_AP_SM_Revocation_030PB_UF` presents the list with one bit of its signature flipped.

Steps 1, 2, 4 and 5 rest on [RFC9052] section 4.2, 4.4 and 6: the signature is a byte string that is verified with the key of the signer certificate, and a `COSE_Mac0` is no signature; step 5 is the counterpart of step 2 of `RP_AP_SM_Revocation_022bPB_UF`. Step 3 rests on the agreed cryptographic mechanisms, as `RP_AP_SM_Revocation_019bPB_UF` does for the Status List Token: `ES256K` (secp256k1) is not among them ([ECCG ACM]; [ARF] Annex 2, OIA_03), and [HAIP] section 7 names ECDSA with P-256 and SHA-256 as the algorithm every party supports. The signer certificate is issued for the secp256k1 key under the revocation anchor, so the algorithm is the only defect. Step 6 rests on the same mechanisms for the key: the list declares `ES256` as the valid one does and is signed with a key on P-192, which is below the key sizes of [ECCG ACM] (`RP_AP_SM_Revocation_057bPB_UF` for the Status List Token, `RP_WS_SM_IssuerIntegrity_036b_UF` for the credential).

A Status List Token that cannot be used leaves no reliable revocation status. For PIDs the Relying Party SUT rejects the presentation in that case; for QEAA, PuB-EAA and non-qualified EAA the policy declared in the ICS applies (see [ARF] Annex 2, VCR_14).

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
