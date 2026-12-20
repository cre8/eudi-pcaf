# RP_PP_SM_Revocation_055

## Objective

Verify that the Relying Party uses an identifier list in CWT format whose signer certificate is issued by an intermediate CA under the revocation anchor of the entity that issued the credential.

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
3. Test case `RP_PP_SM_Revocation_032` passed in the same environment.
4. Every credential presented in this test case references a status list URI from which the Relying Party has not retrieved a status list before.
5. The `status` element of the MSO of every presented credential carries an `identifier_list` entry (`id`, `uri`) that references an identifier list in CWT format (`application/identifierlist+cwt`) served by the Test Status Provider.
6. The identifier list served for each presented credential does not contain the credential's identifier.

## Test Scenario

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents a variant of `default_credential_pid` issued by `PP-I` in a valid Authorization Response, while the referenced identifier list does not contain the credential's identifier, is signed by the status list signer of `PP-I`, and carries in its `x5chain` header that signer certificate and the certificate of the intermediate CA `CA-PP-I-INT` that issued it.

## Expected results

1. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in `default_query_pid`, with the values of `default_credential_pid` issued by `PP-I`. The Test Status Provider has logged a request from the Relying Party for the identifier list.

## Comments

This test case is the positive control for `RP_PP_SM_Revocation_056_UF`. When it fails, that test case cannot produce a meaningful verdict in the same environment.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
