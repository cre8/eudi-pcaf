# RP_WS_SM_IssuerIntegrity_074a_UF

## Objective

Verify that the Relying Party rejects a credential in SD-JWT VC format whose signing certificate is issued by an intermediate CA whose certificate carries a signature that the key of the trust anchor does not verify.

## References

- [RFC5280] section 6.1
- [RFC7515] section 4.1.6
- [SD-JWT VC draft-28] section 2.5
- [HAIP] section 6.1.1
- [RFC5280] section 6.1.3
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-05

## Profile applicability

- Relying Party requests credentials in IETF SD-JWT VC format.

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Technology

- Presentation of a credential in IETF SD-JWT VC format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001a` passed in the same environment.

## Test Scenario

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that it is issued by `PP-I`, whose signing certificate is issued by its intermediate CA `CA-PP-I-INT`.
2. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` issued by `PP-I` that differs from it only in that its `x5c` header carries the certificate of the intermediate CA `CA-PP-I-INT` under the anchor `CA-PP-I` with one bit of the signature value of that certificate flipped, so the signature of the anchor on it does not verify, while its signing certificate is the valid one.
3. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` issued by `PP-I` that differs from it only in that its signing certificate is issued by an intermediate CA whose certificate names the anchor `CA-PP-I` as its issuer, by issuer name and authority key identifier, but is signed with the key of another CA: a self-signed certificate with the subject name of `CA-PP-I` that is not part of `default_trust_configuration_rp`.

## Expected results

1. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in `default_query_pid`, with the values of `default_credential_pid` issued by `PP-I`.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
3. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

Step 1 shows that the Relying Party accepts a PID whose signing certificate is issued by an intermediate CA under a listed anchor, so the defect of the intermediate CA is the only difference in steps 2 and 3.

[RFC5280] section 6.1.3 (a)(1) requires of every certificate of the path, not only of the signing certificate: "The signature on the certificate can be verified using `working_public_key_algorithm`, the `working_public_key`, and the `working_public_key_parameters`." In both steps the signing certificate is validly signed by the intermediate CA and the credential by the signing certificate. In step 2 the certificate of `CA-PP-I-INT` is the valid one with a corrupted signature; in step 3 the intermediate CA certificate names the anchor `CA-PP-I` as its issuer, by issuer name and authority key identifier, and another CA with the subject name of the anchor signed it. `RP_WS_SM_IssuerIntegrity_043a_UF` presents the same two defects in the signing certificate; a Relying Party that verifies only the signature on the first certificate of the chain passes that test case and fails this one.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
