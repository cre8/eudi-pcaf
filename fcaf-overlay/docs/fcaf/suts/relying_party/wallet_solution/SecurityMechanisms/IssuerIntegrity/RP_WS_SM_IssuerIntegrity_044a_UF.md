# RP_WS_SM_IssuerIntegrity_044a_UF

## Objective

Verify that the Relying Party rejects a credential in SD-JWT VC format whose certificate path is longer than the path length constraint of an intermediate CA allows.

## References

- [RFC5280] section 6.1
- [RFC7515] section 4.1.6
- [SD-JWT VC draft-28] section 2.5
- [HAIP] section 6.1.1
- [RFC5280] section 4.2.1.9, 6.1.4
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

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` issued by `PP-I` that differs from it only in that its signing certificate is issued by an intermediate CA `CA-PP-I-SUB`, which is issued by an intermediate CA `CA-PP-I-INT2` under the anchor `CA-PP-I`, and its `x5c` header carries the signing certificate, `CA-PP-I-SUB` and `CA-PP-I-INT2`, in this order; the path length constraints allow the path (anchor 2, `CA-PP-I-INT2` 1, `CA-PP-I-SUB` 0).
2. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` issued by `PP-I` that differs from it only in that its signing certificate is issued by a CA certificate that the intermediate CA `CA-PP-I-INT` issued, although the path length constraint of `CA-PP-I-INT` is 0, and its `x5c` header carries the signing certificate, that CA certificate and `CA-PP-I-INT`.

## Expected results

1. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in `default_query_pid`, with the values of `default_credential_pid` issued by `PP-I`.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

Step 1 shows that the Relying Party accepts a path with two intermediate CA certificates under the anchor `CA-PP-I`, which allows two. In step 2 the second CA certificate is issued by `CA-PP-I-INT`, whose `pathLenConstraint` is 0, so that constraint is the only one the path exceeds ([RFC5280] section 6.1.4 (l) and (m)). The constraint of the anchor is not the subject: [RFC5280] section 6.2 leaves an implementation free to process or ignore the extensions of a self-signed trust anchor certificate.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
