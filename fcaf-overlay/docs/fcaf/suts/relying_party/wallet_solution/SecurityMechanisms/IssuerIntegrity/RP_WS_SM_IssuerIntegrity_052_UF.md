# RP_WS_SM_IssuerIntegrity_052_UF

## Objective

Verify that the Relying Party rejects a credential in SD-JWT VC format whose Issuer-signed JWT is not a well-formed JWS in compact serialization: a padded signature segment, two or four segments, or a header without `alg`.

## References

- [RFC7515] section 2, 4.1.1, 5.2, 7.1
- [RFC9901] section 7.1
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

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the signature segment of its Issuer-signed JWT is the valid signature in base64url with the padding characters `==` appended.
2. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that its Issuer-signed JWT consists of two segments only, the header and the payload, without the second `.` and without a signature.
3. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that its Issuer-signed JWT consists of four segments: the valid header, payload and signature, followed by `.` and a fourth segment `AAAA`.
4. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the header of its Issuer-signed JWT has no `alg` member, while the JWS is signed with `ES256` by the key of the signing certificate over that header.

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
3. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
4. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

[RFC7515] section 2 defines base64url "with all trailing '=' characters omitted", and section 5.2 decodes each segment "following the restriction that no line breaks, whitespace, or other additional characters have been used"; section 7.1 defines the compact serialization as three segments, and section 4.1.1 requires the `alg` header parameter. In steps 1 and 4 the signature itself is valid, so a Relying Party that decodes leniently, or assumes `ES256`, accepts.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
