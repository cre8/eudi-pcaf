# RP_WS_SM_IssuerIntegrity_048b_UF

## Objective

Record whether the Relying Party accepts a credential in mdoc format whose certificate chain carries its CA certificates in the wrong order.

## References

- [RFC9360] section 2
- [ISO/IEC 18013-5] section 9.1.2.4 (not verified)
- [RFC5280] section 6.1
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-04

## Profile applicability

- Relying Party requests credentials in ISO/IEC 18013-5 mdoc format.

## EUDI-wallet relevancy

EUDI_generic | EUDI_optional

## Technology

- Presentation of a credential in ISO/IEC 18013-5 mdoc format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001b` passed in the same environment.

## Test Scenario

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` issued by `PP-I` that differs from it only in that its signing certificate is issued by an intermediate CA `CA-PP-I-SUB`, which is issued by an intermediate CA `CA-PP-I-INT2` under the anchor `CA-PP-I`, and its `x5chain` carries the signing certificate, `CA-PP-I-SUB` and `CA-PP-I-INT2`, in this order; the path length constraints allow the path (anchor 2, `CA-PP-I-INT2` 1, `CA-PP-I-SUB` 0).
2. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` issued by `PP-I` that differs from it only in that its signing certificate is issued by an intermediate CA `CA-PP-I-SUB`, which is issued by an intermediate CA `CA-PP-I-INT2` under the anchor `CA-PP-I`, and its `x5chain` carries the signing certificate first, then `CA-PP-I-INT2` and last `CA-PP-I-SUB`: the two CA certificates in the reverse of the order in which they certify each other.

## Expected results

1. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in `default_query_pid`, with the values of `default_credential_pid` issued by `PP-I`.
2. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.

## Comments

Step 1 presents the same path in the right order. Informational (catalogue section 8.6): [RFC9360] section 2 describes `x5chain` as ordered from the end-entity certificate to the certificate that signed it, and [RFC5280] section 6.1 validates a path that is given in order. No sentence found forbids a Relying Party to sort the certificates it received into a path before it validates it; the signing certificate stays the first one.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
