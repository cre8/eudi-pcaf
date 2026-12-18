# RP_WS_SM_IssuerIntegrity_073_UF

## Objective

Record whether the Relying Party accepts a credential in SD-JWT VC format whose `typ` header is the media type with its `application/` prefix.

## References

- [SD-JWT VC draft-28] section 2.2.1
- [RFC7515] section 4.1.9
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-05

## Profile applicability

- Relying Party requests credentials in IETF SD-JWT VC format.

## EUDI-wallet relevancy

EUDI_generic | EUDI_undefined

## Technology

- Presentation of a credential in IETF SD-JWT VC format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001a` passed in the same environment.

## Test Scenario

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the `typ` header of its Issuer-signed JWT is `application/dc+sd-jwt`, the media type with its `application/` prefix.

## Expected results

1. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.

## Comments

Informational (catalogue section 8.10): [SD-JWT VC draft-28] section 2.2.1 says of the `typ` header parameter that its "value MUST use `dc+sd-jwt`", which binds the issuer. [RFC7515] section 4.1.9 recommends that producers omit the `application/` prefix and has a recipient that uses the media type "treat it as if "application/" were prepended to any "typ" value not containing a '/'", so both values name the media type `application/dc+sd-jwt`. Neither text says whether a Verifier that compares the value refuses the long form; `RP_WS_SM_IssuerIntegrity_007_UF` presents values that name another type.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
