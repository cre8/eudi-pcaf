# RP_WS_SM_IssuerIntegrity_053_UF

## Objective

Verify that the Relying Party rejects a credential in SD-JWT VC format whose Issuer-signed JWT declares an algorithm that does not fit the key of its signing certificate.

## References

- [RFC9901] section 7.1
- [SD-JWT VC draft-28] section 2.5
- [RFC7518] section 3.4
- [RFC7515] section 5.2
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

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the header of its Issuer-signed JWT declares `alg` `ES384`, and the signature is made with SHA-384 by the P-256 key of the signing certificate, `R` and `S` 32 octets each.

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

[RFC7518] section 3.4 defines `ES384` as ECDSA using P-384 and SHA-384, so the P-256 key of the signing certificate cannot make an `ES384` signature. Unlike the COSE algorithm -35 of `IssuerIntegrity_041_UF`, the JOSE algorithm names its curve, so this is a rejection and not a declared policy.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
