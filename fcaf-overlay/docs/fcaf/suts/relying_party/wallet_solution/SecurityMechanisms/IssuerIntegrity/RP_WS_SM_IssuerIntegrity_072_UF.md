# RP_WS_SM_IssuerIntegrity_072_UF

## Objective

Record whether the Relying Party accepts a credential in SD-JWT VC format whose `iss` claim is not a string.

## References

- [RFC7519] section 4.1.1
- [SD-JWT VC draft-28] section 2.2.2.3
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-05

## Profile applicability

- Relying Party requests credentials in IETF SD-JWT VC format.

## EUDI-wallet relevancy

EUDI_generic | EUDI_optional

## Technology

- Presentation of a credential in IETF SD-JWT VC format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001a` passed in the same environment.

## Test Scenario

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that its `iss` claim is the number `1` instead of a string.

## Expected results

1. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.

## Comments

[RFC7519] section 4.1.1 defines the value of `iss` as a string and leaves the processing of the claim to the application; no clause was found that requires a Relying Party to refuse a credential for it (catalogue section 8.9). A Relying Party that compares `iss` with the signing certificate (ICS RP.P.13) refuses it because the certificate names another value.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
