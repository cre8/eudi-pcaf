# RP_WS_SM_IssuerIntegrity_071

## Objective

Record how the Relying Party handles a credential in SD-JWT VC format that carries no `iss` claim.

## References

- [SD-JWT VC draft-28] section 2.2.2.3, 2.5
- [HAIP] section 6.1.1
- [RFC9901] section 7.1, 9.7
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

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that its Issuer-signed JWT carries no `iss` claim.

## Expected results

1. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.

## Comments

Informational (catalogue section 8.12). The `iss` claim is optional ([SD-JWT VC draft-28] section 2.2.2.3), and the key that verifies the Issuer-signed JWT is that of the certificate in `x5c` ([HAIP] section 6.1.1), whose subject is then the issuer of the credential ([SD-JWT VC draft-28] section 2.5). A Relying Party that compares `iss` with the signing certificate (ICS RP.P.13) has nothing to compare here, and one that takes the issuer from the certificate accepts the credential.

These clauses bind the issuer and say where the key comes from; none requires a Verifier to accept a credential without `iss`. [RFC9901] section 9.7 leaves to the Verifier which claims it deems "necessary for checking the validity of an SD-JWT in the given context", as for a credential without `exp` or `iat` (`RP_WS_SM_Validity_025`), so a Relying Party that requires `iss` and rejects conforms as well. The outcome is recorded.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
