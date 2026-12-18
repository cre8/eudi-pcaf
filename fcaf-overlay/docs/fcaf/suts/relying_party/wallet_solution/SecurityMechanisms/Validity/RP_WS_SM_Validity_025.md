# RP_WS_SM_Validity_025

## Objective

Record how the Relying Party handles a credential in SD-JWT VC format that carries no expiration time, or no issuance time.

## References

- [RFC9901] section 9.7
- [RFC9901] section 7.1
- [SD-JWT VC draft-28] section 2.2.2.3
- [OpenID4VP] section 8.6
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

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that its Issuer-signed JWT has no `exp` claim.
2. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that its Issuer-signed JWT has no `iat` claim.

## Expected results

1. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.
2. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.

## Comments

Informational (catalogue section 8.7): [SD-JWT VC draft-28] section 2.2.2.3 makes `exp` and `iat` optional. [RFC9901] section 7.1 step 6 requires rejection only "If a required validity-controlling claim is missing (see Section 9.7)", and section 9.7 leaves to the Verifier which claims it deems "necessary for checking the validity of an SD-JWT in the given context". No specification read names `exp` or `iat` as a claim the Relying Party must require of a PID. In step 1 the credential keeps its status reference, so its revocation status can still be checked; in step 2 it keeps `nbf` and `exp`, so its validity period is the one of the valid credential.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
