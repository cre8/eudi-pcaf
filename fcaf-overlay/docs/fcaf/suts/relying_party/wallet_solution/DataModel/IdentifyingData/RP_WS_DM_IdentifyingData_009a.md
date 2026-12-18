# RP_WS_DM_IdentifyingData_009a

## Objective

Verify that the Relying Party releases a requested attribute of a PID in SD-JWT VC format that the credential carries as a plain claim, not as a selectively disclosable one.

## References

- [RFC9901] section 4.1, 7.1
- [OpenID4VP] section 6.4, 7.1
- [CIR 2024/2982 amended] Article 5(2), 5(4), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-05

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

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that its `family_name` is a plain claim of the Issuer-signed JWT instead of a selectively disclosable one.

## Expected results

1. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in `default_query_pid`, with the values of the presented variant.

## Comments

Which claims an issuer makes selectively disclosable is its choice ([RFC9901] section 4.1); a claims path selects a claim of the processed payload wherever its value came from.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
