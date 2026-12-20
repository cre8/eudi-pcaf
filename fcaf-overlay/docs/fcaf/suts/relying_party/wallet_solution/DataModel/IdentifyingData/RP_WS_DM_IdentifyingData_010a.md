# RP_WS_DM_IdentifyingData_010a

## Objective

Verify that the Relying Party releases a claim of a credential in SD-JWT VC format whose name is a URI.

## References

- [RFC7519] section 4.2
- [OpenID4VP] section 7.1
- [CIR 2024/2982 amended] Article 5(2), 5(4), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-05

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
4. The Relying Party is configured with a variant of `default_query_pid` in SD-JWT VC format that requests only the claim `https://rp-conformance.example/claims/membership_number` (a claims path with that one element).

## Test Scenario

1. Perform a presentation for the variant of `default_query_pid` named in the preconditions in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that it also carries the selectively disclosable claim `https://rp-conformance.example/claims/membership_number`, a claim name that is a URI, with the value `M-4711`.

## Expected results

1. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in the variant of `default_query_pid` named in the preconditions, with the values of the presented variant. The released value is `M-4711`, under the claim name as the credential carries it.

## Comments

The name contains the characters `:`, `/` and `.`: a Relying Party that reads a claims path element as a path of its own, or normalises it as a URL, does not find the claim.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
