# RP_WS_DM_IdentifyingData_015a

## Objective

Verify that the Relying Party releases every element of an array that a claims path with `null` selects from a PID in SD-JWT VC format.

## References

- [OpenID4VP] section 7.1.1
- [RFC9901] section 4.2.2, 7.1
- [CIR 2024/2982 amended] Article 5(2), 5(4), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-05

## Profile applicability

- Relying Party requests credentials in IETF SD-JWT VC format.
- Relying Party uses `null` in a claims path of a DCQL query.

## EUDI-wallet relevancy

EUDI_generic | EUDI_optional

## Technology

- Presentation of a credential in IETF SD-JWT VC format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001a` passed in the same environment.
4. The Relying Party is configured with a variant of `default_query_pid` in SD-JWT VC format that requests only the elements of the claim `nationalities` (claims path `["nationalities", null]`).

## Test Scenario

1. Perform a presentation for the variant of `default_query_pid` named in the preconditions in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that its `nationalities` array holds two elements (`DE`, `FR`), each selectively disclosable by itself within the disclosure of `nationalities`, and the SD-JWT carries the disclosures of both elements.

## Expected results

1. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in the variant of `default_query_pid` named in the preconditions, with the values of the presented variant. It releases `nationalities` as the array of the strings `DE` and `FR`, in that order.

## Comments

This test case is the positive control of `RP_WS_DM_IdentifyingData_017a_UF`.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
