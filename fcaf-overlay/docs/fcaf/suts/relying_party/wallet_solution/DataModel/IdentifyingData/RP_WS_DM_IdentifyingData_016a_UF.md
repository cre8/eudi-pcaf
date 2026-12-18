# RP_WS_DM_IdentifyingData_016a_UF

## Objective

Verify that the Relying Party rejects a presentation of a PID in SD-JWT VC format that does not disclose the array element a claims path with an index selects.

## References

- [OpenID4VP] section 6.4, 7.1.1, 8.6
- [RFC9901] section 7.1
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
3. Test case `RP_WS_DM_IdentifyingData_014a` passed in the same environment.
4. The Relying Party is configured with a variant of `default_query_pid` in SD-JWT VC format that requests only the first element of the claim `nationalities` (claims path `["nationalities", 0]`).

## Test Scenario

1. Perform a presentation for the variant of `default_query_pid` named in the preconditions in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the one element of its `nationalities` array (`DE`) is selectively disclosable by itself, within the disclosure of `nationalities`, and the presented SD-JWT carries the disclosure of `nationalities` without the disclosure of that element, so the disclosed array is empty.

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

The presentation discloses the claim `nationalities` and withholds its element: the digest of the element stays in the array, and a recipient removes it ([RFC9901] section 7.1), so the array is empty and the claims path selects nothing ([OpenID4VP] section 7.1.1: "If the set of elements currently selected is empty, abort processing and return an error"). The credential is that of `RP_WS_DM_IdentifyingData_014a` without the disclosure of the element.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
