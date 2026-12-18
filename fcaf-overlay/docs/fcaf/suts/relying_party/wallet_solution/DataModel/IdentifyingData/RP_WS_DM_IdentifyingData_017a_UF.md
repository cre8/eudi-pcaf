# RP_WS_DM_IdentifyingData_017a_UF

## Objective

Verify that the Relying Party rejects a presentation of a PID in SD-JWT VC format that discloses no element of the array a claims path with `null` selects.

## References

- [OpenID4VP] section 6.4, 7.1.1, 8.6
- [RFC9901] section 7.1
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
3. Test case `RP_WS_DM_IdentifyingData_015a` passed in the same environment.
4. The Relying Party is configured with a variant of `default_query_pid` in SD-JWT VC format that requests only the elements of the claim `nationalities` (claims path `["nationalities", null]`).

## Test Scenario

1. Perform a presentation for the variant of `default_query_pid` named in the preconditions in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that its `nationalities` array holds two elements (`DE`, `FR`), each selectively disclosable by itself within the disclosure of `nationalities`, and the presented SD-JWT carries the disclosure of `nationalities` without the disclosure of either element, so the disclosed array is empty.

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

The presentation discloses the claim `nationalities` and withholds both of its elements, so the array is empty and the claims path selects nothing. A presentation that withholds one of two elements cannot be told from a credential with one nationality, so only the empty selection is tested. The credential is that of `RP_WS_DM_IdentifyingData_015a` without the disclosures of the elements.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
