# RP_WS_UC_Presentation_014b

## Objective

Verify that the Relying Party accepts two presentations in mdoc format for a credential query that sets `multiple` to `true`.

## References

- [OpenID4VP] section 6.1, 8.1, 8.6
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-04

## Profile applicability

- Relying Party requests credentials in ISO/IEC 18013-5 mdoc format.
- Relying Party sets `multiple` to `true` in a credential query of a DCQL query.

## EUDI-wallet relevancy

EUDI_generic | EUDI_optional

## Technology

- Presentation of a credential in ISO/IEC 18013-5 mdoc format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001b` passed in the same environment.
4. The Relying Party is configured with a variant of `default_query_pid` in mdoc format that differs from it only in that its credential query sets `multiple` to `true`.

## Test Scenario

1. Perform a presentation for the variant of `default_query_pid` named in the preconditions in which the Conformance Wallet presents, in a valid Authorization Response, two credentials for the credential query `pid`: `default_credential_pid` and a second PID of the same person, with the same attribute values, issued by `PP-B`. The entry `pid` of the `vp_token` is an array of the two presentations.

## Expected results

1. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in the variant of `default_query_pid` named in the preconditions, with the values of the presented credentials, which are the same in both.

## Comments

[OpenID4VP] section 8.1: "When `multiple` is omitted, or set to `false`, the array MUST contain only one Presentation"; with `multiple` `true` it may hold several. `RP_WS_UC_Presentation_005` presents two for a credential query without `multiple`.

Both PIDs are valid, bound to the same Wallet Unit key, and each references a status list of its own. How a Relying Party reports two credentials of one credential query to its relying service is its own matter, so both carry the same attribute values.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
