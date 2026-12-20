# RP_WS_DM_CredentialMetadata_005a

## Objective

Verify that the Relying Party accepts a presentation of a PID in SD-JWT VC format that satisfies an option of the `claim_sets` of its credential query, and releases the claims of that option.

## References

- [OpenID4VP] section 6.1, 6.4.1, 8.6
- [CIR 2024/2982 amended] Article 5(2), 5(4), Annex II point (14) OIDFVP-HAIP-GEN-01

## Profile applicability

- Relying Party requests credentials in IETF SD-JWT VC format.
- Relying Party uses `claim_sets` in the credential queries of a DCQL query.

## EUDI-wallet relevancy

EUDI_generic | EUDI_optional

## Technology

- Presentation of a credential in IETF SD-JWT VC format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001a` passed in the same environment.
4. The Relying Party is configured with a variant of `default_query_pid` in SD-JWT VC format whose claims `family_name`, `given_name`, `birthdate` and `nationalities` carry the `id`s `fn`, `gn`, `bd` and `nat`, with `claim_sets` `[["fn", "gn", "bd", "nat"], ["fn", "gn", "bd"]]`.

## Test Scenario

1. Perform a presentation for the variant of `default_query_pid` named in the preconditions in which the Conformance Wallet presents `default_credential_pid`, disclosing the claims of the first option, in a valid Authorization Response.
2. Perform a presentation for the variant of `default_query_pid` named in the preconditions in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that it carries no attribute besides `family_name`, `given_name` and `birthdate`: it has neither `place_of_birth` nor `nationalities`. The Conformance Wallet discloses the claims of the second option, the only one this credential can satisfy.

## Expected results

1. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in the first option of the `claim_sets` of the variant of `default_query_pid` named in the preconditions, with the values of the presented credential.
2. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in the second option of the `claim_sets` of the variant of `default_query_pid` named in the preconditions, with the values of the presented variant.

## Comments

This test case is the positive control of `RP_WS_DM_CredentialMetadata_006a_UF`. A Relying Party that ignores `claim_sets` and expects every claim of the credential query rejects the second step.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
