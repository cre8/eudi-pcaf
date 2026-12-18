# RP_WS_DM_CredentialMetadata_006b_UF

## Objective

Verify that the Relying Party rejects a presentation of a PID in mdoc format that satisfies no option of the `claim_sets` of its credential query.

## References

- [OpenID4VP] section 6.1, 6.4.1, 8.6
- [CIR 2024/2982 amended] Article 5(2), 5(4), Annex II point (14) OIDFVP-HAIP-GEN-01

## Profile applicability

- Relying Party requests credentials in ISO/IEC 18013-5 mdoc format.
- Relying Party uses `claim_sets` in the credential queries of a DCQL query.

## EUDI-wallet relevancy

EUDI_generic | EUDI_optional

## Technology

- Presentation of a credential in ISO/IEC 18013-5 mdoc format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_DM_CredentialMetadata_005b` passed in the same environment.
4. The Relying Party is configured with a variant of `default_query_pid` in mdoc format whose claims `family_name`, `given_name`, `birth_date` and `nationality` carry the `id`s `fn`, `gn`, `bd` and `nat`, with `claim_sets` `[["fn", "gn", "bd", "nat"], ["fn", "gn", "bd"]]`.

## Test Scenario

1. Perform a presentation for the variant of `default_query_pid` named in the preconditions in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that the Conformance Wallet does not disclose the requested attribute `family_name`: the SD-JWT VC carries no disclosure of it, the mdoc no `IssuerSignedItem` for it, while it discloses the other claims of the first option.

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

Both options contain `family_name`, so a presentation without it satisfies neither ([OpenID4VP] section 6.4.1: "If the Wallet cannot satisfy any of the options, it MUST NOT return any claims"; section 8.6: the Verifier checks that the presentations satisfy the requirements of its request). A Relying Party that treats every claim as optional once `claim_sets` is present accepts it.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
