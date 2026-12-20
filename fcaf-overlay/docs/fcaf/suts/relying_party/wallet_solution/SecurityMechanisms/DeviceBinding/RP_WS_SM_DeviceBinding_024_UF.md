# RP_WS_SM_DeviceBinding_024_UF

## Objective

Verify that the Relying Party rejects a presentation in SD-JWT VC format whose KB-JWT `sd_hash` is computed with a hash algorithm other than the one the `_sd_alg` claim of the credential names.

## References

- [RFC9901] section 4.1.1, 4.3.1, 7.3
- [CIR 2024/2982 amended] Article 5(3), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-05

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

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that the `sd_hash` claim of its KB-JWT is the SHA-384 digest of the presented SD-JWT, while the `_sd_alg` claim of the credential is `sha-256`.

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

[RFC9901] section 4.3.1: "The same hash algorithm as for the Disclosures MUST be used". The digest covers the presented SD-JWT, so a Relying Party that picks the hash algorithm by the length of `sd_hash` accepts. `IssuerIntegrity_054` presents a credential whose `_sd_alg` is `sha-384` with a matching `sd_hash`.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
