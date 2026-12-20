# RP_WS_SM_IssuerIntegrity_049a_UF

## Objective

Record whether the Relying Party accepts a credential in SD-JWT VC format whose certificate chain also carries the certificate of the trust anchor.

## References

- [HAIP] section 6.1.1
- [RFC7515] section 4.1.6
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-05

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

## Test Scenario

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that its `x5c` header carries, after the signing certificate, the certificate of the trust anchor `CA-PP-A` that issued it.

## Expected results

1. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.

## Comments

Informational (catalogue section 8.6): [HAIP] section 6.1.1 says "The X.509 certificate of the trust anchor MUST NOT be included in the `x5c` JOSE header of the SD-JWT VC", which binds the party that builds the SD-JWT VC. No sentence of [HAIP], [SD-JWT VC draft-28] or [RFC7515] requires the Relying Party to refuse such a credential; the path still ends in the anchor the Relying Party trusts. `IssuerIntegrity_005_UF` covers a chain that ends in a root the Relying Party does not trust.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
