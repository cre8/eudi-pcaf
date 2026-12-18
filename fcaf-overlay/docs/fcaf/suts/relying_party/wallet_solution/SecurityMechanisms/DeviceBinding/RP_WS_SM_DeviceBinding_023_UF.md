# RP_WS_SM_DeviceBinding_023_UF

## Objective

Verify that the Relying Party rejects a presentation in SD-JWT VC format whose KB-JWT lacks the `iat` claim or the `sd_hash` claim.

## References

- [RFC9901] section 4.3, 7.3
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

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that its KB-JWT has no `iat` claim.
2. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that its KB-JWT has no `sd_hash` claim.

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

[RFC9901] section 4.3 requires both claims in the payload of a KB-JWT, and section 7.3 steps 5e and 5g check them. Without `sd_hash` the KB-JWT is not bound to the presented SD-JWT; without `iat` its age is unknown. `SessionBinding_001_UF` and `_002_UF` cover a KB-JWT without `nonce` or `aud`.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
