# RP_WS_SM_DeviceBinding_014

## Objective

Verify that the Relying Party accepts a credential in SD-JWT VC format whose `cnf.jwk` carries only the required JWK members.

## References

- [RFC7800] section 3.2
- [SD-JWT VC draft-28] section 2.2.2.3
- [HAIP] section 6.1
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

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the `jwk` member of its `cnf` claim carries only the members `kty`, `crv`, `x` and `y`.

## Expected results

1. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in `default_query_pid`, with the values of `default_credential_pid`.

## Comments

The OIDF verifier test module `oid4vp-1final-verifier-minimal-cnf-jwk` covers the same objective.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
