# RP_WS_SM_DeviceBinding_021_UF

## Objective

Verify that the Relying Party rejects a credential in SD-JWT VC format whose `cnf` claim gives it no usable key: no `jwk` member, or a `jwk` that is not a point on its curve.

## References

- [RFC7800] section 3.2
- [HAIP] section 6.1
- [RFC9901] section 7.3
- [SD-JWT VC draft-28] section 2.4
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

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that its `cnf` claim has no `jwk` member: it carries only `kid` with the JWK SHA-256 thumbprint of the key of the Conformance Wallet.
2. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the `jwk` member of its `cnf` claim holds coordinates `x` and `y` that are not a point on P-256.

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

The Conformance Wallet appends a KB-JWT signed with its own key, as for a valid credential. [RFC9901] section 7.3 step 5a determines the public key of the Holder from the SD-JWT; with a `kid` alone ([HAIP] section 6.1 puts the key in `cnf.jwk`) or with coordinates that are no point on P-256 there is no key the KB-JWT can be verified with. `DeviceBinding_007a_UF` covers a credential without `cnf`.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
