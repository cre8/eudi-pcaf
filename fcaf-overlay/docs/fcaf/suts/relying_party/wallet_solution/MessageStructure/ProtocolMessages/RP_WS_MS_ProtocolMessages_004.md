# RP_WS_MS_ProtocolMessages_004

## Objective

Verify that a `state` the Relying Party uses is fresh and unguessable, and that a request for a presentation without holder binding carries one.

## References

- [OpenID4VP] section 5.2, 5.3, 14.3.2
- [CIR 2024/2982 amended] Article 5(1), Annex II point (14) OIDFVP-HAIP-GEN-01, clause 6.2 OIDFVP-HAIP-SUPPORT-04, clause 6.4.1 OIDFVP-HAIP-REDIRECTS-01

## Profile applicability

- Relying Party supports presentations via redirects.

## EUDI-wallet relevancy

EUDI_generic | EUDI_optional

## Technology

- Presentation via redirects with response mode `direct_post.jwt`.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.

## Test Scenario

1. Start 20 presentations for `default_query_pid` via redirects and capture the requests the Conformance Wallet receives, without answering them.

## Expected results

1. If the requests carry a `state`, each one is at least 22 characters from the base64url alphabet (at least 128 bits), and no two requests carry the same `state`. A request whose DCQL query sets `require_cryptographic_holder_binding` to false for a credential query carries a `state`.

## Comments

[OpenID4VP] section 5.3: the Verifier MUST include a `state` "if at least one Presentation without Holder Binding is requested and unless the Digital Credentials API is used", since without a holder binding proof the `nonce` does not return in the response. `default_query_pid` requires holder binding, so this part of the rule applies to a Relying Party whose own configuration of the query does not.

The Conformance Wallet does not answer the requests; the test case checks only what the Relying Party sends.
