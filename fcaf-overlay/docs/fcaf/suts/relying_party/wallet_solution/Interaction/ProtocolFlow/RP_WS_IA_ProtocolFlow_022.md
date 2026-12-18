# RP_WS_IA_ProtocolFlow_022

## Objective

Verify that the Relying Party ignores a parameter of the POST to `request_uri` and a member of the `wallet_metadata` that it does not recognise.

## References

- [OpenID4VP] section 5.10, 10.1
- [CIR 2024/2982 amended] Article 5(1), Annex II point (14) OIDFVP-HAIP-GEN-01, clause 6.2 OIDFVP-HAIP-SUPPORT-04, clause 6.4.1 OIDFVP-HAIP-REDIRECTS-01

## Profile applicability

- Relying Party supports presentations via redirects.
- Relying Party sets `request_uri_method` to `post`.

## EUDI-wallet relevancy

EUDI_generic | EUDI_optional

## Technology

- Presentation via redirects with response mode `direct_post.jwt`.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.

## Test Scenario

1. Start a presentation for `default_query_pid` via redirects; the Conformance Wallet retrieves the request object with an HTTP POST to the `request_uri` that carries `wallet_metadata`, a newly generated `wallet_nonce`, the additional form parameter `rp_conformance_unknown` and, in `wallet_metadata`, the additional member `rp_conformance_unknown`, without answering the request.

## Expected results

1. The `request_uri` answers the POST with a signed request object that carries the posted `wallet_nonce`, as it answers a POST without the unknown parameter and member.

## Comments

[OpenID4VP] section 5.10: "Additional parameters MAY be defined and used in the request to the Request URI Endpoint. The Verifier MUST ignore any unrecognized parameters." Section 10.1 says the same of additional Wallet metadata parameters. A Relying Party that refuses the POST returns no request object, which fails the check; `RP_WS_IA_ProtocolFlow_003` is the same POST without the unknown parameter and member.

The Conformance Wallet does not answer the requests; the test case checks only what the Relying Party sends.
