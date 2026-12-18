# RP_WS_MS_ProtocolMessages_005

## Objective

Verify that the Relying Party sends a signed request with response mode `dc_api.jwt` through the W3C Digital Credentials API.

## References

- [OpenID4VP] section A.2, A.3.2, A.3.2.2
- [HAIP] section 5, 5.2
- [ARF] Annex 2, OIA_08, OIA_08a
- [CIR 2024/2982 amended] Article 5(1), Annex II point (14) OIDFVP-HAIP-GEN-01, point (13) OIDFVP-HAIP-SUPPORT-05, clause 6.5.1 OIDFVP-HAIP-API-01

## Profile applicability

- Relying Party supports presentations via the W3C Digital Credentials API.

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Technology

- Presentation via the W3C Digital Credentials API with response mode `dc_api.jwt`.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.

## Test Scenario

1. Start a presentation for `default_query_pid` via the W3C Digital Credentials API and capture the request the Conformance Wallet receives, without answering it.

## Expected results

1. The request uses the protocol `openid4vp-v1-signed` or `openid4vp-v1-multisigned`, and carries `response_type` `vp_token`, `response_mode` `dc_api.jwt` and `expected_origins`. In a multi-signed request `client_id` and `verifier_info` are in the protected header of a signature and not in the payload, the protected header of every signature carries a `client_id`, and no protected header carries a request parameter that belongs in the payload. A `response_uri` is recorded in the check detail, not failed: OpenID4VP 1.0 Appendix A.2 allows additional parameters, which the Wallet MUST ignore (spec review 2026-11-20, catalogue section 8.3).

## Comments

[HAIP] section 5: "The Response type MUST be `vp_token`." [OpenID4VP] Appendix A.3.2.2, for a request in JWS JSON Serialization: `client_id`, `verifier_info` and the parameters of a Client Identifier Prefix "MUST be present only in the protected header of the respective signature object", and "All other request parameters MUST be present in the payload element of the JWS object."

The Conformance Wallet does not answer the requests; the test case checks only what the Relying Party sends.
