# RP_WS_MS_ProtocolMessages_001

## Objective

Verify that the Relying Party passes its Authorization Request by reference: the invocation URI carries only the Client Identifier and the `request_uri`.

## References

- [HAIP] section 5.1
- [RFC9101] section 5.2
- [OpenID4VP] section 5
- [CIR 2024/2982 amended] Article 5(1), Annex II point (14) OIDFVP-HAIP-GEN-01, clause 6.2 OIDFVP-HAIP-SUPPORT-04, clause 6.4.1 OIDFVP-HAIP-REDIRECTS-01

## Profile applicability

- Relying Party supports presentations via redirects.

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Technology

- Presentation via redirects with response mode `direct_post.jwt`.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.

## Test Scenario

1. Start a presentation for `default_query_pid` via redirects and capture the request the Conformance Wallet receives, without answering it.

## Expected results

1. The invocation URI carries `client_id` and `request_uri`, optionally `request_uri_method` with the value `get` or `post` in lower case, and no other request parameter, and the `request_uri` is an https URL.

## Comments

[OpenID4VP] section 5.1 defines "Two case-sensitive valid values" of `request_uri_method`, `get` and `post`; a Wallet answers another value with the error `invalid_request_uri_method` (section 8.5).

The Conformance Wallet does not answer the requests; the test case checks only what the Relying Party sends.
