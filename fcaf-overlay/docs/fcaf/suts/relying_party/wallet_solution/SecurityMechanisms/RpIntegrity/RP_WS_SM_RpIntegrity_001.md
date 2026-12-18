# RP_WS_SM_RpIntegrity_001

## Objective

Verify that the request object of the Relying Party is a JWS of type `oauth-authz-req+jwt` with an agreed algorithm that verifies with the leaf certificate it carries.

## References

- [OpenID4VP] section 5
- [HAIP] section 5, 7
- [RFC9101] section 10.8
- [RFC7518] section 3.4
- [ARF] Annex 2, OIA_03
- [CIR 2024/2982 amended] Article 3(1), 3(3), Annex II point (14) OIDFVP-HAIP-GEN-01, point (16) OIDFVP-HAIP-COMMON-REQ-RO-23, clause 6.4.2 OIDFVP-HAIP-REDIRECTS_RO-01, OIDFVP-HAIP-REDIRECTS_RO-02

## Profile applicability

None

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.

## Test Scenario

1. Start a presentation for `default_query_pid` and capture the request the Conformance Wallet receives, without answering it.

## Expected results

1. The request object has `typ` `oauth-authz-req+jwt` and `alg` `ES256`, `ES384` or `ES512`, and its signature verifies with the first certificate in `x5c`, whose key is on the curve of that algorithm (P-256, P-384 or P-521). In a multi-signed request through the W3C Digital Credentials API, every signature whose protected header carries `x5c` verifies with the first certificate of that `x5c`; a signature without `x5c`, for another Client Identifier Prefix, is recorded in the check detail.

## Comments

[OpenID4VP] section 5 requires the `typ` header parameter with the value `oauth-authz-req+jwt` and forbids a Wallet to process a request object whose `typ` does not have that value. The long form `application/oauth-authz-req+jwt` names the same media type ([RFC7515] section 4.1.9) but is not that value, so it does not pass.

The Conformance Wallet does not answer the requests; the test case checks only what the Relying Party sends.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
