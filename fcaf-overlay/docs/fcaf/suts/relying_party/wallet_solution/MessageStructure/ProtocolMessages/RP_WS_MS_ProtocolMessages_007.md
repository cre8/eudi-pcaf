# RP_WS_MS_ProtocolMessages_007

## Objective

Verify that the request object of the Relying Party carries no parameter that a request object must not carry: no `request` or `request_uri`, and no `scope` that represents a DCQL query besides the `dcql_query`.

## References

- [RFC9101] section 4
- [OpenID4VP] section 5.1, 8.5
- [CIR 2024/2982 amended] Article 5(1), Annex II point (14) OIDFVP-HAIP-GEN-01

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

1. The request object has no `request` and no `request_uri` member, and no `scope` member whose value represents a DCQL query besides `dcql_query`.

## Comments

[RFC9101] section 4: "`request` and `request_uri` parameters MUST NOT be included in Request Objects." [OpenID4VP] section 5.1: "Either a `dcql_query` or a `scope` parameter representing a DCQL Query MUST be present in the Authorization Request, but not both"; a Wallet answers a request with both with the error `invalid_request` (section 8.5).

Which `scope` values represent a DCQL query is agreed outside the request ([OpenID4VP] section 5.5: "Such a scope parameter value MUST be an alias for a well-defined DCQL query"), and the Conformance Wallet defines no such alias. A `scope` with another value besides `dcql_query` (for example `openid`) is therefore reported in the detail of the check and not judged: the clause does not forbid it.

The Conformance Wallet does not answer the requests; the test case checks only what the Relying Party sends.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
