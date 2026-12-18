# RP_WS_MS_Metadata_005

## Objective

Verify that the request of the Relying Party carries its metadata in `client_metadata`, as a JSON object.

## References

- [OpenID4VP] section 5.1, 11.1
- [CIR 2024/2982 amended] Article 5(1), Annex II point (14) OIDFVP-HAIP-GEN-01, clause 6.3.2.2 OIDFVP-HAIP-COMMON-REQ-RO-18, OIDFVP-HAIP-COMMON-REQ-RO-19, OIDFVP-HAIP-COMMON-REQ-RO-20, OIDFVP-HAIP-COMMON-REQ-RO-21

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

1. The request object has a `client_metadata` member that is a JSON object, not the string of its JSON serialisation. Verifier metadata that the request object carries as members of its own, outside `client_metadata`, is recorded in the check detail.

## Comments

[OpenID4VP] section 5.1: `client_metadata` is "A JSON object containing the Verifier metadata values". The JSON serialisation as a string is the form of an object-valued parameter in a URL query, not in a request object. `jwks`, `encrypted_response_enc_values_supported` or `vp_formats_supported` as members of the request object itself are parameters a Wallet does not know and ignores (section 5), so a request that carries them only there carries no metadata; `RP_WS_MS_Metadata_001`, `_002` and `_004` then cannot be evaluated either.

The Conformance Wallet does not answer the requests; the test case checks only what the Relying Party sends.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
