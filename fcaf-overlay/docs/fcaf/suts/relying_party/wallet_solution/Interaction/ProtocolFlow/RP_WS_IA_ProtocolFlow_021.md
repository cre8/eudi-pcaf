# RP_WS_IA_ProtocolFlow_021

## Objective

Verify that the Relying Party, when the wallet posts an encryption key in its `wallet_metadata`, returns the signed request object encrypted to that key with algorithms the wallet names.

## References

- [OpenID4VP] section 5.10, 5.10.1, 10
- [RFC9101] section 4, 6.1
- [RFC7519] section 5.2
- [CIR 2024/2982 amended] Article 5(1), Annex II point (14) OIDFVP-HAIP-GEN-01, clause 6.2 OIDFVP-HAIP-SUPPORT-04, clause 6.4.1 OIDFVP-HAIP-REDIRECTS-01

## Profile applicability

- Relying Party supports presentations via redirects.
- Relying Party sets `request_uri_method` to `post`.
- Relying Party encrypts the request object for a wallet that posts an encryption key to `request_uri`.

## EUDI-wallet relevancy

EUDI_generic | EUDI_optional

## Technology

- Presentation via redirects with response mode `direct_post.jwt`.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.

## Test Scenario

1. Start a presentation for `default_query_pid` via redirects; the Conformance Wallet retrieves the request object with an HTTP POST to the `request_uri` that carries a newly generated `wallet_nonce` and a `wallet_metadata` with a public encryption key in `jwks` (EC, P-256, `alg` `ECDH-ES`), `request_object_encryption_alg_values_supported` `["ECDH-ES"]` and `request_object_encryption_enc_values_supported` `["A128GCM", "A256GCM"]`, without answering the request.

## Expected results

1. The answer at `request_uri` is a JWE in compact serialization whose `alg` and `enc` are among the `request_object_encryption_alg_values_supported` and `request_object_encryption_enc_values_supported` of the wallet metadata (`ECDH-ES`; `A128GCM`, `A256GCM`), which decrypts with the key of the `jwks` of the wallet metadata, whose plaintext is the signed request object, and whose `cty` header is `JWT`.

## Comments

[OpenID4VP] section 5.10: "If the Wallet requires the Verifier to encrypt the Request Object, it SHOULD use the `jwks` parameter within the `wallet_metadata` parameter to pass public encryption keys"; section 5.10.1: the answer is "a signed, optionally encrypted, request object as defined in [RFC9101]". Encrypting is the choice of the Relying Party, which the ICS item RP.P.20 declares; this test case checks that a Relying Party that encrypts does it so that the wallet can read the request. [RFC9101] section 4: "the JWT MUST be signed, then encrypted"; [RFC7519] section 5.2: for a Nested JWT the `cty` header parameter "MUST be present; in this case, the value MUST be "JWT"".

The request object inside the JWE is checked like any other by the test cases of `RP_WS_MS` and `RP_WS_SM_RpIntegrity`, which retrieve it without an encryption key. The Conformance Wallet names its encryption algorithms with the metadata parameters of [RFC9101] section 4, since [OpenID4VP] section 10 names none of its own for the request object.

The Conformance Wallet does not answer the requests; the test case checks only what the Relying Party sends.
