# RP_WS_SH_Encoding_012_UF

## Objective

Verify that the Relying Party rejects an Authorization Response whose JWE decrypts to a plaintext that is not the UTF-8 encoding of a JSON object, and does not release altered attributes from one that starts with a byte order mark.

## References

- [RFC7519] section 7.2
- [RFC8259] section 2, 8.1
- [OpenID4VP] section 8.3
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01

## Profile applicability

None

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001a` or `RP_WS_IA_MainInteraction_001b` passed in the same environment for the presentation flow of this test case.

## Test Scenario

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that the plaintext of its JWE is not JSON: it is the valid payload without its closing brace.
2. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that the plaintext of its JWE is a JSON array whose only element is the valid payload object.
3. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that the plaintext of its JWE additionally contains the member `foo`, whose string value holds the bytes C3 28, which are not valid UTF-8.
4. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that the plaintext of its JWE starts with a byte order mark (the bytes EF BB BF) before the JSON object.

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
3. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
4. Either the Relying Party rejects the presentation (its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx), or it accepts the presentation and releases exactly the attributes requested in `default_query_pid`, with the issuer-signed values of `default_credential_pid`.

## Comments

The JWE itself is valid in every step: it is encrypted to the key of the request, and its authentication tag covers the plaintext as sent. The member `foo` of the third step is the one `RP_WS_SM_SessionEncryption_012` shows to be ignored when its value is valid.

For the byte order mark both outcomes pass: [RFC8259] section 8.1 forbids adding one and lets a parser ignore it "rather than treating it as an error". A Relying Party that accepts releases exactly the attributes of the credential.

The credential format does not affect this test case; use `default_credential_pid` in a format the Relying Party requests.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
