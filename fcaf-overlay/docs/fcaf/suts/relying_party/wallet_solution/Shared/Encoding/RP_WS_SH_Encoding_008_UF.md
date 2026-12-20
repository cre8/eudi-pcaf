# RP_WS_SH_Encoding_008_UF

## Objective

Verify that the Relying Party rejects a credential in SD-JWT VC format whose Issuer-signed JWT carries a member name twice in its header or in its payload.

## References

- [RFC7515] section 4
- [RFC7519] section 4
- [RFC8259] section 4
- [RFC9901] section 7.1
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01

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

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the header of its Issuer-signed JWT carries the member `alg` twice: first `ES256`, with which it is signed, and last `none`.
2. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the payload of its Issuer-signed JWT carries the member `vct` twice: first the type the request asks for and last `urn:eudi:other:1`, and the JWS is signed over that payload.

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

[RFC7515] section 4 and [RFC7519] section 4 let a parser either reject duplicate member names or use the lexically last one. The last value of each duplicate is the wrong one (`alg` `none`, a `vct` that was not requested), so both conforming behaviours reject the presentation; a parser that keeps the first value accepts it. The Issuer-signed JWT is signed over the header and payload as presented.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
