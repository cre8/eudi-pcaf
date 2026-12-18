# RP_WS_SM_IssuerIntegrity_007_UF

## Objective

Verify that the Relying Party rejects a credential in SD-JWT VC format whose type header is not `dc+sd-jwt`.

## References

- [SD-JWT VC draft-28] section 2.2.1
- [HAIP] section 5.3.2
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-05

## Profile applicability

- Relying Party requests credentials in IETF SD-JWT VC format.

## EUDI-wallet relevancy

EUDI_specific | EUDI_required

## Technology

- Presentation of a credential in IETF SD-JWT VC format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001a` passed in the same environment.

## Test Scenario

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the header of its Issuer-signed JWT has no `typ` member.
2. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the `typ` header of its Issuer-signed JWT is `JWT`.
3. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the `typ` header of its Issuer-signed JWT is the former media type `vc+sd-jwt`.

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
3. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

[SD-JWT VC draft-28] section 2.2.1: "The typ value MUST use dc+sd-jwt." Drafts up to 18 asked that both `vc+sd-jwt` and `dc+sd-jwt` be accepted for a transitional period (draft 13, section 3.2.1: "it is RECOMMENDED that Verifiers and Holders accept both"). Draft 19 removed that note, and draft 28, which this test suite follows, does not have it, so step 3 expects a rejection as steps 1 and 2 do.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
