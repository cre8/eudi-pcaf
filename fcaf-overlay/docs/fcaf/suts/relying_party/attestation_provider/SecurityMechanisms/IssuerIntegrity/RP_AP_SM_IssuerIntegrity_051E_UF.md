# RP_AP_SM_IssuerIntegrity_051E_UF

## Objective

Verify that the Relying Party rejects a non-qualified EAA in SD-JWT VC format whose Issuer-signed JWT has an empty signature while its header keeps the signature algorithm.

## References

- [RFC7515] section 2, 4.1.1, 5.2, 7.1
- [RFC9901] section 7.1
- [SD-JWT VC draft-28] section 2.5
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-05

## Profile applicability

- Relying Party requests credentials in IETF SD-JWT VC format.
- Relying Party requests non-qualified EAAs.

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Technology

- Presentation of a credential in IETF SD-JWT VC format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_004a` passed in the same environment.

## Test Scenario

1. Perform a presentation for `default_query_eaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_eaa` that differs from it only in that the signature of its Issuer-signed JWT is empty: the JWS ends with the `.` after the payload, while the header keeps `alg` `ES256` and `x5c`.

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

This test case applies `RP_WS_SM_IssuerIntegrity_051_UF` to a non-qualified EAA: the same stimulus and expected result, for `default_credential_eaa` issued by `EP-A`, which the Relying Party validates against the root of trust of that category. It is gated by the positive baseline of the category, `RP_WS_IA_MainInteraction_004a`.

`IssuerIntegrity_002_UF` covers the empty signature of an unsecured JWT (`alg` `none`); here the header is that of the valid credential.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
