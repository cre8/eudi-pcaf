# RP_WS_DM_CredentialMetadata_003b_UF

## Objective

Verify that the Relying Party rejects a PID in mdoc format whose string value differs from the value a `values` constraint allows in the case of its letters or by a trailing space.

## References

- [OpenID4VP] section 6.3, 8.6, 14.9
- [CIR 2024/2982 amended] Article 5(2), 5(4), Annex II point (14) OIDFVP-HAIP-GEN-01

## Profile applicability

- Relying Party requests credentials in ISO/IEC 18013-5 mdoc format.

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Technology

- Presentation of a credential in ISO/IEC 18013-5 mdoc format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001b` passed in the same environment.
4. The Relying Party is configured with a variant of `default_query_pid` in mdoc format that differs from it only in that the claim `family_name` carries `values` `["Mustermann"]`.

## Test Scenario

1. Perform a presentation for the variant of `default_query_pid` named in the preconditions in which the Conformance Wallet presents `default_credential_pid`, whose `family_name` is `Mustermann`, in a valid Authorization Response.
2. Perform a presentation for the variant of `default_query_pid` named in the preconditions in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that its `family_name` is `MUSTERMANN`, which differs from the value `Mustermann` that the query allows only in the case of its letters.
3. Perform a presentation for the variant of `default_query_pid` named in the preconditions in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that its `family_name` is `Mustermann` followed by a space character (U+0020), while the query allows only the value without it.

## Expected results

1. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in the variant of `default_query_pid` named in the preconditions, with the values of the presented credential.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
3. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

Step 1 shows that the Relying Party accepts a PID for the query with the `values` constraint when the value is the allowed one, so the value of the claim is the only difference in steps 2 and 3.

[OpenID4VP] section 6.3 has the wallet return the claim only if "the type and value of the claim both match exactly"; a Relying Party that compares without regard to case, or after trimming, accepts a value it excluded.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
