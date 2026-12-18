# RP_WS_SM_SessionBinding_018_UF

## Objective

Verify that the Relying Party rejects a presentation in SD-JWT VC format whose KB-JWT carries an `iat` or an `nbf` claim that is a string instead of a NumericDate.

## References

- [RFC7519] section 2, 4.1.5, 4.1.6
- [RFC9901] section 7.3
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-05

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

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that the `iat` claim of its KB-JWT is a JSON string that holds the digits of the valid value instead of a JSON number.
2. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that its KB-JWT additionally carries an `nbf` claim that is a JSON string holding the digits of its `iat` value instead of a JSON number.

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

[RFC9901] section 4.3 requires `iat` in the KB-JWT, with a value "using the syntax defined in [RFC7519]", and section 7.3 step 5e checks the creation time "as determined by the iat claim"; [RFC7519] section 4.1.5 and 4.1.6 say of `nbf` and `iat`: "Its value MUST be a number containing a NumericDate value." `RP_WS_SM_SessionBinding_013_UF` presents the same defect in `exp`, and `RP_WS_SM_DeviceBinding_023_UF` a KB-JWT without `iat`.

[RFC9901] section 7.3 step 5h: "Check that the Key Binding JWT is a valid JWT in all other respects, per [RFC7519] and [RFC8725]", and "If any step fails, the presentation is not valid and processing MUST be aborted."

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
