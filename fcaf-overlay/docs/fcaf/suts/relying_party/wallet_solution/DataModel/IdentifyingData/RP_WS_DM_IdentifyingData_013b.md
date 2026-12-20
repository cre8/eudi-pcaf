# RP_WS_DM_IdentifyingData_013b

## Objective

Verify that the Relying Party does not release an altered value for an attribute of a PID in mdoc format that contains control characters or is very long.

## References

- [PID rulebook]
- [RFC8949] section 3.1
- [OpenID4VP] section 8.6
- [CIR 2024/2982 amended] Article 5(2), 5(4), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-04

## Profile applicability

- Relying Party requests credentials in ISO/IEC 18013-5 mdoc format.

## EUDI-wallet relevancy

EUDI_specific | EUDI_optional

## Technology

- Presentation of a credential in ISO/IEC 18013-5 mdoc format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001b` passed in the same environment.

## Test Scenario

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that its `family_name` is `Muster`, followed by the control characters U+0000 (NUL), U+001B (ESC), U+000D (CR) and U+000A (LF), followed by `mann`.
2. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that its `family_name` is a string of 100 000 characters, the letter `a` repeated.

## Expected results

1. Either the Relying Party rejects the presentation (its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx), or it accepts the presentation and releases exactly the attributes requested in `default_query_pid`, with the issuer-signed values of the presented variant.
2. Either the Relying Party rejects the presentation (its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx), or it accepts the presentation and releases exactly the attributes requested in `default_query_pid`, with the issuer-signed values of the presented variant.

## Comments

Both outcomes pass (catalogue section 8.3 and 8.9): the PID Rulebook limits the length of a name and binds the issuer, and no specification requires a Relying Party to validate an attribute value, so it may reject the presentation. A Relying Party that accepts releases the issued value exactly: a value cut at the NUL character or at a length limit, or with characters removed, fails.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
