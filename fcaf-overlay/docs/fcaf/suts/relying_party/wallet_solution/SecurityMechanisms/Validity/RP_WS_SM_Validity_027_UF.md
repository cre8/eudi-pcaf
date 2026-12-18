# RP_WS_SM_Validity_027_UF

## Objective

Verify that the Relying Party rejects a credential in SD-JWT VC format whose expiration time lies before its issuance and not-before time.

## References

- [RFC7519] section 4.1.4
- [RFC9901] section 7.1
- [SD-JWT VC draft-28] section 2.2.2.3
- [OpenID4VP] section 8.6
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

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the `exp` claim of its Issuer-signed JWT lies one hour plus `T_skew` before its `iat` and `nbf` claims, which stay at the time of issuance: the validity period is empty, and `exp` lies in the past.

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

The validity period is empty: no time is both at or after `nbf` and before `exp`. Here `exp` lies in the past, so the rule of `RP_WS_SM_Validity_001_UF` applies, and a Relying Party that passes that test case rejects this credential without comparing the two claims; a period that is empty and has not ended does not exist. That test case places `iat` and `nbf` before `exp`, and this one leaves them at the time of issuance, as a credential that was issued with a negative lifetime has them. An answer with HTTP status 5xx, for example from a negative duration, fails the test case.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
