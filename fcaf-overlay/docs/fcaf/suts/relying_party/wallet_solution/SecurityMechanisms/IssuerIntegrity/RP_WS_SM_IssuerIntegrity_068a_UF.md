# RP_WS_SM_IssuerIntegrity_068a_UF

## Objective

Record whether the Relying Party accepts a credential in SD-JWT VC format whose signing certificate is outside its validity period by less than the declared clock tolerance.

## References

- [RFC5280] section 6.1
- [RFC7515] section 4.1.6
- [SD-JWT VC draft-28] section 2.5
- [HAIP] section 6.1.1
- [RFC5280] section 6.1.3
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-05

## Profile applicability

- Relying Party requests credentials in IETF SD-JWT VC format.
- Relying Party applies a clock tolerance greater than zero.

## EUDI-wallet relevancy

EUDI_generic | EUDI_optional

## Technology

- Presentation of a credential in IETF SD-JWT VC format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001a` passed in the same environment.

## Test Scenario

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that its signing certificate, issued under the same anchor, has expired half of `T_skew` ago.
2. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that its signing certificate, issued under the same anchor, becomes valid only half of `T_skew` from now.

## Expected results

1. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.
2. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.

## Comments

Informational (catalogue section 8.7): [RFC5280] section 6.1.3 (a)(2) requires of every certificate of the path: "The certificate validity period includes the current time." It names no tolerance. The clock tolerance the Relying Party declares (ICS RP.P.4) is the leeway [RFC7519] permits for the time claims of a JWT; whether it also applies it to the validity period of a certificate is not declared, and both behaviours are defensible: the certificate is outside its period by half of `T_skew`, which the difference of two clocks can account for. The reference Relying Party applies no tolerance to certificates and rejects.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
