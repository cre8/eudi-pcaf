# RP_AP_SM_IssuerIntegrity_043aE_UF

## Objective

Verify that the Relying Party rejects a non-qualified EAA in SD-JWT VC format whose signing certificate carries a signature that the key of the trust anchor does not verify.

## References

- [RFC5280] section 6.1
- [RFC7515] section 4.1.6
- [SD-JWT VC draft-28] section 2.5
- [HAIP] section 6.1.1
- [RFC5280] section 6.1.3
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

1. Perform a presentation for `default_query_eaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_eaa` that differs from it only in that its signing certificate is the valid one with one bit of the signature value of the certificate flipped, so the signature of the anchor on it does not verify.
2. Perform a presentation for `default_query_eaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_eaa` that differs from it only in that its signing certificate names the anchor `CA-EP-A` as its issuer, by issuer name and authority key identifier, but is signed with the key of another CA: a self-signed certificate with the subject name of `CA-EP-A` that is not part of `default_trust_configuration_rp`.

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

This test case applies `RP_WS_SM_IssuerIntegrity_043a_UF` to a non-qualified EAA: the same stimulus and expected result, for `default_credential_eaa` issued by `EP-A`, which the Relying Party validates against the root of trust of that category. It is gated by the positive baseline of the category, `RP_WS_IA_MainInteraction_004a`.

In both steps the certificate names the anchor `CA-EP-A` as its issuer, and the credential is validly signed with the key of the certificate. In step 1 the certificate is the valid one with a corrupted signature; in step 2 another CA with the subject name of the anchor signed it, so the issuer name and the authority key identifier match the anchor and only the signature on the certificate shows that the anchor did not issue it ([RFC5280] section 6.1.3 (a)(1)).

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
