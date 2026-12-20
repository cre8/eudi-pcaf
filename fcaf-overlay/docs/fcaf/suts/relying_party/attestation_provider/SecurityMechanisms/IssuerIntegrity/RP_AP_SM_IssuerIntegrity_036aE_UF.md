# RP_AP_SM_IssuerIntegrity_036aE_UF

## Objective

Verify that the Relying Party rejects a non-qualified EAA in SD-JWT VC format signed with a key of a type or size outside the agreed cryptographic mechanisms.

## References

- [RFC5280] section 6.1
- [RFC7515] section 4.1.6
- [SD-JWT VC draft-28] section 2.5
- [HAIP] section 6.1.1
- [ECCG ACM]
- [ARF] Annex 2, OIA_03
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-05

## Profile applicability

- Relying Party requests credentials in IETF SD-JWT VC format.
- Relying Party requests non-qualified EAAs.

## EUDI-wallet relevancy

EUDI_specific | EUDI_required

## Technology

- Presentation of a credential in IETF SD-JWT VC format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_004a` passed in the same environment.

## Test Scenario

1. Perform a presentation for `default_query_eaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_eaa` that differs from it only in that its signing certificate, issued under the same anchor, holds a key on curve P-192 (secp192r1), with which it is signed, while the algorithm it declares stays that of the valid credential (`ES256`, COSE -7).
2. Perform a presentation for `default_query_eaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_eaa` that differs from it only in that its signing certificate, issued under the same anchor, holds a 1024-bit RSA key, with which it is signed, and it declares the algorithm of that key, RSASSA-PSS with SHA-256 (`PS256`, COSE -37).

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

This test case applies `RP_WS_SM_IssuerIntegrity_036a_UF` to a non-qualified EAA: the same stimulus and expected result, for `default_credential_eaa` issued by `EP-A`, which the Relying Party validates against the root of trust of that category. It is gated by the positive baseline of the category, `RP_WS_IA_MainInteraction_004a`.

Step 1 changes only the key: the certificate holds a key on P-192 and the credential declares the algorithm of the valid credential (`ES256`), so a Relying Party that accepts it by its algorithm alone, without looking at the curve of the key, does not pass. In JOSE `ES256` means ECDSA on P-256 ([RFC7518] section 3.4), so the curve of the key and the meaning of the algorithm cannot be told apart further.

Step 2 changes the key type and the algorithm together, because an RSA key cannot sign under an ECDSA algorithm: the credential declares RSASSA-PSS with SHA-256, the RSA signature scheme of [ECCG ACM]. For a Relying Party that accepts RSASSA-PSS the size of the modulus (1024 bits) is the only defect. A Relying Party that accepts no RSA algorithm rejects step 2 by its algorithm allow-list; that rejection is correct, and it does not show a check of the key size.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
