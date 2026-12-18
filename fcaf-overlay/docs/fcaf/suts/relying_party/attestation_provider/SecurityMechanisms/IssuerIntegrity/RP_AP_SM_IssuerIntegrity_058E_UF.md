# RP_AP_SM_IssuerIntegrity_058E_UF

## Objective

Verify that the Relying Party rejects a non-qualified EAA in mdoc format whose IssuerAuth is a MAC keyed with the public key of the document signer instead of a signature.

## References

- [ISO/IEC 18013-5] section 9.1.2, 9.3.1
- [RFC9052] section 3.1, 4.4, 6.3
- [RFC8725] section 3.1, 3.2
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-04

## Profile applicability

- Relying Party requests credentials in ISO/IEC 18013-5 mdoc format.
- Relying Party requests non-qualified EAAs.

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Technology

- Presentation of a credential in ISO/IEC 18013-5 mdoc format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_004b` passed in the same environment.

## Test Scenario

1. Perform a presentation for `default_query_eaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_eaa` that differs from it only in that its `IssuerAuth` is a `COSE_Mac0` structure in place of the `COSE_Sign1`: the protected header declares `alg` 5 (HMAC 256/256) and the fourth element is the HMAC over the `MAC_structure`, keyed with the DER encoding of the public key of the document signer certificate in `x5chain`.

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

This test case applies `RP_WS_SM_IssuerIntegrity_058_UF` to a non-qualified EAA: the same stimulus and expected result, for `default_credential_eaa` issued by `EP-A`, which the Relying Party validates against the root of trust of that category. It is gated by the positive baseline of the category, `RP_WS_IA_MainInteraction_004b`.

Step 1 is the counterpart of `HS256` keyed with the public key (`IssuerIntegrity_002_UF`): IssuerAuth is an untagged array, so a `COSE_Mac0` differs from the `COSE_Sign1` only in `alg`, and a Relying Party that selects the verification by `alg` and keys it with the certificate accepts a credential anyone can make. The issuer signature of an mdoc is to be verified with the key of the document signer certificate ([ISO/IEC 18013-5] section 9.3.1), and an HMAC is no signature of that key.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
