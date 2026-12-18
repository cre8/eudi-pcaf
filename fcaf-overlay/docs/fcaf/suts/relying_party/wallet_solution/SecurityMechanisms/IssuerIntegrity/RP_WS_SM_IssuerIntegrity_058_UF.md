# RP_WS_SM_IssuerIntegrity_058_UF

## Objective

Verify that the Relying Party rejects a credential in mdoc format whose IssuerAuth is a MAC keyed with the public key of the document signer instead of a signature, and record whether it accepts an IssuerAuth whose protected header carries no `alg`: no `alg` at all, or `alg` in the unprotected header only.

## References

- [ISO/IEC 18013-5] section 9.1.2, 9.3.1
- [RFC9052] section 3.1, 4.4, 6.3
- [RFC8725] section 3.1, 3.2
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-04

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

## Test Scenario

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that its `IssuerAuth` is a `COSE_Mac0` structure in place of the `COSE_Sign1`: the protected header declares `alg` 5 (HMAC 256/256) and the fourth element is the HMAC over the `MAC_structure`, keyed with the DER encoding of the public key of the document signer certificate in `x5chain`.
2. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the protected header of its `IssuerAuth` structure is empty, so it carries no `alg`, while the signature is made with `ES256` by the document signer key over that header.
3. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that its `IssuerAuth` structure carries `alg` -7 (`ES256`) in the unprotected header only: the protected header is empty, and the signature is made with `ES256` by the document signer key over that header.

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
2. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.
3. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.

## Comments

Step 1 is the counterpart of `HS256` keyed with the public key (`IssuerIntegrity_002_UF`): IssuerAuth is an untagged array, so a `COSE_Mac0` differs from the `COSE_Sign1` only in `alg`, and a Relying Party that selects the verification by `alg` and keys it with the certificate accepts a credential anyone can make. The issuer signature of an mdoc is to be verified with the key of the document signer certificate ([ISO/IEC 18013-5] section 9.3.1), and an HMAC is no signature of that key.

Steps 2 and 3 are informational (catalogue section 8.6). The signature is a valid `ES256` signature of the document signer over an empty protected header, so a Relying Party that assumes `ES256`, or reads `alg` from the unprotected header, accepts. [RFC9052] section 3.1 says of `alg` that it "MUST be authenticated where the ability to do so exists", by the protected header or externally supplied data, and [ISO/IEC 18013-5] section 9.1.2.4 (not verified) puts it in the protected header; both describe the message, and no sentence of [RFC9052] says what a recipient does with a `COSE_Sign1` that lacks it there. Unlike a JWS, whose `alg` "MUST be present" and processed ([RFC7515] section 4.1.1), the outcome is therefore recorded; refusing both is the hardened behaviour.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
