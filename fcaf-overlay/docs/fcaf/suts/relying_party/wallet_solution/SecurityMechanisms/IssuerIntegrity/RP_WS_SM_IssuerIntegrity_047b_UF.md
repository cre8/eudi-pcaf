# RP_WS_SM_IssuerIntegrity_047b_UF

## Objective

Record whether the Relying Party accepts a credential in mdoc format whose signing certificate, under the right anchor, is a CA certificate, or has a key usage that does not assert `digitalSignature`.

## References

- [RFC5280] section 4.2.1.3, 4.2.1.9
- [ISO/IEC 18013-5] Annex B (not verified)
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-04

## Profile applicability

- Relying Party requests credentials in ISO/IEC 18013-5 mdoc format.

## EUDI-wallet relevancy

EUDI_generic | EUDI_optional

## Technology

- Presentation of a credential in ISO/IEC 18013-5 mdoc format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001b` passed in the same environment.

## Test Scenario

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that its signing certificate, issued under the same anchor, is a CA certificate: its `basicConstraints` have `cA` true and its key usage asserts `keyCertSign` and `cRLSign` besides `digitalSignature`.
2. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the key usage extension of its signing certificate, issued under the same anchor, asserts only `keyAgreement`, not `digitalSignature`.
3. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that its signing certificate, issued under the same anchor, has `cA` true in its `basicConstraints`, while its key usage asserts only `digitalSignature`, as that of the valid signing certificate does.

## Expected results

1. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.
2. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.
3. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.

## Comments

Informational (catalogue section 8.6): [RFC5280] section 4.2.1.3 says what the key usage bits mean and binds a relying party only for certificate and CRL signatures ("the subject public key MUST NOT be used to verify signatures on certificates or CRLs" without the bit), and section 4.2.1.9 only restricts the use of a key that is not a CA key. No sentence of [RFC5280] found requires a relying party to refuse a signature on other data made with a CA key, or with a key whose usage lacks `digitalSignature`. The certificate profiles (ISO/IEC 18013-5 Annex B, ETSI TS 119 412-6) bind the issuer.

The certificate of step 1 differs from the valid signing certificate in two extensions (`cA` true, and a key usage with `keyCertSign` and `cRLSign`), as a CA certificate does. That of step 3 differs in `cA` alone, so a Relying Party that refuses step 1 and accepts step 3 looks at the key usage and not at `basicConstraints`.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
