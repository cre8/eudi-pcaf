# AP_WS_SM_ProofOfPossession_012_UF

## Objective

- `SD+PA+Q`: Verify that the QEAA Provider rejects at the credential endpoint in the pre-authorized code flow a credential request whose `proofs` member is malformed: not an object, `jwt` not an array, an element that is not a string, a proof type OpenID4VCI does not define, a proof type the configuration does not list, and two proof types at once.
- `SD+PA+PB`: Verify that the PuB-EAA Provider rejects at the credential endpoint in the pre-authorized code flow a credential request whose `proofs` member is malformed: not an object, `jwt` not an array, an element that is not a string, a proof type OpenID4VCI does not define, a proof type the configuration does not list, and two proof types at once.
- `SD+PA+E`: Verify that the non-qualified EAA Provider rejects at the credential endpoint in the pre-authorized code flow a credential request whose `proofs` member is malformed: not an object, `jwt` not an array, an element that is not a string, a proof type OpenID4VCI does not define, a proof type the configuration does not list, and two proof types at once.

## References

- [OpenID4VCI] sections 8.2, 8.3.1.2 and 12.2.4
- [OpenID4VCI] Appendix F
- [CIR 2024/2982 amended] Article 4(1), Annex I clause 4.6.2.1 CRED-REQ-PROC-4.6.2.1-02, CRED-REQ-PROC-4.6.2.1-03, CRED-REQ-PROC-4.6.2.1-05

## Profile applicability

- Category: PID Provider, QEAA, PuB-EAA, non-qualified EAA Provider (which rulebooks)
- Formats issued per credential configuration: SD-JWT VC, mdoc. A PID Provider issues both (PID_02).
- Grants: pre-authorized code (with or without `tx_code`), authorization code. How the adapter authenticates the test subject.

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Technology

- OpenID4VCI
- SD-JWT VC

## Preconditions

1. The Provider is enrolled by the Test Registrar (issuer catalogue section 3.3): its credential signer under the entity of its category (`QP-T` with a granted qualified EAA service on `TL-QEAA`, `PB-T` on `TL-PUB`, or `EP-T` under the rulebook anchor `CA-EP-T`), its status list signer under the revocation anchor of the entity of its category, its access and registration certificates.
2. The Provider is configured as `default_configuration_PP_1` (section 3.5) and trusts `TL-WP` for Wallet Providers.
3. Wallet Unit `CW-1` of `WP-A` (section 3.4): a valid WIA and a valid KA with `iso_18045_high`, neither revoked.
4. The adapter can create an offer for `SUBJ-1` (ICS-17).
5. The positive control `AP_WS_IA_MainInteraction_001` passed in the same variant.

## Test Scenario

1. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that the `proofs` member of its credential request is the key proof as a JSON string, not an object.
2. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that the `jwt` member of the `proofs` of its credential request is the key proof as a JSON string, not an array.
3. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that the element of the `jwt` array in the `proofs` of its credential request is a JSON object `{"jwt": "<key proof>"}`, not a string.
4. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that the `proofs` member of its credential request carries the key proof under the name `unknown_proof_type`, which OpenID4VCI does not define, instead of `jwt`.
5. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that the `proofs` member of its credential request carries the key proof under the name `di_vp`, a proof type of OpenID4VCI 1.0 Appendix F.2 that the credential configuration does not list in `proof_types_supported`, instead of `jwt`.
6. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that the `proofs` member of its credential request carries two proof types: the valid key proof under `jwt` and its KA, which carries the `c_nonce`, under `attestation`.

## Expected results

1. The Provider issues no credential for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof` or `invalid_credential_request`; never HTTP 5xx.
2. The Provider issues no credential for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof` or `invalid_credential_request`; never HTTP 5xx.
3. The Provider issues no credential for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof` or `invalid_credential_request`; never HTTP 5xx.
4. The Provider issues no credential for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof` or `invalid_credential_request`; never HTTP 5xx.
5. The Provider issues no credential for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof` or `invalid_credential_request`; never HTTP 5xx.
6. The Provider issues no credential for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof` or `invalid_credential_request`; never HTTP 5xx.

## Comments

OpenID4VCI 1.0 section 8.2: "The `proofs` parameter contains exactly one parameter named as the proof type in Appendix F, the value set for this parameter is a non-empty array containing parameters as defined by the corresponding proof type." The expected result accepts `invalid_proof` ("The `proofs` parameter in the Credential Request is invalid") or `invalid_credential_request` ("otherwise malformed").

Step 5 (`di_vp`) applies where the credential configuration does not list `di_vp` in `proof_types_supported`; otherwise the harness records it as NOT APPLICABLE. Its `di_vp` array holds the key proofs of the valid request (JWT strings), not the W3C Verifiable Presentations OpenID4VCI 1.0 Appendix F.2 defines for that proof type: the suite builds no Data Integrity proof. Both properties make the request invalid, so the Provider must refuse it either way; the step does not tell a Provider that refuses the unlisted proof type from one that implements `di_vp` without listing it and refuses the malformed elements. In the last step both proofs are valid on their own, the key proof and the KA with the `c_nonce`, so the number of proof types is the only defect.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`).
