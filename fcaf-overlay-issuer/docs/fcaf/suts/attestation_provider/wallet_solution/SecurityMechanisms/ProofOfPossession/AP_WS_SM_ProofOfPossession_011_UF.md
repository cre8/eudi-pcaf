# AP_WS_SM_ProofOfPossession_011_UF

## Objective

- `SD+PA+Q`: Verify that the QEAA Provider rejects at the credential endpoint in the pre-authorized code flow a credential request without key proof for a configuration that requires one: no `proofs` member, and an empty `proofs.jwt` array.
- `SD+PA+PB`: Verify that the PuB-EAA Provider rejects at the credential endpoint in the pre-authorized code flow a credential request without key proof for a configuration that requires one: no `proofs` member, and an empty `proofs.jwt` array.
- `SD+PA+E`: Verify that the non-qualified EAA Provider rejects at the credential endpoint in the pre-authorized code flow a credential request without key proof for a configuration that requires one: no `proofs` member, and an empty `proofs.jwt` array.

## References

- [OpenID4VCI] sections 8.2 and 8.3.1.2
- [ARF] Annex 2, ISSU_17, WUA_09a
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

1. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its credential request carries no `proofs` member, for a configuration that lists `proof_types_supported`.
2. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that the `jwt` member of the `proofs` of its credential request is an empty array.

## Expected results

1. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.
2. The Provider issues no credential for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof` or `invalid_credential_request`; never HTTP 5xx.

## Comments

OpenID4VCI 1.0 section 8.2: "The `proofs` parameter MUST be present if the `proof_types_supported` parameter is present" for the requested configuration, and its value "is a non-empty array"; section 8.3.1.2: `invalid_proof` when "the field is missing". Without a key proof the Provider has no key to bind the attestation to (ISSU_17).

Step 1 requires `invalid_proof`, the code section 8.3.1.2 names for a missing `proofs`. Step 2 accepts `invalid_proof` or `invalid_credential_request`: the member is present and its array is empty, which is none of the three cases the section lists for `invalid_proof` (the field missing, a key proof invalid, a key proof without `c_nonce`), and a request that is "otherwise malformed" is `invalid_credential_request` (issuer catalogue decision 1: a code is required only where a specification names it for the stimulus). `AP_WS_SM_ProofOfPossession_012_UF` accepts the same two codes for the other malformed shapes of `proofs`.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`).
