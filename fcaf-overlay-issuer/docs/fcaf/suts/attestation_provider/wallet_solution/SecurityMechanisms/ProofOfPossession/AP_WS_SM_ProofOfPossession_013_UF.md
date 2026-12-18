# AP_WS_SM_ProofOfPossession_013_UF

## Objective

- `SD+PA+Q`: Verify that the QEAA Provider rejects at the credential endpoint in the pre-authorized code flow a key proof that is not a JWT of three parts (two parts, four parts), a key proof whose payload was changed after signing, and a key proof whose `jwk` header names the attested key while another key signed it.
- `SD+PA+PB`: Verify that the PuB-EAA Provider rejects at the credential endpoint in the pre-authorized code flow a key proof that is not a JWT of three parts (two parts, four parts), a key proof whose payload was changed after signing, and a key proof whose `jwk` header names the attested key while another key signed it.
- `SD+PA+E`: Verify that the non-qualified EAA Provider rejects at the credential endpoint in the pre-authorized code flow a key proof that is not a JWT of three parts (two parts, four parts), a key proof whose payload was changed after signing, and a key proof whose `jwk` header names the attested key while another key signed it.

## References

- [OpenID4VCI] Appendix F.1
- [OpenID4VCI] Appendix F.4
- [RFC7515] sections 5.2 and 7.1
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

1. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its key proof is a JWT of two parts, header and payload, without the signature part and its separator.
2. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its key proof is the valid JWT with a fourth part appended (`.AAAA`).
3. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that the `iat` claim in the payload of its key proof is increased by one second after the proof was signed, and the signature is not renewed.
4. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its key proof is signed with a newly generated P-256 key, while its `jwk` header carries the key its KA attests.

## Expected results

1. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.
2. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.
3. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.
4. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.

## Comments

Complements `AP_WS_SM_ProofOfPossession_001_UF` (signature corrupted) and `AP_WS_SM_KeyAttestation_006_UF` (a key the KA does not attest). In the last step the `jwk` header is the attested key, so `attested_keys` matches, and only the signature shows that the sender does not hold that key: OpenID4VCI 1.0 Appendix F.4, "the signature on the key proof verifies with the public key contained in the header parameter".

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`).
