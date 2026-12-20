# AP_WS_SM_ProofOfPossession_014_UF

## Objective

- `SD+PA+Q`: Verify that the QEAA Provider rejects at the credential endpoint in the pre-authorized code flow a key proof without `iat`, one whose `iat` is a string, and one whose `iat` lies in the future by one minute more than the clock tolerance `T_skew` it declares; and record how it treats one that lies ahead by half of that tolerance.
- `SD+PA+PB`: Verify that the PuB-EAA Provider rejects at the credential endpoint in the pre-authorized code flow a key proof without `iat`, one whose `iat` is a string, and one whose `iat` lies in the future by one minute more than the clock tolerance `T_skew` it declares; and record how it treats one that lies ahead by half of that tolerance.
- `SD+PA+E`: Verify that the non-qualified EAA Provider rejects at the credential endpoint in the pre-authorized code flow a key proof without `iat`, one whose `iat` is a string, and one whose `iat` lies in the future by one minute more than the clock tolerance `T_skew` it declares; and record how it treats one that lies ahead by half of that tolerance.

## References

- [OpenID4VCI] Appendix F.1
- [OpenID4VCI] Appendix F.4
- [RFC7519] section 2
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

1. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its key proof carries no `iat` claim.
2. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that the `iat` claim of its key proof is its valid value as a JSON string instead of a JSON number.
3. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid, and the `iat` claim of its key proof is the current time plus half of the `T_skew` the Provider declares (ICS-14), in the future by less than the declared clock tolerance.
4. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that the `iat` claim of its key proof is the current time plus the `T_skew` the Provider declares (ICS-14) plus one minute.

## Expected results

1. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.
2. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.
3. Whether the Provider rejects the request or issues the attestation is recorded; HTTP 5xx fails. OpenID4VCI 1.0 Appendix F.4 requires the creation time of the key proof to be within an acceptable window and leaves the window to the Provider; how much of the tolerance it declares it applies is its own choice.
4. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.

## Comments

OpenID4VCI 1.0 Appendix F.1: `iat` is REQUIRED and a number; Appendix F.4: "all required claims for that proof type are contained". `AP_WS_SM_ProofOfPossession_006_UF` places `iat` one hour outside the window; this test case places it at the boundary.

Step 3 needs a declared `T_skew` of at least four seconds (ICS-14) and is NOT APPLICABLE below that; `T_skew` is capped at 5 minutes (issuer catalogue section 3.5).

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`).
