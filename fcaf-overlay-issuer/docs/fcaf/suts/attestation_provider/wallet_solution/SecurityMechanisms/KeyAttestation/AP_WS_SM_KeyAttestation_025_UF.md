# AP_WS_SM_KeyAttestation_025_UF

## Objective

- `SD+PA+Q`: Verify that the QEAA Provider rejects at the credential endpoint in the pre-authorized code flow a KA that has expired by one minute more than the clock tolerance `T_skew` it declares, and record how it treats one that has expired by half of that tolerance.
- `SD+PA+PB`: Verify that the PuB-EAA Provider rejects at the credential endpoint in the pre-authorized code flow a KA that has expired by one minute more than the clock tolerance `T_skew` it declares, and record how it treats one that has expired by half of that tolerance.
- `SD+PA+E`: Verify that the non-qualified EAA Provider rejects at the credential endpoint in the pre-authorized code flow a KA that has expired by one minute more than the clock tolerance `T_skew` it declares, and record how it treats one that has expired by half of that tolerance.

## References

- [OpenID4VCI] Appendix D.1
- [RFC7519] section 4.1.4
- [CIR 2024/2982 amended] Article 4(3)(b), Annex I clause 4.6.2.1 CRED-REQ-PROC-4.6.2.1-01, CRED-REQ-PROC-4.6.2.1-02, CRED-REQ-PROC-4.6.2.1-03, clause 4.6.2.2 CRED-REQ-PROC-4.6.2.2-01
- [CIR 2024/2979 amended] Article 6(2), Annex Ib point 2(b) TR_KA-5, TR_KA-6, TR_KA-6.1, TR_KA-7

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

1. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid, and the `exp` claim of its KA is the current time minus half of the `T_skew` the Provider declares (ICS-14), so the KA has expired by less than the declared clock tolerance.
2. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that the `exp` claim of its KA is the current time minus the `T_skew` the Provider declares (ICS-14) minus one minute.

## Expected results

1. Whether the Provider rejects the request or issues the attestation is recorded; HTTP 5xx fails. RFC 7519 section 4.1.4 lets an implementation "provide for some small leeway"; how much of the tolerance it declares the Provider applies is its own choice.
2. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.

## Comments

`AP_WS_SM_KeyAttestation_005_UF` places `exp` one hour beyond `T_skew`; this test case places it at the boundary.

Step 1 needs a declared `T_skew` of at least four seconds (ICS-14) and is NOT APPLICABLE below that; `T_skew` is capped at 5 minutes (issuer catalogue section 3.5).

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`).
