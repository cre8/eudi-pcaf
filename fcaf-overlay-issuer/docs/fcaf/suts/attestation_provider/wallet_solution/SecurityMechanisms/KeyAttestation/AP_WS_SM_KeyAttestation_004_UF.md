# AP_WS_SM_KeyAttestation_004_UF

## Objective

- `SD+PA+Q`: Verify that the QEAA Provider rejects a KA signed under an anchor that `TL-WP` does not publish at the credential endpoint in the pre-authorized code flow: `CA-X`, `PP-A`, the withdrawn `WP-W`; and record how it treats a KA under `WP-A`'s WIA CA.
- `SD+PA+PB`: Verify that the PuB-EAA Provider rejects a KA signed under an anchor that `TL-WP` does not publish at the credential endpoint in the pre-authorized code flow: `CA-X`, `PP-A`, the withdrawn `WP-W`; and record how it treats a KA under `WP-A`'s WIA CA.
- `SD+PA+E`: Verify that the non-qualified EAA Provider rejects a KA signed under an anchor that `TL-WP` does not publish at the credential endpoint in the pre-authorized code flow: `CA-X`, `PP-A`, the withdrawn `WP-W`; and record how it treats a KA under `WP-A`'s WIA CA.

## References

- [ARF] Annex 2, ISSU_21, ISSU_28, ISSU_30
- [TS3] section 2.2.2.2
- [ETSI TS 119 602]
- [CIR 2024/2982 amended] Article 4(3)(b), Annex I clause 4.6.2.1 CRED-REQ-PROC-4.6.2.1-01, CRED-REQ-PROC-4.6.2.1-02, CRED-REQ-PROC-4.6.2.1-03, clause 4.6.2.2 CRED-REQ-PROC-4.6.2.2-01
- [CIR 2024/2979 amended] Article 6(2), Annex Ib point 2(b) TR_KA-5, TR_KA-6, TR_KA-6.1, TR_KA-7

## Profile applicability

- Category: PID Provider, QEAA, PuB-EAA, non-qualified EAA Provider (which rulebooks)
- Formats issued per credential configuration: SD-JWT VC, mdoc. A PID Provider issues both (PID_02).
- Grants: pre-authorized code (with or without `tx_code`), authorization code. How the adapter authenticates the test subject.

## EUDI-wallet relevancy

EUDI_specific | EUDI_required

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

1. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its KA is signed by a certificate issued by `CA-X`, which no list of the suite contains.
2. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its KA is signed by a certificate under `PP-A`'s issuance CA in `TL-attestation`.
3. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its KA is signed by a certificate under the issuance anchor of the Wallet Provider `WP-W`, whose issuance services are withdrawn: `TL-WP` leaves them out, so it does not publish that anchor.
4. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid, and its KA is signed by a certificate under `WP-A`'s WIA CA, the anchor `TL-WP` lists for `WP-A`'s Wallet Solution (ServiceName `WP-A Wallet`), not for its key attestations.

## Expected results

1. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.
2. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.
3. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.
4. Whether the Provider rejects the KA or issues the attestation is recorded; HTTP 5xx fails. Both conform: TS3 section 2.2.2.2 requires a chain to "a trust anchor found on the Trusted List for Wallet Providers", which the WIA CA of `WP-A` is.

## Comments

Stimulus (c): `TL-WP` publishes the withdrawal of `WP-W` by leaving its issuance services out (ETSI TS 119 602 Annex D has no status value for it), so for the Provider it is an anchor the list does not publish, like (a) and (b), under an entity the list still names.

Stimulus (d) is informational since the spec review of 2026-11-20 (issuer catalogue section 8.3): TS3 and ARF ISSU_28 and ISSU_30 bind the anchors to the Wallet Provider, not to one of its services, and TS3 section 3.2, which is informative, maps no KA field to a service.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`).
