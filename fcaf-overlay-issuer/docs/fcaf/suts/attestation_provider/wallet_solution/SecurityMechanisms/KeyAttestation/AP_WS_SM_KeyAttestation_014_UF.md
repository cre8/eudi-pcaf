# AP_WS_SM_KeyAttestation_014_UF

## Objective

- `SD+PA+Q`: Verify that the QEAA Provider rejects a KA at the credential endpoint in the pre-authorized code flow whose signing certificate, issued under the anchor `TL-WP` publishes for the key attestations of `WP-A`, has expired, is not yet valid, or carries a certificate signature that does not verify: the valid certificate with its signature broken, and a certificate that a CA with the name of the anchor and another key issued.
- `SD+PA+PB`: Verify that the PuB-EAA Provider rejects a KA at the credential endpoint in the pre-authorized code flow whose signing certificate, issued under the anchor `TL-WP` publishes for the key attestations of `WP-A`, has expired, is not yet valid, or carries a certificate signature that does not verify: the valid certificate with its signature broken, and a certificate that a CA with the name of the anchor and another key issued.
- `SD+PA+E`: Verify that the non-qualified EAA Provider rejects a KA at the credential endpoint in the pre-authorized code flow whose signing certificate, issued under the anchor `TL-WP` publishes for the key attestations of `WP-A`, has expired, is not yet valid, or carries a certificate signature that does not verify: the valid certificate with its signature broken, and a certificate that a CA with the name of the anchor and another key issued.

## References

- [ARF] Annex 2, ISSU_21, ISSU_30
- [TS3] section 2.2.2.2
- [RFC 5280] section 6.1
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

1. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its KA is signed by a certificate issued under `WP-A`'s KA anchor, the anchor `TL-WP` publishes, whose validity period ended one hour ago.
2. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its KA is signed by a certificate issued under `WP-A`'s KA anchor, the anchor `TL-WP` publishes, whose validity period begins one day from now.
3. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that the signing certificate in the `x5c` header of its KA is `WP-A`'s valid one with one bit of the signature value of the certificate flipped, so the signature of the anchor on it does not verify; the KA is signed with the key of that certificate.
4. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its KA is signed by a certificate that names `WP-A`'s KA anchor, the anchor `TL-WP` publishes, as its issuer, by issuer name and authority key identifier, but carries the signature of another key: a CA with the name of that anchor that `TL-WP` does not publish issued it.

## Expected results

1. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.
2. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.
3. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.
4. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.

## Comments

In the last step the signing certificate names the listed anchor as its issuer and has a valid signature, made by another key (RFC 5280 section 6.1.3 (a)(1)), as in `AP_WS_SM_ClientAttestation_017_UF` for the WIA.

The anchor is the right one and the KA itself is valid and correctly signed: only the certification path fails (RFC 5280 section 6.1.3 (a)). In `AP_WS_SM_KeyAttestation_004_UF` the anchor is not on `TL-WP`; here it is.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`).
