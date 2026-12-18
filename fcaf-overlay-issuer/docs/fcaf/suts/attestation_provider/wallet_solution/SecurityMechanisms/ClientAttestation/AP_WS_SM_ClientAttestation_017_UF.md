# AP_WS_SM_ClientAttestation_017_UF

## Objective

- `SD+PA+Q`: Verify that the QEAA Provider rejects a WIA at the token endpoint in the pre-authorized code flow whose signing certificate, issued under the anchor `TL-WP` publishes for `WP-A`, has expired, is not yet valid, or carries a certificate signature that does not verify: the valid certificate with its signature broken, and a certificate that a CA with the name of the anchor and another key issued.
- `SD+AC+Q`: Verify that the QEAA Provider rejects a WIA at the pushed authorization request endpoint in the authorization code flow with PAR and PKCE whose signing certificate, issued under the anchor `TL-WP` publishes for `WP-A`, has expired, is not yet valid, or carries a certificate signature that does not verify: the valid certificate with its signature broken, and a certificate that a CA with the name of the anchor and another key issued.
- `SD+PA+PB`: Verify that the PuB-EAA Provider rejects a WIA at the token endpoint in the pre-authorized code flow whose signing certificate, issued under the anchor `TL-WP` publishes for `WP-A`, has expired, is not yet valid, or carries a certificate signature that does not verify: the valid certificate with its signature broken, and a certificate that a CA with the name of the anchor and another key issued.
- `SD+AC+PB`: Verify that the PuB-EAA Provider rejects a WIA at the pushed authorization request endpoint in the authorization code flow with PAR and PKCE whose signing certificate, issued under the anchor `TL-WP` publishes for `WP-A`, has expired, is not yet valid, or carries a certificate signature that does not verify: the valid certificate with its signature broken, and a certificate that a CA with the name of the anchor and another key issued.
- `SD+PA+E`: Verify that the non-qualified EAA Provider rejects a WIA at the token endpoint in the pre-authorized code flow whose signing certificate, issued under the anchor `TL-WP` publishes for `WP-A`, has expired, is not yet valid, or carries a certificate signature that does not verify: the valid certificate with its signature broken, and a certificate that a CA with the name of the anchor and another key issued.
- `SD+AC+E`: Verify that the non-qualified EAA Provider rejects a WIA at the pushed authorization request endpoint in the authorization code flow with PAR and PKCE whose signing certificate, issued under the anchor `TL-WP` publishes for `WP-A`, has expired, is not yet valid, or carries a certificate signature that does not verify: the valid certificate with its signature broken, and a certificate that a CA with the name of the anchor and another key issued.

## References

- [ARF] Annex 2, ISSU_21, ISSU_30a, WPNot_04
- [TS3] section 2.2.1.2
- [RFC 5280] section 6.1
- [RFC 9126] section 2.1
- [CIR 2024/2982 amended] Article 4(3)(b), Annex I clause 4.4.3 AUTH-REQ-PROC-4.4.3-01, AUTH-REQ-PROC-4.4.3-02, AUTH-REQ-PROC-4.4.3-03, clause 4.5.2 TOKEN-REQ-PROC-4.5.2-01, TOKEN-REQ-PROC-4.5.2-02, TOKEN-REQ-PROC-4.5.2-03
- [CIR 2024/2979 amended] Article 6(2), Annex Ib point 2(b) TR-WIA-4, TR-WIA-4.1, TR-WIA-4.2, TR-WIA-4.3

## Profile applicability

- Category: PID Provider, QEAA, PuB-EAA, non-qualified EAA Provider (which rulebooks)
- Formats issued per credential configuration: SD-JWT VC, mdoc. A PID Provider issues both (PID_02).
- Grants: pre-authorized code (with or without `tx_code`), authorization code. How the adapter authenticates the test subject.

## EUDI-wallet relevancy

EUDI_specific | EUDI_required

## Technology

- OpenID4VCI
- SD-JWT VC
- Attestation-Based Client Authentication

## Preconditions

1. The Provider is enrolled by the Test Registrar (issuer catalogue section 3.3): its credential signer under the entity of its category (`QP-T` with a granted qualified EAA service on `TL-QEAA`, `PB-T` on `TL-PUB`, or `EP-T` under the rulebook anchor `CA-EP-T`), its status list signer under the revocation anchor of the entity of its category, its access and registration certificates.
2. The Provider is configured as `default_configuration_PP_1` (section 3.5) and trusts `TL-WP` for Wallet Providers.
3. Wallet Unit `CW-1` of `WP-A` (section 3.4): a valid WIA and a valid KA with `iso_18045_high`, neither revoked.
4. The adapter can create an offer for `SUBJ-1` (ICS-17).
5. The positive control `AP_WS_IA_MainInteraction_001` passed in the same variant.

## Test Scenario

1. Per variant:
    - `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`: The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its WIA is signed by a certificate issued under `WP-A`'s WIA anchor, the anchor `TL-WP` publishes, whose validity period ended one hour ago.
    - `SD+AC+Q`, `SD+AC+PB`, `SD+AC+E`: The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (authorization code flow with PAR and PKCE). `CW-1` runs `SCN-I`: pushed authorization request with WIA, PoP and DPoP proof, authorization request (the adapter authenticates `SUBJ-1`), token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its WIA is signed by a certificate issued under `WP-A`'s WIA anchor, the anchor `TL-WP` publishes, whose validity period ended one hour ago.
2. Per variant:
    - `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`: The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its WIA is signed by a certificate issued under `WP-A`'s WIA anchor, the anchor `TL-WP` publishes, whose validity period begins one day from now.
    - `SD+AC+Q`, `SD+AC+PB`, `SD+AC+E`: The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (authorization code flow with PAR and PKCE). `CW-1` runs `SCN-I`: pushed authorization request with WIA, PoP and DPoP proof, authorization request (the adapter authenticates `SUBJ-1`), token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its WIA is signed by a certificate issued under `WP-A`'s WIA anchor, the anchor `TL-WP` publishes, whose validity period begins one day from now.
3. Per variant:
    - `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`: The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that the signing certificate in the `x5c` header of its WIA is `WP-A`'s valid one with one bit of the signature value of the certificate flipped, so the signature of the anchor on it does not verify; the WIA is signed with the key of that certificate.
    - `SD+AC+Q`, `SD+AC+PB`, `SD+AC+E`: The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (authorization code flow with PAR and PKCE). `CW-1` runs `SCN-I`: pushed authorization request with WIA, PoP and DPoP proof, authorization request (the adapter authenticates `SUBJ-1`), token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that the signing certificate in the `x5c` header of its WIA is `WP-A`'s valid one with one bit of the signature value of the certificate flipped, so the signature of the anchor on it does not verify; the WIA is signed with the key of that certificate.
4. Per variant:
    - `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`: The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its WIA is signed by a certificate that names `WP-A`'s WIA anchor, the anchor `TL-WP` publishes, as its issuer, by issuer name and authority key identifier, but carries the signature of another key: a CA with the name of that anchor that `TL-WP` does not publish issued it.
    - `SD+AC+Q`, `SD+AC+PB`, `SD+AC+E`: The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (authorization code flow with PAR and PKCE). `CW-1` runs `SCN-I`: pushed authorization request with WIA, PoP and DPoP proof, authorization request (the adapter authenticates `SUBJ-1`), token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its WIA is signed by a certificate that names `WP-A`'s WIA anchor, the anchor `TL-WP` publishes, as its issuer, by issuer name and authority key identifier, but carries the signature of another key: a CA with the name of that anchor that `TL-WP` does not publish issued it.

## Expected results

1. Per variant:
    - `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`: The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_client`; never HTTP 5xx.
    - `SD+AC+Q`, `SD+AC+PB`, `SD+AC+E`: The Provider refuses the pushed authorization request, the first request that carries the WIA and its PoP, with HTTP 4xx and an OAuth error object with `error` `invalid_client`: it issues no `request_uri`, and so no authorization code, token or credential; never HTTP 5xx. A Provider that accepts the pushed authorization request and refuses only the token request has not rejected it.
2. Per variant:
    - `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`: The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_client`; never HTTP 5xx.
    - `SD+AC+Q`, `SD+AC+PB`, `SD+AC+E`: The Provider refuses the pushed authorization request, the first request that carries the WIA and its PoP, with HTTP 4xx and an OAuth error object with `error` `invalid_client`: it issues no `request_uri`, and so no authorization code, token or credential; never HTTP 5xx. A Provider that accepts the pushed authorization request and refuses only the token request has not rejected it.
3. Per variant:
    - `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`: The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_client`; never HTTP 5xx.
    - `SD+AC+Q`, `SD+AC+PB`, `SD+AC+E`: The Provider refuses the pushed authorization request, the first request that carries the WIA and its PoP, with HTTP 4xx and an OAuth error object with `error` `invalid_client`: it issues no `request_uri`, and so no authorization code, token or credential; never HTTP 5xx. A Provider that accepts the pushed authorization request and refuses only the token request has not rejected it.
4. Per variant:
    - `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`: The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_client`; never HTTP 5xx.
    - `SD+AC+Q`, `SD+AC+PB`, `SD+AC+E`: The Provider refuses the pushed authorization request, the first request that carries the WIA and its PoP, with HTTP 4xx and an OAuth error object with `error` `invalid_client`: it issues no `request_uri`, and so no authorization code, token or credential; never HTTP 5xx. A Provider that accepts the pushed authorization request and refuses only the token request has not rejected it.

## Comments

In the last step the signing certificate names the listed anchor as its issuer and has a valid signature, made by another key: a Provider that matches the issuer name or the key identifier and does not verify the signature with the key of the anchor accepts a WIA anybody can make (RFC 5280 section 6.1.3 (a)(1)).

The anchor is the right one and the WIA itself is valid and correctly signed: only the certification path fails (RFC 5280 section 6.1.3 (a): the signature and the validity period of every certificate of the path). In `AP_WS_SM_ClientAttestation_004_UF` the anchor is not on `TL-WP`; here it is.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`), `SD+AC+Q` (`P-Q`, `P-SD`, `P-AC`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`), `SD+AC+PB` (`P-PB`, `P-SD`, `P-AC`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`), `SD+AC+E` (`P-E`, `P-SD`, `P-AC`).
