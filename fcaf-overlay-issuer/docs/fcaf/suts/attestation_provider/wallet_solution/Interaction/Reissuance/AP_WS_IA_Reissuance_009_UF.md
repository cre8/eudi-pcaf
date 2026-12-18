# AP_WS_IA_Reissuance_009_UF

## Objective

- `SD+PA+Q`: Verify that the QEAA Provider issues no access token for a refresh request without a DPoP proof, or with a DPoP proof whose `htm` or `htu` is not that of the request; and record whether it accepts a DPoP proof it has seen before.
- `SD+PA+PB`: Verify that the PuB-EAA Provider issues no access token for a refresh request without a DPoP proof, or with a DPoP proof whose `htm` or `htu` is not that of the request; and record whether it accepts a DPoP proof it has seen before.
- `SD+PA+E`: Verify that the non-qualified EAA Provider issues no access token for a refresh request without a DPoP proof, or with a DPoP proof whose `htm` or `htu` is not that of the request; and record whether it accepts a DPoP proof it has seen before.

## References

- [RFC 9449] sections 4.3, 5 and 11.1
- [HAIP] section 4
- [FAPI 2.0 Security Profile] section 5.3.2.1
- [CIR 2024/2982 amended] Article 4(1), Annex I clause 4.1 GEN-REQ-4.1-02, GEN-REQ-4.1-04

## Profile applicability

- Category: PID Provider, QEAA, PuB-EAA, non-qualified EAA Provider (which rulebooks)
- Formats issued per credential configuration: SD-JWT VC, mdoc. A PID Provider issues both (PID_02).
- Grants: pre-authorized code (with or without `tx_code`), authorization code. How the adapter authenticates the test subject.
- Re-issuance with a device-bound refresh token (ISSU_63, ISSU_65)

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

1. `CW-1` runs `SCN-I` for `SUBJ-1` without mutation; the token response carries a refresh token.
2. `CW-1` sends a token request with `grant_type` `refresh_token` and the refresh token of step 1, its WIA and a fresh PoP, and a DPoP proof of its original DPoP key, except that its refresh request (the token request with `grant_type` `refresh_token`) carries no `DPoP` header (fault `dpop.refresh-missing`).
3. `CW-1` sends a token request with `grant_type` `refresh_token` and the refresh token of step 1, its WIA and a fresh PoP, and a DPoP proof of its original DPoP key, except that the `htm` claim of the DPoP proof of its refresh request (the token request with `grant_type` `refresh_token`) is `GET` (fault `dpop.refresh-htm-wrong`).
4. `CW-1` sends a token request with `grant_type` `refresh_token` and the refresh token of step 1, its WIA and a fresh PoP, and a DPoP proof of its original DPoP key, except that the `htu` claim of the DPoP proof of its refresh request (the token request with `grant_type` `refresh_token`) is the URL of the request with the path segment `/other` appended (fault `dpop.refresh-htu-wrong`).
5. `CW-1` sends a token request with `grant_type` `refresh_token` and the refresh token of step 1, its WIA and a fresh PoP, and a DPoP proof of its original DPoP key; then a nonce request and a credential request with the new access token and a key proof of a fresh attested key. The refresh token of step 1 is used for the first time with a valid request.
6. `CW-1` sends a second token request with `grant_type` `refresh_token` and the refresh token in force after step 5, its WIA and a fresh PoP, in which the DPoP proof of its refresh request is the DPoP proof of the refresh request of step 5, unchanged (same `jti`, `htm` and `htu`) (fault `dpop.refresh-jti-replayed`).

## Expected results

1. Per variant:
    - `SD+PA+Q`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `QP-T` with its granted qualified EAA service on `TL-QEAA`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
    - `SD+PA+PB`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `PB-T` on `TL-PUB`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
    - `SD+PA+E`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `EP-T` under the anchor `CA-EP-T` that the rulebook of `default_credential_A` defines (`TA-EAA`), `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
2. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
3. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_dpop_proof`; never HTTP 5xx.
4. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_dpop_proof`; never HTTP 5xx.
5. Per variant:
    - `SD+PA+Q`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `QP-T` with its granted qualified EAA service on `TL-QEAA`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
    - `SD+PA+PB`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `PB-T` on `TL-PUB`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
    - `SD+PA+E`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `EP-T` under the anchor `CA-EP-T` that the rulebook of `default_credential_A` defines (`TA-EAA`), `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
6. Whether the Provider refuses the request (HTTP 4xx with an error object, the code recorded) or accepts it is recorded; HTTP 5xx fails. RFC 9449 section 11.1 says that servers "can store the jti value of each DPoP proof" to prevent its reuse, and states no rejection the server MUST give (issuer catalogue section 8.4).

## Comments

RFC 9449 section 5: a client that requests a DPoP-bound access token "MUST provide a valid DPoP proof JWT in a DPoP header when making an access token request", which "is applicable for all access token requests regardless of grant type (e.g., the common `authorization_code` and `refresh_token` grant types"; the FAPI 2.0 Security Profile (HAIP 1.0 section 4) lets the Authorization Server issue sender-constrained access tokens only, so a refresh request without a proof gets no access token (step 2; no specification names an error code for the absent proof). For an invalid proof RFC 9449 section 5 names `invalid_dpop_proof` (steps 3 and 4).

The key of the proof is not changed: a refresh token of a client that authenticates is bound to the client, not to the DPoP key (RFC 9449 section 5; issuer catalogue section 8.3, `AP_WS_IA_Reissuance_002_UF`).

The last step is the control of the faulty refresh requests before it: they all carry the refresh token of step 1, and the valid refresh shows that this token was in force throughout, so each rejection is of the one changed property and not of a refresh token the Provider had withdrawn.

Step 6 sends the DPoP proof of the refresh request of step 5 unchanged, within `T_proof` of it, with the refresh token that is in force after step 5; step 5 is its control, a refresh with a fresh proof.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`, `P-REISS`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`, `P-REISS`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`, `P-REISS`).
