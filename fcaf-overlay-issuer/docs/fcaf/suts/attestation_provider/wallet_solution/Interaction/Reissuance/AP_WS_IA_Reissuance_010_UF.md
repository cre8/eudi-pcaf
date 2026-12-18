# AP_WS_IA_Reissuance_010_UF

## Objective

- `SD+PA+Q`: Verify that the QEAA Provider issues no access token for a refresh request whose DPoP proof has a signature that does not verify, `alg` `none` or a MAC algorithm, another `typ`, a `jwk` header with a private key or none, an `iat` outside the acceptance window or none, or no `jti`.
- `SD+PA+PB`: Verify that the PuB-EAA Provider issues no access token for a refresh request whose DPoP proof has a signature that does not verify, `alg` `none` or a MAC algorithm, another `typ`, a `jwk` header with a private key or none, an `iat` outside the acceptance window or none, or no `jti`.
- `SD+PA+E`: Verify that the non-qualified EAA Provider issues no access token for a refresh request whose DPoP proof has a signature that does not verify, `alg` `none` or a MAC algorithm, another `typ`, a `jwk` header with a private key or none, an `iat` outside the acceptance window or none, or no `jti`.

## References

- [RFC 9449] sections 4.2, 4.3, 5 and 11.1
- [RFC 6749] section 5.2
- [RFC 8725] section 2.1
- [HAIP] section 4
- [CIR 2024/2982 amended] Article 4(1), Annex I clause 4.1 GEN-REQ-4.1-02, GEN-REQ-4.1-04

## Profile applicability

- Category: PID Provider, QEAA, PuB-EAA, non-qualified EAA Provider (which rulebooks)
- Formats issued per credential configuration: SD-JWT VC, mdoc. A PID Provider issues both (PID_02).
- Grants: pre-authorized code (with or without `tx_code`), authorization code. How the adapter authenticates the test subject.
- Re-issuance with a device-bound refresh token (ISSU_63, ISSU_65)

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

1. `CW-1` runs `SCN-I` for `SUBJ-1` without mutation; the token response carries a refresh token.
2. `CW-1` sends a token request with `grant_type` `refresh_token` and the refresh token of step 1, its WIA and a fresh PoP, and a DPoP proof of its original DPoP key, except that one bit of the signature value of the DPoP proof of its refresh request (the token request with `grant_type` `refresh_token`) is flipped (fault `dpop.refresh-signature-bitflip`).
3. `CW-1` sends a token request with `grant_type` `refresh_token` and the refresh token of step 1, its WIA and a fresh PoP, and a DPoP proof of its original DPoP key, except that the DPoP proof of its refresh request (the token request with `grant_type` `refresh_token`) is an unsecured JWT with `alg` `none` and an empty signature (fault `dpop.refresh-alg-none`).
4. `CW-1` sends a token request with `grant_type` `refresh_token` and the refresh token of step 1, its WIA and a fresh PoP, and a DPoP proof of its original DPoP key, except that the DPoP proof of its refresh request (the token request with `grant_type` `refresh_token`) is protected with `HS256`, keyed with the PEM encoding of the public key in its `jwk` header (fault `dpop.refresh-hs256`).
5. `CW-1` sends a token request with `grant_type` `refresh_token` and the refresh token of step 1, its WIA and a fresh PoP, and a DPoP proof of its original DPoP key, except that the `typ` header of the DPoP proof of its refresh request (the token request with `grant_type` `refresh_token`) is `JWT` (fault `dpop.refresh-typ-jwt`).
6. `CW-1` sends a token request with `grant_type` `refresh_token` and the refresh token of step 1, its WIA and a fresh PoP, and a DPoP proof of its original DPoP key, except that the `jwk` header of the DPoP proof of its refresh request (the token request with `grant_type` `refresh_token`) also carries the private key member `d` of the DPoP key (fault `dpop.refresh-jwk-private`).
7. `CW-1` sends a token request with `grant_type` `refresh_token` and the refresh token of step 1, its WIA and a fresh PoP, and a DPoP proof of its original DPoP key, except that the DPoP proof of its refresh request (the token request with `grant_type` `refresh_token`) carries no `jwk` header (fault `dpop.refresh-jwk-missing`).
8. `CW-1` sends a token request with `grant_type` `refresh_token` and the refresh token of step 1, its WIA and a fresh PoP, and a DPoP proof of its original DPoP key, except that the `iat` claim of the DPoP proof of its refresh request (the token request with `grant_type` `refresh_token`) is the current time plus `T_skew` plus one hour (fault `dpop.refresh-iat-future`).
9. `CW-1` sends a token request with `grant_type` `refresh_token` and the refresh token of step 1, its WIA and a fresh PoP, and a DPoP proof of its original DPoP key, except that the `iat` claim of the DPoP proof of its refresh request (the token request with `grant_type` `refresh_token`) is the current time minus `T_proof` minus `T_skew` minus one hour (fault `dpop.refresh-iat-stale`).
10. `CW-1` sends a token request with `grant_type` `refresh_token` and the refresh token of step 1, its WIA and a fresh PoP, and a DPoP proof of its original DPoP key, except that the DPoP proof of its refresh request (the token request with `grant_type` `refresh_token`) carries no `iat` claim (fault `dpop.refresh-iat-missing`).
11. `CW-1` sends a token request with `grant_type` `refresh_token` and the refresh token of step 1, its WIA and a fresh PoP, and a DPoP proof of its original DPoP key, except that the DPoP proof of its refresh request (the token request with `grant_type` `refresh_token`) carries no `jti` claim (fault `dpop.refresh-jti-missing`).
12. `CW-1` sends a token request with `grant_type` `refresh_token` and the refresh token of step 1, its WIA and a fresh PoP, and a DPoP proof of its original DPoP key; then a nonce request and a credential request with the new access token and a key proof of a fresh attested key. The refresh token of step 1 is used for the first time with a valid request.

## Expected results

1. Per variant:
    - `SD+PA+Q`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `QP-T` with its granted qualified EAA service on `TL-QEAA`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
    - `SD+PA+PB`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `PB-T` on `TL-PUB`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
    - `SD+PA+E`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `EP-T` under the anchor `CA-EP-T` that the rulebook of `default_credential_A` defines (`TA-EAA`), `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
2. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_dpop_proof`; never HTTP 5xx.
3. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_dpop_proof` or `invalid_request`; never HTTP 5xx.
4. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_dpop_proof`; never HTTP 5xx.
5. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_dpop_proof`; never HTTP 5xx.
6. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_dpop_proof`; never HTTP 5xx.
7. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_dpop_proof`; never HTTP 5xx.
8. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_dpop_proof`; never HTTP 5xx.
9. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_dpop_proof`; never HTTP 5xx.
10. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_dpop_proof`; never HTTP 5xx.
11. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_dpop_proof`; never HTTP 5xx.
12. Per variant:
    - `SD+PA+Q`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `QP-T` with its granted qualified EAA service on `TL-QEAA`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
    - `SD+PA+PB`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `PB-T` on `TL-PUB`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
    - `SD+PA+E`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `EP-T` under the anchor `CA-EP-T` that the rulebook of `default_credential_A` defines (`TA-EAA`), `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.

## Comments

RFC 9449 section 4.3: "To validate a DPoP proof, the receiving server MUST ensure" that "All required claims per Section 4.2 are contained in the JWT" (item 3: `jti`, `htm`, `htu`, `iat`), that the `typ` header "has the value dpop+jwt" (item 4), that `alg` "indicates a registered asymmetric digital signature algorithm", "is not none" (item 5), that "the JWT signature verifies with the public key contained in the jwk JOSE Header Parameter" (item 6), that the `jwk` header "does not contain a private key" (item 7), and that the creation time "is within an acceptable window" (item 11). Section 5 applies the proof to "all access token requests regardless of grant type", and names the code the steps expect: "If the DPoP proof is invalid, the authorization server issues an error response per Section 5.2 of [RFC6749] with `invalid_dpop_proof` as the value of the error parameter", as steps 3 and 4 of `AP_WS_IA_Reissuance_009_UF` do.

The step with `alg` `none` accepts `invalid_request` as well as `invalid_dpop_proof`. An unsecured JWT has an empty signature part (RFC 7518 section 3.6), so a Provider that reads the `DPoP` header as a signed JWT in compact serialization refuses the value as malformed before it reads `alg`; RFC 6749 section 5.2 has `invalid_request` for a request that is "otherwise malformed". RFC 9449 section 5 names `invalid_dpop_proof` for an invalid proof and has no MUST for the code; the access token is refused either way, which is what item 5 of section 4.3 requires. The report records the code.

In every faulty step the proof carries the `htm` and `htu` of the request (at a resource also the `ath` of the access token) and a fresh `jti`, and where it is signed, the DPoP key of the session signs it; in the step with the private key the public members of `jwk` are those of that key. So the one changed property is the only reason to refuse the request.

The two steps that move `iat` out of the acceptance window (one hour beyond `T_skew` in the future, one hour beyond `T_proof` and `T_skew` in the past; issuer catalogue section 3.5) are NOT APPLICABLE where the Provider declares a DPoP server nonce (ICS-13.dpop_nonce Yes): item 11 has the creation time "determined by either the iat claim or a server managed timestamp via the nonce claim", so such a Provider need not look at `iat`. Without a server nonce `iat` is the only creation time there is, and section 11.1 applies: "servers MUST only accept DPoP proofs for a limited time after their creation". The step without `iat` applies to every Provider: `iat` is a required claim of section 4.2.

The refresh token and the client authentication (WIA and a fresh PoP) are those of a valid refresh. `AP_WS_IA_Reissuance_009_UF` sends the refresh request without a proof and with a wrong `htm` or `htu`; `AP_WS_SM_TokenBinding_014_UF` sends the faults of this test case with the first token request.

The last step is the control of the faulty refresh requests before it: they all carry the refresh token of step 1, and the valid refresh shows that this token was in force throughout, so each rejection is of the one changed property and not of a refresh token the Provider had withdrawn.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`, `P-REISS`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`, `P-REISS`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`, `P-REISS`).
