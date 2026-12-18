# AP_WS_SM_TokenBinding_011_UF

## Objective

- `SD+PA+Q`: Verify that the token endpoint of the QEAA Provider issues no access token for a token request without a DPoP proof, or with a DPoP proof whose `htm` or `htu` is not that of the request; and record whether it accepts a DPoP proof it has seen before.
- `SD+PA+PB`: Verify that the token endpoint of the PuB-EAA Provider issues no access token for a token request without a DPoP proof, or with a DPoP proof whose `htm` or `htu` is not that of the request; and record whether it accepts a DPoP proof it has seen before.
- `SD+PA+E`: Verify that the token endpoint of the non-qualified EAA Provider issues no access token for a token request without a DPoP proof, or with a DPoP proof whose `htm` or `htu` is not that of the request; and record whether it accepts a DPoP proof it has seen before.

## References

- [HAIP] section 4
- [FAPI 2.0 Security Profile] section 5.3.2.1
- [RFC 9449] section 5
- [RFC 9449] section 4.3
- [RFC 9449] section 11.1
- [CIR 2024/2982 amended] Article 4(1), Annex I clause 4.1 GEN-REQ-4.1-02, GEN-REQ-4.1-04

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

1. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that its token request carries no `DPoP` header (fault `dpop.token-missing`).
2. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that the `htm` claim of the DPoP proof of its token request is `GET` (fault `dpop.token-htm-wrong`).
3. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that the `htu` claim of the DPoP proof of its token request is the URL of the request with the path segment `/other` appended (fault `dpop.token-htu-wrong`).
4. `CW-1` runs `SCN-I` for `SUBJ-1` without mutation.
5. `CW-1` starts `SCN-I` for `SUBJ-1` with a new offer as in the positive control `AP_WS_IA_MainInteraction_001`, except that the DPoP proof of its token request is the DPoP proof of the token request of step 4, unchanged (same `jti`, `htm` and `htu`) (fault `dpop.token-jti-replayed`); it sends no credential request.

## Expected results

1. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
2. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_dpop_proof`; never HTTP 5xx.
3. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_dpop_proof`; never HTTP 5xx.
4. Per variant:
    - `SD+PA+Q`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `QP-T` with its granted qualified EAA service on `TL-QEAA`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
    - `SD+PA+PB`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `PB-T` on `TL-PUB`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
    - `SD+PA+E`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `EP-T` under the anchor `CA-EP-T` that the rulebook of `default_credential_A` defines (`TA-EAA`), `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
5. Whether the Provider refuses the request (HTTP 4xx with an error object, the code recorded) or accepts it is recorded; HTTP 5xx fails. RFC 9449 section 11.1 says that servers "can store the jti value of each DPoP proof" to prevent its reuse, and states no rejection the server MUST give (issuer catalogue section 8.4).

## Comments

Step 1: HAIP 1.0 section 4 has the Authorization Server comply with the FAPI 2.0 Security Profile, whose section 5.3.2.1 says it "shall only issue sender-constrained access tokens", with DPoP as the method HAIP requires; RFC 9449 section 5: "the client MUST provide a valid DPoP proof JWT in a DPoP header when making an access token request to the authorization server's token endpoint". A token request without a proof therefore gets no access token. The expected result names no error code: no specification names one for an absent proof.

Steps 2 and 3 expect `invalid_dpop_proof`: RFC 9449 section 5, "If the DPoP proof is invalid, the authorization server issues an error response per Section 5.2 of [RFC6749] with `invalid_dpop_proof` as the value of the error parameter." At a resource (`AP_WS_SM_TokenBinding_002_UF` to `_004_UF`) section 7.1 has the error parameter as a SHOULD, so those test cases name no code.

No access token and no bound key exist at the token endpoint, so `ath` and the key mismatch of the credential endpoint do not apply here. In the authorization code flow the key of the token request must be that of the pushed authorization request: `AP_WS_SM_TokenBinding_012_UF`.

Step 5 sends a new offer's token request with the DPoP proof of the token request of step 4, within `T_proof` of it. The proof names the DPoP key of step 4, so a token issued for it is bound to that key; the step ends after the token response. It is NOT APPLICABLE where step 4 obtained no access token.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`).
