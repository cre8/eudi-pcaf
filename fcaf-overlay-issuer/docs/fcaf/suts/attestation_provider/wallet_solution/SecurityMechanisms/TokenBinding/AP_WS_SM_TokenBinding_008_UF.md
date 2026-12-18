# AP_WS_SM_TokenBinding_008_UF

## Objective

- `SD+PA+Q`: Verify that the QEAA Provider rejects a credential request that presents no access token, a value the Authorization Server never issued, its access token with one character changed, the access token of the session of another Wallet Unit, or its access token in the query of the request URL.
- `SD+PA+PB`: Verify that the PuB-EAA Provider rejects a credential request that presents no access token, a value the Authorization Server never issued, its access token with one character changed, the access token of the session of another Wallet Unit, or its access token in the query of the request URL.
- `SD+PA+E`: Verify that the non-qualified EAA Provider rejects a credential request that presents no access token, a value the Authorization Server never issued, its access token with one character changed, the access token of the session of another Wallet Unit, or its access token in the query of the request URL.

## References

- [RFC 6750] sections 2.3, 3 and 3.1
- [OpenID4VCI] section 8.3.1.1
- [RFC 9449] section 7.1
- [FAPI 2.0 Security Profile] section 5.3.4
- [HAIP] section 4
- [CIR 2024/2982 amended] Article 4(1), Annex I clause 4.1 GEN-REQ-4.1-02, GEN-REQ-4.1-04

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
5. Wallet Unit `CW-2` of `WP-A` (section 3.4).
6. The positive control `AP_WS_IA_MainInteraction_001` passed in the same variant.

## Test Scenario

1. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that its credential request carries no `Authorization` header, and so no access token; its DPoP proof is the valid one for the access token of the session (fault `access-token.missing`).
2. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that its credential request presents, with the scheme `DPoP`, a random value of 32 octets (base64url) the Authorization Server never issued, instead of its access token; the `ath` of its DPoP proof is the hash of the value it presents (fault `access-token.random`).
3. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that the access token its credential request presents is the one the token response issued with one character in its middle replaced by another one; the `ath` of its DPoP proof is the hash of the value it presents (fault `access-token.tampered`).
4. `CW-2` runs `SCN-I` for `SUBJ-1` without mutation up to the token response and sends no credential request (another session; its access token, not yet presented anywhere, is used in step 5).
5. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that its credential request presents the access token the Authorization Server issued to the session of another Wallet Unit, with a DPoP proof of its own DPoP key whose `ath` is the hash of that token (fault `access-token.foreign`).
6. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that its credential request carries no `Authorization` header and presents its access token in the query of the request URL instead (`access_token`, RFC 6750 section 2.3); its DPoP proof is the valid one for that access token (fault `access-token.in-query`).

## Expected results

1. The Provider issues no credential and answers with HTTP 4xx (HTTP 401 with a `WWW-Authenticate` header, RFC 6750 section 3). An error object is not required: RFC 6750 section 3.1 says that the resource server "SHOULD NOT include an error code or other error information" where the request lacks any authentication information. Never HTTP 5xx.
2. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
3. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
4. The token response carries `token_type` `DPoP`. Where the access token is a JWT, its `cnf.jkt` is the JWK SHA-256 thumbprint of the DPoP key of `CW-2`.
5. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
6. The Provider issues no credential and answers with HTTP 4xx (HTTP 401 with a `WWW-Authenticate` header, RFC 6750 section 3). An error object is not required: RFC 6750 section 3.1 says that the resource server "SHOULD NOT include an error code or other error information" where the request lacks any authentication information. Never HTTP 5xx.

## Comments

OpenID4VCI 1.0 section 8.3.1.1: "If the Credential Request does not contain an Access Token that enables issuance of a requested Credential, the Credential Endpoint returns an authorization error response such as defined in Section 3 of [RFC6750]." In steps 1 to 3 the DPoP proof is the valid one for the value the request presents (its `ath` is the hash of that value), so the access token is the only property that differs from the positive control.

Steps 2, 3 and 5 name no error code (issuer catalogue decision 1): RFC 6750 section 3 has the `error` attribute as a SHOULD, and RFC 9449 section 7.1 likewise ("An error parameter ... SHOULD be included to indicate the reason why the request was declined, if the request included an access token but failed authentication"); `invalid_token` is the code RFC 6750 section 3.1 defines for these requests, and the code the Provider answers with is recorded.

Step 5 is the counterpart of `AP_WS_SM_TokenBinding_003_UF`: there the DPoP key is another one, here the access token is: a token taken from another Wallet Unit, presented with a DPoP proof of the key of `CW-1`. RFC 9449 section 7.1 has the resource server "check that the public key of the DPoP proof matches the public key to which the access token is bound per Section 6". `CW-2` sends no credential request in step 4, so its access token is unused when step 5 presents it: a Provider that serves one credential request per access token has no second reason to refuse it.

Step 6 (issuer catalogue section 8.8): HAIP 1.0 section 4 has the Credential Issuer "comply with the provisions of [FAPI2_Security_Profile] that are applicable", and FAPI 2.0 Security Profile section 5.3.4 says that resource servers "shall not accept access tokens in the query parameters stated in Section 2.3 of OAuth 2.0 Bearer Token Usage [RFC6750]". The access token is the valid one of the session, unused, and the DPoP proof is the valid one for it (`htu` is the URL without its query, RFC 9449 section 4.2), so a Provider that reads `access_token` from the query has everything it needs to issue; where it sits is the only property that differs. As in step 1, the request carries no `Authorization` header, so an HTTP 4xx without an error object passes. A token in a URL ends up in logs and in the `Referer` header (RFC 6750 section 5.3).

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`).
