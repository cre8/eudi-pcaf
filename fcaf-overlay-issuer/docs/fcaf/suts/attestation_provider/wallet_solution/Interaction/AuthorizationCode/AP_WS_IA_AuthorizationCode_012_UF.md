# AP_WS_IA_AuthorizationCode_012_UF

## Objective

- `SD+AC+Q`: Verify that the QEAA Provider issues no token for a pushed authorization request that asks for another `response_type` than `code`.
- `SD+AC+PB`: Verify that the PuB-EAA Provider issues no token for a pushed authorization request that asks for another `response_type` than `code`.
- `SD+AC+E`: Verify that the non-qualified EAA Provider issues no token for a pushed authorization request that asks for another `response_type` than `code`.

## References

- [FAPI 2.0 Security Profile] section 5.3.2.2
- [HAIP] section 4
- [RFC 6749] sections 3.1.1 and 4.1.2.1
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
5. The adapter completes the authentication of `SUBJ-1` at the Provider (`authenticateSubject`, ICS-03).
6. The positive control `AP_WS_IA_MainInteraction_001` passed in the same variant.

## Test Scenario

1. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format, authorization code grant with `issuer_state`. `CW-1` runs `SCN-I` as in `AP_WS_IA_MainInteraction_001`, except that its pushed authorization request carries `response_type` `token` (the implicit grant of RFC 6749 section 4.2) instead of `code` (fault `authorization.response-type-token`).

## Expected results

1. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.

## Comments

HAIP 1.0 section 4 has the Authorization Server "comply with the provisions of [FAPI2_Security_Profile] that are applicable"; FAPI 2.0 Security Profile section 5.3.2.2: for flows that use the authorization endpoint, authorization servers "shall require the value of `response_type` described in [RFC6749] to be `code`". `token` asks for the implicit grant (RFC 6749 section 4.2), which returns an access token in the redirect, without the token request, its client authentication and its DPoP proof.

Every other parameter of the pushed request is that of the positive control. The rejection may come at the pushed authorization request (RFC 9126 section 2.1 has the request validated when it is pushed; `unsupported_response_type` or `invalid_request`), or at the authorization endpoint with a redirect carrying `error` or an error page; a Provider that ignores the parameter and issues an authorization code that leads to an access token fails, and so does one that redirects with a token. The expected result names no error code (issuer catalogue decision 1).

`AP_WS_IA_AuthorizationCode_007` checks that the redirect of a valid flow carries no token.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+AC+Q` (`P-Q`, `P-SD`, `P-AC`), `SD+AC+PB` (`P-PB`, `P-SD`, `P-AC`), `SD+AC+E` (`P-E`, `P-SD`, `P-AC`).
