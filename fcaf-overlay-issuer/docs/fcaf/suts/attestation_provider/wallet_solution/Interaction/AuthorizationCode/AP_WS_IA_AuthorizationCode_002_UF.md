# AP_WS_IA_AuthorizationCode_002_UF

## Objective

- `SD+AC+Q`: Verify that the QEAA Provider rejects a pushed authorization request without PKCE, one with the PKCE method `plain`, and one with a `code_challenge` and no `code_challenge_method`, for which the method defaults to `plain`.
- `SD+AC+PB`: Verify that the PuB-EAA Provider rejects a pushed authorization request without PKCE, one with the PKCE method `plain`, and one with a `code_challenge` and no `code_challenge_method`, for which the method defaults to `plain`.
- `SD+AC+E`: Verify that the non-qualified EAA Provider rejects a pushed authorization request without PKCE, one with the PKCE method `plain`, and one with a `code_challenge` and no `code_challenge_method`, for which the method defaults to `plain`.

## References

- [HAIP] section 4
- [FAPI 2.0 Security Profile] section 5.3.2.2
- [RFC 7636] section 4.3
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

1. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format, authorization code grant with `issuer_state`. `CW-1` runs `SCN-I` as in `AP_WS_IA_MainInteraction_001`, except that its pushed authorization request carries neither `code_challenge` nor `code_challenge_method` (fault `authorization.pkce-missing`).
2. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format, authorization code grant with `issuer_state`. `CW-1` runs `SCN-I` as in `AP_WS_IA_MainInteraction_001`, except that its pushed authorization request carries `code_challenge_method` `plain` and the `code_verifier` itself as `code_challenge` (fault `authorization.pkce-plain`).
3. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format, authorization code grant with `issuer_state`. `CW-1` runs `SCN-I` as in `AP_WS_IA_MainInteraction_001`, except that its pushed authorization request carries the `code_verifier` itself as `code_challenge` and no `code_challenge_method`, so that the method defaults to `plain` (RFC 7636 section 4.3) (fault `authorization.pkce-method-missing`).

## Expected results

1. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
2. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
3. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.

## Comments

OIDF `fapi2-…-par-ensure-pkce-required` and `fapi2-…-par-plain-pkce-rejected`. Each step uses a new offer.

Step 3 (issuer catalogue section 8.6): RFC 7636 section 4.3 says of `code_challenge_method` that it 'defaults to "plain" if not present in the request', so a request without it asks for `plain`. HAIP 1.0 section 4 requires "PKCE [RFC7636] with S256 as the code challenge method", and the FAPI 2.0 Security Profile, section 5.3.2.2, that the authorization server "shall require PKCE" with "S256 as the code challenge method". The request is that of step 2 without the method: its `code_challenge` is the `code_verifier` itself, so a Provider that takes the absent method as `plain` finds the verifier of the token request right and issues an access token, which fails the step. (With the S256 challenge such a Provider would refuse the token request for the verifier, and the step would pass without showing anything.) The fault is judged at the pushed authorization request, the authorization request or the token request, and the step must leave no access token.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+AC+Q` (`P-Q`, `P-SD`, `P-AC`), `SD+AC+PB` (`P-PB`, `P-SD`, `P-AC`), `SD+AC+E` (`P-E`, `P-SD`, `P-AC`).
