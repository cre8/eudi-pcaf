# AP_WS_SM_TokenBinding_013

## Objective

- `SD+PA+Q`, `SD+AC+Q`: Verify that the token response of the QEAA Provider is as RFC 6749 defines it and not cacheable: `application/json` with `Cache-Control: no-store`, `access_token` and `token_type`, an `expires_in` that is a positive number where present, and tokens long enough to hold 128 bits of entropy.
- `SD+PA+PB`, `SD+AC+PB`: Verify that the token response of the PuB-EAA Provider is as RFC 6749 defines it and not cacheable: `application/json` with `Cache-Control: no-store`, `access_token` and `token_type`, an `expires_in` that is a positive number where present, and tokens long enough to hold 128 bits of entropy.
- `SD+PA+E`, `SD+AC+E`: Verify that the token response of the non-qualified EAA Provider is as RFC 6749 defines it and not cacheable: `application/json` with `Cache-Control: no-store`, `access_token` and `token_type`, an `expires_in` that is a positive number where present, and tokens long enough to hold 128 bits of entropy.

## References

- [RFC 6749] section 5.1
- [RFC 6749] section 10.10
- [FAPI 2.0 Security Profile] section 5.4.1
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

## Test Scenario

1. Per variant:
    - `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`: `CW-1` runs `SCN-I` for `SUBJ-1` without mutation in the pre-authorized code flow, up to the token response.
    - `SD+AC+Q`, `SD+AC+PB`, `SD+AC+E`: `CW-1` runs `SCN-I` for `SUBJ-1` without mutation in the authorization code flow with PAR and PKCE, up to the token response.

## Expected results

1. Per variant:
    - `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`: The token response is HTTP 200 with the media type `application/json` and `Cache-Control: no-store`. Its body carries `access_token` and `token_type` as strings; `expires_in`, where present, is a positive integer as a JSON number, and `refresh_token`, where present, a string. The access token and a refresh token have at least 20 characters. An absent `expires_in` and an absent `Pragma: no-cache` are recorded.
    - `SD+AC+Q`, `SD+AC+PB`, `SD+AC+E`: The token response is HTTP 200 with the media type `application/json` and `Cache-Control: no-store`. Its body carries `access_token` and `token_type` as strings; `expires_in`, where present, is a positive integer as a JSON number, and `refresh_token`, where present, a string. The access token, the authorization code and a refresh token have at least 20 characters. An absent `expires_in` and an absent `Pragma: no-cache` are recorded.

## Comments

RFC 6749 section 5.1: "The authorization server MUST include the HTTP "Cache-Control" response header field [RFC2616] with a value of "no-store" in any response containing tokens, credentials, or other sensitive information"; the parameters "are included in the entity-body of the HTTP response using the "application/json" media type", `access_token` and `token_type` are REQUIRED, `expires_in` is RECOMMENDED, and "numerical values are included as JSON numbers".

The same sentence of section 5.1 asks for "the "Pragma" response header field [RFC2616] with a value of "no-cache"". RFC 9111 section 5.4 deprecates `Pragma`, and the OAuth 2.1 draft no longer asks for it; the suite records its absence and does not fail it (issuer catalogue section 8.2).

FAPI 2.0 Security Profile section 5.4.1, which HAIP 1.0 section 4 applies: "Credentials not intended for handling by end-users (e.g., access tokens, refresh tokens, authorization codes, etc.) shall be created with at least 128 bits of entropy" (RFC 6749 section 10.10: the probability of guessing them "MUST be less than or equal to 2^(-128)"). Entropy cannot be measured on one value; a value of fewer than 20 of the 95 characters RFC 6749 Appendix A allows cannot hold 128 bits, and that is what fails. The length of a pre-authorized code is recorded: no specification names an entropy for it.

`token_type` `DPoP` and the binding of the token are `AP_WS_SM_TokenBinding_001`; the lifetime `expires_in` states is enforced in `AP_WS_SM_TokenBinding_007_UF`.

In the authorization code flow the adapter completes the authentication of `SUBJ-1` at the Provider (`authenticateSubject`, ICS-03); the token request then carries the authorization code, whose length is checked too.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`), `SD+AC+Q` (`P-Q`, `P-SD`, `P-AC`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`), `SD+AC+PB` (`P-PB`, `P-SD`, `P-AC`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`), `SD+AC+E` (`P-E`, `P-SD`, `P-AC`).
