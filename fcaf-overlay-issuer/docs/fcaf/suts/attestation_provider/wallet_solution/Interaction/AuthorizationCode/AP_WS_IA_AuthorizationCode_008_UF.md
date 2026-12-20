# AP_WS_IA_AuthorizationCode_008_UF

## Objective

- `SD+AC+Q`: Verify that the QEAA Provider rejects a token request with an authorization code it never issued, and one with an authorization code whose lifetime has passed, with `invalid_grant`.
- `SD+AC+PB`: Verify that the PuB-EAA Provider rejects a token request with an authorization code it never issued, and one with an authorization code whose lifetime has passed, with `invalid_grant`.
- `SD+AC+E`: Verify that the non-qualified EAA Provider rejects a token request with an authorization code it never issued, and one with an authorization code whose lifetime has passed, with `invalid_grant`.

## References

- [RFC 6749] sections 4.1.2, 4.1.3 and 5.2
- [HAIP] section 4
- [FAPI 2.0 Security Profile] section 5.3.2.1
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
5. The adapter completes the authentication of `SUBJ-1` at the Provider (`authenticateSubject`, ICS-03).
6. The positive control `AP_WS_IA_MainInteraction_001` passed in the same variant.

## Test Scenario

1. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format, authorization code grant with `issuer_state`. `CW-1` runs `SCN-I` as in `AP_WS_IA_MainInteraction_001`, except that the `code` of its token request is a random value of 32 octets (base64url), not the code of the authorization response (fault `token-request.authorization-code-unknown`).
2. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format, authorization code grant with `issuer_state`. `CW-1` runs `SCN-I` as in `AP_WS_IA_MainInteraction_001`, except that its token request is sent once the lifetime of the authorization code (ICS-03.authorization_code_lifetime, or the 60 seconds FAPI 2.0 Security Profile section 5.3.2.1 allows at most), plus the `T_skew` the Provider declares, plus one minute has passed since the authorization response (fault `token-request.authorization-code-expired`).

## Expected results

1. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_grant`; never HTTP 5xx.
2. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_grant`; never HTTP 5xx.

## Comments

RFC 6749 section 4.1.3: the authorization server MUST "verify that the authorization code is valid"; section 4.1.2: "The authorization code MUST expire shortly after it is issued"; section 5.2 defines `invalid_grant` for an authorization grant that "is invalid, expired, revoked". In step 1 the client authentication, the `code_verifier` and the `redirect_uri` are those of the valid flow, so the code is the only property that differs. Each step uses a new offer.

Step 2 waits the lifetime of the authorization code, plus the `T_skew` the Provider declares (ICS-14, at most 5 minutes), plus one minute, counted from the authorization response. The lifetime is the one the Provider declares (ICS-03.authorization_code_lifetime); without a declaration it is 60 seconds, the most the FAPI 2.0 Security Profile, section 5.3.2.1, allows ("shall issue authorization codes with a maximum lifetime of 60 seconds"), which HAIP 1.0 section 4 has the Authorization Server comply with. It runs only when the run allows the wait (`--max-wait`), and then last; otherwise it is NOT APPLICABLE in the run. OIDF `fapi2-…-ensure-token-endpoint-fails-with-expired-auth-code`.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+AC+Q` (`P-Q`, `P-SD`, `P-AC`), `SD+AC+PB` (`P-PB`, `P-SD`, `P-AC`), `SD+AC+E` (`P-E`, `P-SD`, `P-AC`).
