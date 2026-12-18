# AP_WS_IA_AuthorizationCode_009_UF

## Objective

- `SD+AC+Q`: Verify that the QEAA Provider issues no authorization code for an authorization request with a `request_uri` no pushed authorization request returned, for one that names another client than the one that pushed the request, and for one without `client_id`.
- `SD+AC+PB`: Verify that the PuB-EAA Provider issues no authorization code for an authorization request with a `request_uri` no pushed authorization request returned, for one that names another client than the one that pushed the request, and for one without `client_id`.
- `SD+AC+E`: Verify that the non-qualified EAA Provider issues no authorization code for an authorization request with a `request_uri` no pushed authorization request returned, for one that names another client than the one that pushed the request, and for one without `client_id`.

## References

- [RFC 9126] sections 2.2 and 4
- [RFC 6749] sections 4.1.1 and 4.1.2.1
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
6. Wallet Unit `CW-2` of `WP-A` (section 3.4).
7. The positive control `AP_WS_IA_MainInteraction_001` passed in the same variant.

## Test Scenario

1. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format, authorization code grant with `issuer_state`. `CW-1` runs `SCN-I` as in `AP_WS_IA_MainInteraction_001`, except that the `request_uri` of its authorization request is `urn:ietf:params:oauth:request_uri:` followed by a random value of 32 octets (base64url), which no pushed authorization request returned; its valid pushed authorization request is sent before and its `request_uri` is not used (fault `authorization.request-uri-forged`).
2. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format, authorization code grant with `issuer_state`. `CW-1` runs `SCN-I` as in `AP_WS_IA_MainInteraction_001`, except that its authorization request carries the `request_uri` its pushed authorization request returned together with the `client_id` of the Wallet Unit `CW-2`, which did not push the request (fault `authorization.client-id-other`).
3. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format, authorization code grant with `issuer_state`. `CW-1` runs `SCN-I` as in `AP_WS_IA_MainInteraction_001`, except that its authorization request carries the `request_uri` its pushed authorization request returned and no `client_id` (fault `authorization.client-id-missing`).

## Expected results

1. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
2. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
3. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.

## Comments

RFC 9126 section 2.2: "The `request_uri` value MUST be bound to the client that posted the authorization request"; section 4: "The authorization server MUST validate authorization requests arising from a pushed request as it would any other authorization request." RFC 6749 section 4.1.1 has `client_id` REQUIRED in an authorization request. In every step the pushed authorization request before it is the valid one of the positive control.

The authorization endpoint rejects with a redirect carrying `error`, or, where it cannot name the client or its `redirect_uri`, with an error page (HTTP 4xx; RFC 6749 section 4.1.2.1: "the authorization server SHOULD inform the resource owner of the error and MUST NOT automatically redirect the user-agent to the invalid redirection URI"); either passes. A Provider that issues a code and refuses its redemption at the token endpoint also passes; an access token does not. Each step uses a new offer.

`AP_WS_IA_AuthorizationCode_004_UF` covers a `request_uri` used twice and one used after `expires_in`; `AP_WS_IA_AuthorizationCode_005_UF` the authorization code redeemed by another client. OIDF `fapi2-…-par-attempt-to-use-request_uri-for-different-client`.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+AC+Q` (`P-Q`, `P-SD`, `P-AC`), `SD+AC+PB` (`P-PB`, `P-SD`, `P-AC`), `SD+AC+E` (`P-E`, `P-SD`, `P-AC`).
