# PP_WS_SM_ClientAttestation_026_UF

## Objective

- `SD+PA`: Verify that the PID Provider rejects at the token endpoint in the pre-authorized code flow a PoP whose `iss` is not the `client_id` of the request, and a PoP whose `iat` lies in the future beyond `T_skew`.
- `SD+AC`: Verify that the PID Provider rejects at the pushed authorization request endpoint in the authorization code flow with PAR and PKCE a PoP whose `iss` is not the `client_id` of the request, and a PoP whose `iat` lies in the future beyond `T_skew`.

## References

- [Attestation-Based Client Auth] sections 5.2, 9 and 10.6
- [RFC 9126] section 2.1
- [CIR 2024/2982 amended] Article 4(3)(b), Annex I clause 4.4.3 AUTH-REQ-PROC-4.4.3-01, AUTH-REQ-PROC-4.4.3-02, AUTH-REQ-PROC-4.4.3-03, clause 4.5.2 TOKEN-REQ-PROC-4.5.2-01, TOKEN-REQ-PROC-4.5.2-02, TOKEN-REQ-PROC-4.5.2-03
- [CIR 2024/2979 amended] Article 6(2), Annex Ib point 2(b) TR-WIA-4, TR-WIA-4.1, TR-WIA-4.2, TR-WIA-4.3

## Profile applicability

- Category: PID Provider, QEAA, PuB-EAA, non-qualified EAA Provider (which rulebooks)
- Formats issued per credential configuration: SD-JWT VC, mdoc. A PID Provider issues both (PID_02).
- Grants: pre-authorized code (with or without `tx_code`), authorization code. How the adapter authenticates the test subject.

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Technology

- OpenID4VCI
- SD-JWT VC
- Attestation-Based Client Authentication

## Preconditions

1. The Provider is enrolled by the Test Registrar (issuer catalogue section 3.3): its credential signer under `PP-T` on `TL-PID`, its status list signer under the revocation anchor of `PP-T`, its access and registration certificates.
2. The Provider is configured as `default_configuration_PP_1` (section 3.5) and trusts `TL-WP` for Wallet Providers.
3. Wallet Unit `CW-1` of `WP-A` (section 3.4): a valid WIA and a valid KA with `iso_18045_high`, neither revoked.
4. The adapter can create an offer for `SUBJ-1` (ICS-17).
5. The positive control `PP_WS_IA_MainInteraction_001` passed in the same variant.

## Test Scenario

1. Per variant:
    - `SD+PA`: The adapter creates a credential offer for `SUBJ-1` and the PID configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that the `iss` claim of its WIA's PoP is `other-wallet-unit`, while the request and the WIA's `sub` carry the `client_id` of the Wallet Unit.
    - `SD+AC`: The adapter creates a credential offer for `SUBJ-1` and the PID configuration in SD-JWT VC format (authorization code flow with PAR and PKCE). `CW-1` runs `SCN-I`: pushed authorization request with WIA, PoP and DPoP proof, authorization request (the adapter authenticates `SUBJ-1`), token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that the `iss` claim of its WIA's PoP is `other-wallet-unit`, while the request and the WIA's `sub` carry the `client_id` of the Wallet Unit.
2. Per variant:
    - `SD+PA`: The adapter creates a credential offer for `SUBJ-1` and the PID configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that the `iat` claim of its WIA's PoP is the current time plus `T_skew` plus one hour.
    - `SD+AC`: The adapter creates a credential offer for `SUBJ-1` and the PID configuration in SD-JWT VC format (authorization code flow with PAR and PKCE). `CW-1` runs `SCN-I`: pushed authorization request with WIA, PoP and DPoP proof, authorization request (the adapter authenticates `SUBJ-1`), token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that the `iat` claim of its WIA's PoP is the current time plus `T_skew` plus one hour.

## Expected results

1. Per variant:
    - `SD+PA`: The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_client`; never HTTP 5xx.
    - `SD+AC`: The Provider refuses the pushed authorization request, the first request that carries the WIA and its PoP, with HTTP 4xx and an OAuth error object with `error` `invalid_client`: it issues no `request_uri`, and so no authorization code, token or credential; never HTTP 5xx. A Provider that accepts the pushed authorization request and refuses only the token request has not rejected it.
2. Per variant:
    - `SD+PA`: The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_client`; never HTTP 5xx.
    - `SD+AC`: The Provider refuses the pushed authorization request, the first request that carries the WIA and its PoP, with HTTP 4xx and an OAuth error object with `error` `invalid_client`: it issues no `request_uri`, and so no authorization code, token or credential; never HTTP 5xx. A Provider that accepts the pushed authorization request and refuses only the token request has not rejected it.

## Comments

draft-ietf-oauth-attestation-based-client-auth-07 section 9, item 13: a `client_id` in the request "matches the sub claim" of the WIA and the `iss` of the PoP; item 9 has the creation time of the PoP checked against an acceptable window; section 10.6: PoPs "outside this time window MUST be rejected". `PP_WS_SM_ClientAttestation_009_UF` has the stale `iat`; this is the other side of the window.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA` (`P-PID`, `P-SD`, `P-PA`), `SD+AC` (`P-PID`, `P-SD`, `P-AC`).
