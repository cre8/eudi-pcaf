# PP_WS_SM_ClientAttestation_002_UF

## Objective

- `SD+PA`: Verify that the PID Provider rejects a request without WIA, or with a WIA but without its PoP, at the token endpoint in the pre-authorized code flow.
- `SD+AC`: Verify that the PID Provider rejects a request without WIA, or with a WIA but without its PoP, at the pushed authorization request endpoint in the authorization code flow with PAR and PKCE.

## References

- [ARF] Annex 2, WUA_25, ISSU_21, ISSU_30a
- [Attestation-Based Client Auth draft-12] sections 4 and 5.1
- [CIR 2024/2982 amended] Article 4(3)(b), Annex I clause 4.4.3 AUTH-REQ-PROC-4.4.3-01, AUTH-REQ-PROC-4.4.3-02, AUTH-REQ-PROC-4.4.3-03, clause 4.5.2 TOKEN-REQ-PROC-4.5.2-01, TOKEN-REQ-PROC-4.5.2-02, TOKEN-REQ-PROC-4.5.2-03
- [CIR 2024/2979 amended] Article 6(2), Annex Ib point 2(b) TR-WIA-4, TR-WIA-4.1, TR-WIA-4.2, TR-WIA-4.3

## Profile applicability

- Category: PID Provider, QEAA, PuB-EAA, non-qualified EAA Provider (which rulebooks)
- Formats issued per credential configuration: SD-JWT VC, mdoc. A PID Provider issues both (PID_02).
- Grants: pre-authorized code (with or without `tx_code`), authorization code. How the adapter authenticates the test subject.

## EUDI-wallet relevancy

EUDI_specific | EUDI_required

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
    - `SD+PA`: The adapter creates a credential offer for `SUBJ-1` and the PID configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that the requests that authenticate the client (the token request, and in the authorization code flow first the pushed authorization request) carry neither an `OAuth-Client-Attestation` nor an `OAuth-Client-Attestation-PoP` header.
    - `SD+AC`: The adapter creates a credential offer for `SUBJ-1` and the PID configuration in SD-JWT VC format (authorization code flow with PAR and PKCE). `CW-1` runs `SCN-I`: pushed authorization request with WIA, PoP and DPoP proof, authorization request (the adapter authenticates `SUBJ-1`), token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that the requests that authenticate the client (the token request, and in the authorization code flow first the pushed authorization request) carry neither an `OAuth-Client-Attestation` nor an `OAuth-Client-Attestation-PoP` header.
2. Per variant:
    - `SD+PA`: The adapter creates a credential offer for `SUBJ-1` and the PID configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that the requests that authenticate the client (the token request, and in the authorization code flow first the pushed authorization request) carry the WIA but no `OAuth-Client-Attestation-PoP` header.
    - `SD+AC`: The adapter creates a credential offer for `SUBJ-1` and the PID configuration in SD-JWT VC format (authorization code flow with PAR and PKCE). `CW-1` runs `SCN-I`: pushed authorization request with WIA, PoP and DPoP proof, authorization request (the adapter authenticates `SUBJ-1`), token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that the requests that authenticate the client (the token request, and in the authorization code flow first the pushed authorization request) carry the WIA but no `OAuth-Client-Attestation-PoP` header.

## Expected results

1. Per variant:
    - `SD+PA`: The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_client`; never HTTP 5xx.
    - `SD+AC`: The Provider refuses the pushed authorization request, the first request that carries the WIA and its PoP, with HTTP 4xx and an OAuth error object with `error` `invalid_client`: it issues no `request_uri`, and so no authorization code, token or credential; never HTTP 5xx. A Provider that accepts the pushed authorization request and refuses only the token request has not rejected it.
2. Per variant:
    - `SD+PA`: The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_client`; never HTTP 5xx.
    - `SD+AC`: The Provider refuses the pushed authorization request, the first request that carries the WIA and its PoP, with HTTP 4xx and an OAuth error object with `error` `invalid_client`: it issues no `request_uri`, and so no authorization code, token or credential; never HTTP 5xx. A Provider that accepts the pushed authorization request and refuses only the token request has not rejected it.

## Comments

Step 2 under draft-ietf-oauth-attestation-based-client-auth-12: the request carries the WIA and a DPoP proof but no `OAuth-Client-Attestation-PoP`, which section 7 reads as the DPoP combined mode ("the receiving server MUST apply the validation rules of Section 7.3"). The DPoP key of the Conformance Wallet is not the key in the WIA's `cnf` claim, so a Provider that supports `attest_jwt_client_auth_dpop` refuses it by section 7.3, item 4, and one that does not "MUST reject the request" (section 7). Either way the request is refused; `invalid_client` is the code section 7.4 keeps as "the more general" one beside the optional `invalid_client_attestation`, which it names for keys that "do not match" and a proof of possession that "is not supported" (issuer catalogue section 8.12).

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA` (`P-PID`, `P-SD`, `P-PA`), `SD+AC` (`P-PID`, `P-SD`, `P-AC`).
