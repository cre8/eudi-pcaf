# AP_WS_SM_ClientAttestation_021_UF

## Objective

- `SD+PA+Q`: Verify that the QEAA Provider rejects at the token endpoint in the pre-authorized code flow a WIA with `alg` `none`, and a PoP with `alg` `none`, protected with `HS256` keyed with the `cnf` public key, or signed with `ES256K`; and record how it treats a WIA that its Wallet Provider signed with `RS256`.
- `SD+AC+Q`: Verify that the QEAA Provider rejects at the pushed authorization request endpoint in the authorization code flow with PAR and PKCE a WIA with `alg` `none`, and a PoP with `alg` `none`, protected with `HS256` keyed with the `cnf` public key, or signed with `ES256K`; and record how it treats a WIA that its Wallet Provider signed with `RS256`.
- `SD+PA+PB`: Verify that the PuB-EAA Provider rejects at the token endpoint in the pre-authorized code flow a WIA with `alg` `none`, and a PoP with `alg` `none`, protected with `HS256` keyed with the `cnf` public key, or signed with `ES256K`; and record how it treats a WIA that its Wallet Provider signed with `RS256`.
- `SD+AC+PB`: Verify that the PuB-EAA Provider rejects at the pushed authorization request endpoint in the authorization code flow with PAR and PKCE a WIA with `alg` `none`, and a PoP with `alg` `none`, protected with `HS256` keyed with the `cnf` public key, or signed with `ES256K`; and record how it treats a WIA that its Wallet Provider signed with `RS256`.
- `SD+PA+E`: Verify that the non-qualified EAA Provider rejects at the token endpoint in the pre-authorized code flow a WIA with `alg` `none`, and a PoP with `alg` `none`, protected with `HS256` keyed with the `cnf` public key, or signed with `ES256K`; and record how it treats a WIA that its Wallet Provider signed with `RS256`.
- `SD+AC+E`: Verify that the non-qualified EAA Provider rejects at the pushed authorization request endpoint in the authorization code flow with PAR and PKCE a WIA with `alg` `none`, and a PoP with `alg` `none`, protected with `HS256` keyed with the `cnf` public key, or signed with `ES256K`; and record how it treats a WIA that its Wallet Provider signed with `RS256`.

## References

- [ARF] Annex 2, WUA_04, OIA_03
- [TS3] section 2.6
- [Attestation-Based Client Auth draft-12] sections 7.1 and 7.2
- [RFC 8725] sections 3.1 and 3.2
- [RFC 9126] section 2.1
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

1. The Provider is enrolled by the Test Registrar (issuer catalogue section 3.3): its credential signer under the entity of its category (`QP-T` with a granted qualified EAA service on `TL-QEAA`, `PB-T` on `TL-PUB`, or `EP-T` under the rulebook anchor `CA-EP-T`), its status list signer under the revocation anchor of the entity of its category, its access and registration certificates.
2. The Provider is configured as `default_configuration_PP_1` (section 3.5) and trusts `TL-WP` for Wallet Providers.
3. Wallet Unit `CW-1` of `WP-A` (section 3.4): a valid WIA and a valid KA with `iso_18045_high`, neither revoked.
4. The adapter can create an offer for `SUBJ-1` (ICS-17).
5. The positive control `AP_WS_IA_MainInteraction_001` passed in the same variant.

## Test Scenario

1. Per variant:
    - `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`: The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its WIA is an unsecured JWT with `alg` `none` and an empty signature, with the `x5c` header of the valid WIA.
    - `SD+AC+Q`, `SD+AC+PB`, `SD+AC+E`: The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (authorization code flow with PAR and PKCE). `CW-1` runs `SCN-I`: pushed authorization request with WIA, PoP and DPoP proof, authorization request (the adapter authenticates `SUBJ-1`), token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its WIA is an unsecured JWT with `alg` `none` and an empty signature, with the `x5c` header of the valid WIA.
2. Per variant:
    - `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`: The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its WIA is signed with `RS256` by an RSA key of 2048 bits, whose certificate is issued under `WP-A`'s WIA anchor and carried in `x5c`.
    - `SD+AC+Q`, `SD+AC+PB`, `SD+AC+E`: The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (authorization code flow with PAR and PKCE). `CW-1` runs `SCN-I`: pushed authorization request with WIA, PoP and DPoP proof, authorization request (the adapter authenticates `SUBJ-1`), token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its WIA is signed with `RS256` by an RSA key of 2048 bits, whose certificate is issued under `WP-A`'s WIA anchor and carried in `x5c`.
3. Per variant:
    - `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`: The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its WIA's PoP is an unsecured JWT with `alg` `none` and an empty signature.
    - `SD+AC+Q`, `SD+AC+PB`, `SD+AC+E`: The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (authorization code flow with PAR and PKCE). `CW-1` runs `SCN-I`: pushed authorization request with WIA, PoP and DPoP proof, authorization request (the adapter authenticates `SUBJ-1`), token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its WIA's PoP is an unsecured JWT with `alg` `none` and an empty signature.
4. Per variant:
    - `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`: The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its WIA's PoP is protected with `HS256`, keyed with the PEM encoding of the public key in the WIA's `cnf` claim.
    - `SD+AC+Q`, `SD+AC+PB`, `SD+AC+E`: The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (authorization code flow with PAR and PKCE). `CW-1` runs `SCN-I`: pushed authorization request with WIA, PoP and DPoP proof, authorization request (the adapter authenticates `SUBJ-1`), token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its WIA's PoP is protected with `HS256`, keyed with the PEM encoding of the public key in the WIA's `cnf` claim.
5. Per variant:
    - `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`: The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its WIA's PoP is signed with `ES256K` by a key on curve secp256k1, which its WIA, signed by `WP-A`'s WIA signer, carries in the `cnf` claim.
    - `SD+AC+Q`, `SD+AC+PB`, `SD+AC+E`: The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (authorization code flow with PAR and PKCE). `CW-1` runs `SCN-I`: pushed authorization request with WIA, PoP and DPoP proof, authorization request (the adapter authenticates `SUBJ-1`), token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its WIA's PoP is signed with `ES256K` by a key on curve secp256k1, which its WIA, signed by `WP-A`'s WIA signer, carries in the `cnf` claim.

## Expected results

1. Per variant:
    - `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`: The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_client` or `invalid_request`; never HTTP 5xx.
    - `SD+AC+Q`, `SD+AC+PB`, `SD+AC+E`: The Provider refuses the pushed authorization request, the first request that carries the WIA and its PoP, with HTTP 4xx and an OAuth error object with `error` `invalid_client` or `invalid_request`: it issues no `request_uri`, and so no authorization code, token or credential; never HTTP 5xx. A Provider that accepts the pushed authorization request and refuses only the token request has not rejected it.
2. Whether the Provider rejects the request or issues the attestation is recorded; HTTP 5xx fails. TS3 section 2.6 has the Wallet Provider sign a WIA with `ES256`, `ES384` or `ES512` ("No other curve-algorithm combinations are allowed for these purposes") and the Provider "support all of these". For the Provider, draft-ietf-oauth-attestation-based-client-auth-12 section 7.1, item 3, requires that the `alg` of the Client Attestation JWT "contains a registered algorithm [IANA.JOSE.ALGS], is not none, is supported by the application, and is acceptable per local policy" (draft 07 section 9, item 4, asked for "a registered asymmetric digital signature algorithm"): `RS256` is such an algorithm, and what the application supports is its own choice. Rejecting a WIA signed with an algorithm outside the `client_attestation_signing_alg_values_supported` the Provider publishes (`invalid_client`) is the hardened behaviour, and what the reference validator does.
3. Per variant:
    - `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`: The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_client` or `invalid_request`; never HTTP 5xx.
    - `SD+AC+Q`, `SD+AC+PB`, `SD+AC+E`: The Provider refuses the pushed authorization request, the first request that carries the WIA and its PoP, with HTTP 4xx and an OAuth error object with `error` `invalid_client` or `invalid_request`: it issues no `request_uri`, and so no authorization code, token or credential; never HTTP 5xx. A Provider that accepts the pushed authorization request and refuses only the token request has not rejected it.
4. Per variant:
    - `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`: The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_client`; never HTTP 5xx.
    - `SD+AC+Q`, `SD+AC+PB`, `SD+AC+E`: The Provider refuses the pushed authorization request, the first request that carries the WIA and its PoP, with HTTP 4xx and an OAuth error object with `error` `invalid_client`: it issues no `request_uri`, and so no authorization code, token or credential; never HTTP 5xx. A Provider that accepts the pushed authorization request and refuses only the token request has not rejected it.
5. Per variant:
    - `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`: The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_client`; never HTTP 5xx.
    - `SD+AC+Q`, `SD+AC+PB`, `SD+AC+E`: The Provider refuses the pushed authorization request, the first request that carries the WIA and its PoP, with HTTP 4xx and an OAuth error object with `error` `invalid_client`: it issues no `request_uri`, and so no authorization code, token or credential; never HTTP 5xx. A Provider that accepts the pushed authorization request and refuses only the token request has not rejected it.

## Comments

The two steps with `alg` `none` also pass with `invalid_request`, as the unsecured DPoP proof of `AP_WS_SM_TokenBinding_014_UF` does: the JWT has an empty signature part, a Provider that reads the header as a signed compact JWS refuses the value before it reads `alg`, and RFC 6749 section 5.2 has `invalid_request` for a request that is "otherwise malformed". draft-ietf-oauth-attestation-based-client-auth-12 section 7.4 names `invalid_client` as "the more general" code without requiring it (issuer catalogue sections 8.10 and 8.12).

Complements `AP_WS_SM_ClientAttestation_014_UF` (`ES256K` and `HS256` on the WIA). draft-ietf-oauth-attestation-based-client-auth-12 sections 7.1 and 7.2, item 3: the `alg` of each JWT "is not none"; section 5.1: the PoP "MUST be digitally signed using an asymmetric cryptographic algorithm", so `HS256` fails it; TS3 section 2.6 allows `ES256`, `ES384` and `ES512` only.

In the `ES256K` step the WIA is valid and names the secp256k1 key in `cnf`, so the algorithm of the PoP is the only difference; in the `RS256` step the RSA certificate is issued under the anchor of `WP-A`.

Step 2 is informational (the rule of issuer catalogue section 8.3, as `AP_WS_SM_KeyAttestation_018_UF` step 3 for the KA): the WIA is validly signed with `RS256`, a registered asymmetric algorithm, by an RSA certificate under the listed anchor. TS3 section 2.6 binds the Wallet Provider that signs; item 3 of section 7.1 of the draft leaves the choice of algorithm to the Provider.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`), `SD+AC+Q` (`P-Q`, `P-SD`, `P-AC`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`), `SD+AC+PB` (`P-PB`, `P-SD`, `P-AC`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`), `SD+AC+E` (`P-E`, `P-SD`, `P-AC`).
