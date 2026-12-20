# AP_WS_SM_ClientAttestation_018_UF

## Objective

- `SD+PA+Q`: Verify that the QEAA Provider rejects a WIA at the token endpoint in the pre-authorized code flow that carries no `x5c`, and a WIA whose `x5c` holds a trusted certificate of another key than the one that signed it; and record how it treats a WIA whose `x5c` also carries the trust anchor, and one whose signing certificate does not assert `digitalSignature`.
- `SD+AC+Q`: Verify that the QEAA Provider rejects a WIA at the pushed authorization request endpoint in the authorization code flow with PAR and PKCE that carries no `x5c`, and a WIA whose `x5c` holds a trusted certificate of another key than the one that signed it; and record how it treats a WIA whose `x5c` also carries the trust anchor, and one whose signing certificate does not assert `digitalSignature`.
- `SD+PA+PB`: Verify that the PuB-EAA Provider rejects a WIA at the token endpoint in the pre-authorized code flow that carries no `x5c`, and a WIA whose `x5c` holds a trusted certificate of another key than the one that signed it; and record how it treats a WIA whose `x5c` also carries the trust anchor, and one whose signing certificate does not assert `digitalSignature`.
- `SD+AC+PB`: Verify that the PuB-EAA Provider rejects a WIA at the pushed authorization request endpoint in the authorization code flow with PAR and PKCE that carries no `x5c`, and a WIA whose `x5c` holds a trusted certificate of another key than the one that signed it; and record how it treats a WIA whose `x5c` also carries the trust anchor, and one whose signing certificate does not assert `digitalSignature`.
- `SD+PA+E`: Verify that the non-qualified EAA Provider rejects a WIA at the token endpoint in the pre-authorized code flow that carries no `x5c`, and a WIA whose `x5c` holds a trusted certificate of another key than the one that signed it; and record how it treats a WIA whose `x5c` also carries the trust anchor, and one whose signing certificate does not assert `digitalSignature`.
- `SD+AC+E`: Verify that the non-qualified EAA Provider rejects a WIA at the pushed authorization request endpoint in the authorization code flow with PAR and PKCE that carries no `x5c`, and a WIA whose `x5c` holds a trusted certificate of another key than the one that signed it; and record how it treats a WIA whose `x5c` also carries the trust anchor, and one whose signing certificate does not assert `digitalSignature`.

## References

- [TS3] section 2.2.1.2
- [HAIP] section 4.4.1
- [RFC 5280] section 4.2.1.3
- [Attestation-Based Client Auth draft-12] sections 7.1 and 7.2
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
    - `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`: The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its WIA, signed by `WP-A`'s WIA signer, carries no `x5c` header.
    - `SD+AC+Q`, `SD+AC+PB`, `SD+AC+E`: The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (authorization code flow with PAR and PKCE). `CW-1` runs `SCN-I`: pushed authorization request with WIA, PoP and DPoP proof, authorization request (the adapter authenticates `SUBJ-1`), token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its WIA, signed by `WP-A`'s WIA signer, carries no `x5c` header.
2. Per variant:
    - `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`: The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its WIA is signed with a newly generated P-256 key, while its `x5c` header carries `WP-A`'s valid WIA signing certificate, which does not hold that key.
    - `SD+AC+Q`, `SD+AC+PB`, `SD+AC+E`: The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (authorization code flow with PAR and PKCE). `CW-1` runs `SCN-I`: pushed authorization request with WIA, PoP and DPoP proof, authorization request (the adapter authenticates `SUBJ-1`), token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its WIA is signed with a newly generated P-256 key, while its `x5c` header carries `WP-A`'s valid WIA signing certificate, which does not hold that key.
3. Per variant:
    - `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`: The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid, and the `x5c` header of its WIA carries, after `WP-A`'s WIA signing certificate, the certificate of the trust anchor that issued it.
    - `SD+AC+Q`, `SD+AC+PB`, `SD+AC+E`: The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (authorization code flow with PAR and PKCE). `CW-1` runs `SCN-I`: pushed authorization request with WIA, PoP and DPoP proof, authorization request (the adapter authenticates `SUBJ-1`), token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid, and the `x5c` header of its WIA carries, after `WP-A`'s WIA signing certificate, the certificate of the trust anchor that issued it.
4. Per variant:
    - `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`: The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its WIA is signed by a certificate issued under `WP-A`'s WIA anchor whose key usage extension asserts only `keyAgreement`, not `digitalSignature`.
    - `SD+AC+Q`, `SD+AC+PB`, `SD+AC+E`: The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (authorization code flow with PAR and PKCE). `CW-1` runs `SCN-I`: pushed authorization request with WIA, PoP and DPoP proof, authorization request (the adapter authenticates `SUBJ-1`), token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its WIA is signed by a certificate issued under `WP-A`'s WIA anchor whose key usage extension asserts only `keyAgreement`, not `digitalSignature`.

## Expected results

1. Per variant:
    - `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`: The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_client`; never HTTP 5xx.
    - `SD+AC+Q`, `SD+AC+PB`, `SD+AC+E`: The Provider refuses the pushed authorization request, the first request that carries the WIA and its PoP, with HTTP 4xx and an OAuth error object with `error` `invalid_client`: it issues no `request_uri`, and so no authorization code, token or credential; never HTTP 5xx. A Provider that accepts the pushed authorization request and refuses only the token request has not rejected it.
2. Per variant:
    - `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`: The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_client`; never HTTP 5xx.
    - `SD+AC+Q`, `SD+AC+PB`, `SD+AC+E`: The Provider refuses the pushed authorization request, the first request that carries the WIA and its PoP, with HTTP 4xx and an OAuth error object with `error` `invalid_client`: it issues no `request_uri`, and so no authorization code, token or credential; never HTTP 5xx. A Provider that accepts the pushed authorization request and refuses only the token request has not rejected it.
3. Whether the Provider rejects the request or issues the attestation is recorded; HTTP 5xx fails. HAIP 1.0 section 4.4.1 has the wallet send the signing certificate and optionally "a trust certificate chain excluding the trust anchor"; no rule has the Authorization Server refuse a chain that also carries the anchor, and the path validates without it.
4. Whether the Provider rejects the request or issues the attestation is recorded; HTTP 5xx fails. RFC 5280 section 4.2.1.3 defines `digitalSignature` as the bit for keys that verify signatures other than on certificates and CRLs; it states no rule that the verifier of a JWS refuse a key without it. Rejecting is the hardened behaviour, and what the reference validator does.

## Comments

Step 2 is the forgery a Provider must not fall for: the certificate in `x5c` is `WP-A`'s own and chains to `TL-WP`, but the WIA was signed with another key. Only the signature check tells.

Steps 3 and 4 are informational: the rule broken binds the party that builds the WIA, and no specification names the rejection (the rule of issuer catalogue section 8.3).

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`), `SD+AC+Q` (`P-Q`, `P-SD`, `P-AC`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`), `SD+AC+PB` (`P-PB`, `P-SD`, `P-AC`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`), `SD+AC+E` (`P-E`, `P-SD`, `P-AC`).
