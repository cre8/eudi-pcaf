# PP_WS_SM_ClientAttestation_027_UF

## Objective

- `SD+PA`: Verify that the PID Provider issues no PID at the token endpoint in the pre-authorized code flow when the WIA gives it no status it can check: the WIA has no `client_status` claim, or its status index lies beyond the end of `SL-WP-A`.
- `SD+AC`: Verify that the PID Provider issues no PID at the pushed authorization request endpoint in the authorization code flow with PAR and PKCE when the WIA gives it no status it can check: the WIA has no `client_status` claim, or its status index lies beyond the end of `SL-WP-A`.

## References

- [ARF] Annex 2, ISSU_21, WUA_25
- [TS3] sections 2.4.2 and 2.4.3
- [Token Status List] section 8.3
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
    - `SD+PA`: The adapter creates a credential offer for `SUBJ-1` and the PID configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its WIA carries no `client_status` claim, and so no status reference.
    - `SD+AC`: The adapter creates a credential offer for `SUBJ-1` and the PID configuration in SD-JWT VC format (authorization code flow with PAR and PKCE). `CW-1` runs `SCN-I`: pushed authorization request with WIA, PoP and DPoP proof, authorization request (the adapter authenticates `SUBJ-1`), token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its WIA carries no `client_status` claim, and so no status reference.
2. Per variant:
    - `SD+PA`: The adapter creates a credential offer for `SUBJ-1` and the PID configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that the `idx` of the status reference in the `client_status` claim of its WIA is the number of entries of `SL-WP-A`, one beyond its last entry.
    - `SD+AC`: The adapter creates a credential offer for `SUBJ-1` and the PID configuration in SD-JWT VC format (authorization code flow with PAR and PKCE). `CW-1` runs `SCN-I`: pushed authorization request with WIA, PoP and DPoP proof, authorization request (the adapter authenticates `SUBJ-1`), token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that the `idx` of the status reference in the `client_status` claim of its WIA is the number of entries of `SL-WP-A`, one beyond its last entry.

## Expected results

1. The Provider issues no credential: it answers a request of the issuance with HTTP 4xx and an OAuth or OpenID4VCI error object (the report records which request it refuses); never HTTP 5xx.
2. The Provider issues no credential: it answers a request of the issuance with HTTP 4xx and an OAuth or OpenID4VCI error object (the report records which request it refuses); never HTTP 5xx.

## Comments

TS3 section 2.4.2: "A Wallet Provider SHALL include a `client_status` object in every WIA it issues"; section 2.4.3 and ISSU_21 have a PID Provider check the revocation status of the WIA it receives during issuance, which it cannot do without a status reference; Token Status List section 8.3 fails the validation of an index outside the list. As for `PP_WS_SM_ClientAttestation_013_UF`, no specification names the request at which the Provider refuses.

A PID Provider rejects (decision 2); an Attestation Provider follows its ICS-18 policy (`POLICY`).

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA` (`P-PID`, `P-SD`, `P-PA`), `SD+AC` (`P-PID`, `P-SD`, `P-AC`).
