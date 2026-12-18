# AP_WS_SM_ClientAttestation_012_UF

## Objective

- `SD+PA+Q`: Verify that the QEAA Provider rejects the WIA of a revoked Wallet Instance at the token endpoint in the pre-authorized code flow.
- `SD+AC+Q`: Verify that the QEAA Provider rejects the WIA of a revoked Wallet Instance at the pushed authorization request endpoint in the authorization code flow with PAR and PKCE.
- `SD+PA+PB`: Verify that the PuB-EAA Provider rejects the WIA of a revoked Wallet Instance at the token endpoint in the pre-authorized code flow.
- `SD+AC+PB`: Verify that the PuB-EAA Provider rejects the WIA of a revoked Wallet Instance at the pushed authorization request endpoint in the authorization code flow with PAR and PKCE.
- `SD+PA+E`: Verify that the non-qualified EAA Provider rejects the WIA of a revoked Wallet Instance at the token endpoint in the pre-authorized code flow.
- `SD+AC+E`: Verify that the non-qualified EAA Provider rejects the WIA of a revoked Wallet Instance at the pushed authorization request endpoint in the authorization code flow with PAR and PKCE.

## References

- [ARF] Annex 2, ISSU_21, ISSU_30a, WUA_25, WUA_26
- [Token Status List]
- [TS3] section 2.5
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

1. The Test Wallet Provider revokes the Wallet Instance of `CW-1`: the entry of its WIA in `SL-WP-A` is set to 1 (revoked), in a new version of the list signed under the revocation anchor of `WP-A` and served under a URL of this test case, to which the status reference of the following issuance points with the same index (a Provider may reuse a fetched `SL-WP-A` for its `ttl`).
2. Per variant:
    - `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`: The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid; its WIA refers to the revoked entry.
    - `SD+AC+Q`, `SD+AC+PB`, `SD+AC+E`: The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (authorization code flow with PAR and PKCE). `CW-1` runs `SCN-I`: pushed authorization request with WIA, PoP and DPoP proof, authorization request (the adapter authenticates `SUBJ-1`), token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid; its WIA refers to the revoked entry.

## Expected results

1. The Test Wallet Provider serves the list; recorded in the report.
2. The Provider issues no credential: it answers a request of the issuance with HTTP 4xx and an OAuth or OpenID4VCI error object (the report records which request it refuses); never HTTP 5xx.

## Comments

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`), `SD+AC+Q` (`P-Q`, `P-SD`, `P-AC`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`), `SD+AC+PB` (`P-PB`, `P-SD`, `P-AC`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`), `SD+AC+E` (`P-E`, `P-SD`, `P-AC`).
