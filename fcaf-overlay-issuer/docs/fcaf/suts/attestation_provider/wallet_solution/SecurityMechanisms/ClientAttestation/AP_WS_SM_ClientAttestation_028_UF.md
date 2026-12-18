# AP_WS_SM_ClientAttestation_028_UF

## Objective

- `SD+PA+Q`: Record how the QEAA Provider treats the WIA of a suspended Wallet Instance at the token endpoint in the pre-authorized code flow: its entry in `SL-WP-A` is 0x02 (`SUSPENDED`).
- `SD+AC+Q`: Record how the QEAA Provider treats the WIA of a suspended Wallet Instance at the pushed authorization request endpoint in the authorization code flow with PAR and PKCE: its entry in `SL-WP-A` is 0x02 (`SUSPENDED`).
- `SD+PA+PB`: Record how the PuB-EAA Provider treats the WIA of a suspended Wallet Instance at the token endpoint in the pre-authorized code flow: its entry in `SL-WP-A` is 0x02 (`SUSPENDED`).
- `SD+AC+PB`: Record how the PuB-EAA Provider treats the WIA of a suspended Wallet Instance at the pushed authorization request endpoint in the authorization code flow with PAR and PKCE: its entry in `SL-WP-A` is 0x02 (`SUSPENDED`).
- `SD+PA+E`: Record how the non-qualified EAA Provider treats the WIA of a suspended Wallet Instance at the token endpoint in the pre-authorized code flow: its entry in `SL-WP-A` is 0x02 (`SUSPENDED`).
- `SD+AC+E`: Record how the non-qualified EAA Provider treats the WIA of a suspended Wallet Instance at the pushed authorization request endpoint in the authorization code flow with PAR and PKCE: its entry in `SL-WP-A` is 0x02 (`SUSPENDED`).

## References

- [Token Status List] section 7.1
- [TS3] sections 2.4 and 2.5
- [ARF] Annex 2, ISSU_21
- [CIR 2024/2982 amended] Article 4(3)(b), Annex I clause 4.4.3 AUTH-REQ-PROC-4.4.3-01, AUTH-REQ-PROC-4.4.3-02, AUTH-REQ-PROC-4.4.3-03, clause 4.5.2 TOKEN-REQ-PROC-4.5.2-01, TOKEN-REQ-PROC-4.5.2-02, TOKEN-REQ-PROC-4.5.2-03
- [CIR 2024/2979 amended] Article 6(2), Annex Ib point 2(b) TR-WIA-4, TR-WIA-4.1, TR-WIA-4.2, TR-WIA-4.3

## Profile applicability

- Category: PID Provider, QEAA, PuB-EAA, non-qualified EAA Provider (which rulebooks)
- Formats issued per credential configuration: SD-JWT VC, mdoc. A PID Provider issues both (PID_02).
- Grants: pre-authorized code (with or without `tx_code`), authorization code. How the adapter authenticates the test subject.

## EUDI-wallet relevancy

EUDI_specific | EUDI_optional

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

1. The Test Wallet Provider suspends the Wallet Instance of `CW-1`: the entry of its WIA in `SL-WP-A` is set to 2 (`SUSPENDED`, 0x02), in a new version of the list with two bits per entry, signed under the revocation anchor of `WP-A` and served under a URL of this test case, to which the status reference of the following issuance points with the same index (a Provider may reuse a fetched `SL-WP-A` for its `ttl`).
2. Per variant:
    - `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`: The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid; its WIA refers to the suspended entry.
    - `SD+AC+Q`, `SD+AC+PB`, `SD+AC+E`: The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (authorization code flow with PAR and PKCE). `CW-1` runs `SCN-I`: pushed authorization request with WIA, PoP and DPoP proof, authorization request (the adapter authenticates `SUBJ-1`), token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid; its WIA refers to the suspended entry.

## Expected results

1. The Test Wallet Provider serves the list; recorded in the report.
2. Whether the Provider rejects the request or issues the attestation is recorded; HTTP 5xx fails. Token Status List section 7.1 defines 0x02 as `SUSPENDED`, "temporarily invalid"; TS3 sections 2.4 and 2.5 define revocation only for a WIA and no suspension, and ISSU_21 speaks of a revoked Wallet Unit.

## Comments

Informational: no requirement of the EUDI profile makes a Wallet Provider suspend a Wallet Instance or a Provider refuse a suspended one. A Provider that treats every status other than 0x00 as not valid rejects, which is the hardened behaviour and what the reference validator does. `AP_WS_SM_ClientAttestation_012_UF` is the revoked entry.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`), `SD+AC+Q` (`P-Q`, `P-SD`, `P-AC`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`), `SD+AC+PB` (`P-PB`, `P-SD`, `P-AC`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`), `SD+AC+E` (`P-E`, `P-SD`, `P-AC`).
