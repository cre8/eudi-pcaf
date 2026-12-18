# AP_WS_SM_KeyAttestation_104_UF

## Objective

- `SD+PA+Q`: Verify that the QEAA Provider rejects a request for a device-bound attestation whose key proof carries no KA.
- `SD+PA+PB`: Verify that the PuB-EAA Provider rejects a request for a device-bound attestation whose key proof carries no KA.
- `SD+PA+E`: Verify that the non-qualified EAA Provider rejects a request for a device-bound attestation whose key proof carries no KA.

## References

- [ARF] Annex 2, WUA_09a, WUA_11a, ISSU_30
- [OpenID4VCI] section 12.2.4, section 8.3.1.2 and Appendix F.1
- [CIR 2024/2982 amended] Article 4(3)(b), Annex I clause 4.6.2.1 CRED-REQ-PROC-4.6.2.1-01, CRED-REQ-PROC-4.6.2.1-02, CRED-REQ-PROC-4.6.2.1-03, clause 4.6.2.2 CRED-REQ-PROC-4.6.2.2-01
- [CIR 2024/2979 amended] Article 6(2), Annex Ib point 2(b) TR_KA-5, TR_KA-6, TR_KA-6.1, TR_KA-7

## Profile applicability

- Category: PID Provider, QEAA, PuB-EAA, non-qualified EAA Provider (which rulebooks)
- Formats issued per credential configuration: SD-JWT VC, mdoc. A PID Provider issues both (PID_02).
- Grants: pre-authorized code (with or without `tx_code`), authorization code. How the adapter authenticates the test subject.
- Device binding per configuration. PIDs are always device-bound (ISSU_17).

## EUDI-wallet relevancy

EUDI_specific | EUDI_required

## Technology

- OpenID4VCI
- SD-JWT VC

## Preconditions

1. The Provider is enrolled by the Test Registrar (issuer catalogue section 3.3) as the entity of its category: its credential signer under `QP-T` (a granted qualified EAA service on `TL-QEAA`), `PB-T` (on `TL-PUB`) or `EP-T` (under the rulebook anchor `CA-EP-T`), its status list signer under the revocation anchor of that entity, its access and registration certificates.
2. The Provider is configured as `default_configuration_PP_1` (section 3.5) with FCAF `default_credential_A` as its attestation, and trusts `TL-WP` for Wallet Providers.
3. Wallet Unit `CW-1` of `WP-A` (section 3.4): a valid WIA and a valid KA with `iso_18045_high`, neither revoked.
4. The adapter can create an offer for `SUBJ-1` (ICS-17).
5. The positive control `AP_WS_SM_KeyAttestation_100` passed in the same variant.

## Test Scenario

1. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format, pre-authorized code. `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt`, all valid except that its key proof carries no `key_attestation` header.

## Expected results

1. The Provider issues no credential for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.

## Comments

The counterpart of `PP_WS_SM_KeyAttestation_002_UF`, which is PID only. An Attestation Provider binds a device-bound attestation to "one of the public keys attested in the KA" (WUA_09a) and verifies that KA (WUA_11a): without a KA there is no attested key to bind to. A requirement of the EUDI profile; OpenID4VCI 1.0 section 12.2.4 has the Provider state the requirement in `key_attestations_required` (`AP_WS_MS_Metadata_101`), and section 8.3.1.2 names `invalid_proof` for an invalid key proof.

The key proof itself stays valid and is signed by the key it names in `jwk`: only the `key_attestation` header is absent. A configuration that is not device-bound needs no KA (`AP_WS_SM_KeyAttestation_102`).

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`, `P-DB`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`, `P-DB`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`, `P-DB`).
