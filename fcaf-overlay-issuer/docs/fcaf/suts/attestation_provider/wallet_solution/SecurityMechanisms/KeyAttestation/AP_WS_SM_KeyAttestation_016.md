# AP_WS_SM_KeyAttestation_016

## Objective

- `SD+PA+Q`: Verify that the QEAA Provider accepts the KA of `CW-I` at the credential endpoint in the pre-authorized code flow: its signing certificate is issued by an intermediate CA under the anchor that `TL-WP` publishes for `WP-I`, and `x5c` carries the signing certificate and the intermediate CA certificate.
- `SD+PA+PB`: Verify that the PuB-EAA Provider accepts the KA of `CW-I` at the credential endpoint in the pre-authorized code flow: its signing certificate is issued by an intermediate CA under the anchor that `TL-WP` publishes for `WP-I`, and `x5c` carries the signing certificate and the intermediate CA certificate.
- `SD+PA+E`: Verify that the non-qualified EAA Provider accepts the KA of `CW-I` at the credential endpoint in the pre-authorized code flow: its signing certificate is issued by an intermediate CA under the anchor that `TL-WP` publishes for `WP-I`, and `x5c` carries the signing certificate and the intermediate CA certificate.

## References

- [ARF] Annex 2, ISSU_19, ISSU_28, ISSU_30
- [TS3] section 2.2.2.2
- [HAIP] section 4.5.1
- [RFC 5280] section 6.1
- [CIR 2024/2982 amended] Article 4(3)(b), Annex I clause 4.6.2.1 CRED-REQ-PROC-4.6.2.1-01, CRED-REQ-PROC-4.6.2.1-02, CRED-REQ-PROC-4.6.2.1-03, clause 4.6.2.2 CRED-REQ-PROC-4.6.2.2-01
- [CIR 2024/2979 amended] Article 6(2), Annex Ib point 2(b) TR_KA-5, TR_KA-6, TR_KA-6.1, TR_KA-7

## Profile applicability

- Category: PID Provider, QEAA, PuB-EAA, non-qualified EAA Provider (which rulebooks)
- Formats issued per credential configuration: SD-JWT VC, mdoc. A PID Provider issues both (PID_02).
- Grants: pre-authorized code (with or without `tx_code`), authorization code. How the adapter authenticates the test subject.

## EUDI-wallet relevancy

EUDI_specific | EUDI_required

## Technology

- OpenID4VCI
- SD-JWT VC

## Preconditions

1. The Provider is enrolled by the Test Registrar (issuer catalogue section 3.3): its credential signer under the entity of its category (`QP-T` with a granted qualified EAA service on `TL-QEAA`, `PB-T` on `TL-PUB`, or `EP-T` under the rulebook anchor `CA-EP-T`), its status list signer under the revocation anchor of the entity of its category, its access and registration certificates.
2. The Provider is configured as `default_configuration_PP_1` (section 3.5) and trusts `TL-WP` for Wallet Providers.
3. Wallet Unit `CW-1` of `WP-A` (section 3.4): a valid WIA and a valid KA with `iso_18045_high`, neither revoked.
4. The adapter can create an offer for `SUBJ-1` (ICS-17).
5. Wallet Unit `CW-I` of `WP-I` (issuer catalogue section 3.4), a granted Wallet Provider on `TL-WP` whose WIA and KA signing certificate is issued by the intermediate CA `CA-WP-I-INT` under the anchor `CA-WP-I` that `TL-WP` publishes: a valid WIA and a valid KA with `iso_18045_high`, neither revoked, each with the signing certificate and `CA-WP-I-INT` in `x5c`.

## Test Scenario

1. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-I` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid (its WIA and KA are signed under the intermediate CA `CA-WP-I-INT` of `WP-I`).

## Expected results

1. Per variant:
    - `SD+PA+Q`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `QP-T` with its granted qualified EAA service on `TL-QEAA`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
    - `SD+PA+PB`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `PB-T` on `TL-PUB`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
    - `SD+PA+E`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `EP-T` under the anchor `CA-EP-T` that the rulebook of `default_credential_A` defines (`TA-EAA`), `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.

## Comments

The same issuance as `AP_WS_SM_ClientAttestation_019`, as the valid half of `AP_WS_SM_KeyAttestation_017_UF`: TS3 section 2.2.2.2 requires that the signing certificate of the KA "can be verified with a trust anchor found on the Trusted List for Wallet Providers", which a path through an intermediate CA is.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`).
