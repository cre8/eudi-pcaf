# AP_WS_SM_KeyAttestation_007_UF

## Objective

- `SD+PA+Q`: Verify that the QEAA Provider, which offers a nonce endpoint, rejects a KA without `nonce` sent as the `attestation` proof type at the credential endpoint in the pre-authorized code flow, and record how it treats the `nonce` of a KA in the `key_attestation` header of a `jwt` proof.
- `SD+PA+PB`: Verify that the PuB-EAA Provider, which offers a nonce endpoint, rejects a KA without `nonce` sent as the `attestation` proof type at the credential endpoint in the pre-authorized code flow, and record how it treats the `nonce` of a KA in the `key_attestation` header of a `jwt` proof.
- `SD+PA+E`: Verify that the non-qualified EAA Provider, which offers a nonce endpoint, rejects a KA without `nonce` sent as the `attestation` proof type at the credential endpoint in the pre-authorized code flow, and record how it treats the `nonce` of a KA in the `key_attestation` header of a `jwt` proof.

## References

- [ARF] Annex 2, WUA_10b
- [OpenID4VCI] Appendix D.1, F.1, F.3 and F.4
- [TS3] section 2.2.2.2
- [CIR 2024/2982 amended] Article 4(3)(b), Annex I clause 4.6.2.1 CRED-REQ-PROC-4.6.2.1-01, CRED-REQ-PROC-4.6.2.1-02, CRED-REQ-PROC-4.6.2.1-03, clause 4.6.2.2 CRED-REQ-PROC-4.6.2.2-01
- [CIR 2024/2979 amended] Article 6(2), Annex Ib point 2(b) TR_KA-5, TR_KA-6, TR_KA-6.1, TR_KA-7

## Profile applicability

- Category: PID Provider, QEAA, PuB-EAA, non-qualified EAA Provider (which rulebooks)
- Formats issued per credential configuration: SD-JWT VC, mdoc. A PID Provider issues both (PID_02).
- Grants: pre-authorized code (with or without `tx_code`), authorization code. How the adapter authenticates the test subject.
- DPoP server nonce used; nonce endpoint offered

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
5. The positive control `AP_WS_SM_KeyAttestation_001` passed in the same variant.

## Test Scenario

1. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-2` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid (another session; the nonce of the next step is a `c_nonce` fetched outside the issuance of that step and not used before).
2. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid (the KA carries the `c_nonce` of this request in its `nonce` claim).
3. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its KA carries a `nonce` claim set to a `c_nonce` the SUT issued to another session, fetched from the Nonce Endpoint outside the issuance of the step and presented in no request before.
4. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its KA carries no `nonce` claim, while the SUT requires the `c_nonce` in it.
5. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its KA carries no `nonce` claim, while the SUT requires the `c_nonce` in it.

## Expected results

1. Per variant:
    - `SD+PA+Q`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `QP-T` with its granted qualified EAA service on `TL-QEAA`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
    - `SD+PA+PB`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `PB-T` on `TL-PUB`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
    - `SD+PA+E`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `EP-T` under the anchor `CA-EP-T` that the rulebook of `default_credential_A` defines (`TA-EAA`), `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
2. Per variant:
    - `SD+PA+Q`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `QP-T` with its granted qualified EAA service on `TL-QEAA`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
    - `SD+PA+PB`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `PB-T` on `TL-PUB`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
    - `SD+PA+E`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `EP-T` under the anchor `CA-EP-T` that the rulebook of `default_credential_A` defines (`TA-EAA`), `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
3. Whether the Provider rejects the request or issues the attestation is recorded; HTTP 5xx fails. OpenID4VCI 1.0 Appendix F.4 and TS3 section 2.2.2.2 require the `c_nonce` in the `jwt` proof, which carries it, not in its KA.
4. Whether the Provider rejects the request or issues the attestation is recorded; HTTP 5xx fails. OpenID4VCI 1.0 Appendix F.4 and TS3 section 2.2.2.2 require the `c_nonce` in the `jwt` proof, which carries it, not in its KA.
5. The Provider issues no credential for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_nonce` or `invalid_proof`; never HTTP 5xx.

## Comments

The positive control is `AP_WS_SM_KeyAttestation_001`, whose second step shows that the Provider accepts a valid KA as the `attestation` proof type: without it, a Provider that does not support that proof type would pass step 5 by rejecting it.

As the `attestation` proof type the KA is the key proof, so OpenID4VCI 1.0 Appendix F.4 ("if the server has a Nonce Endpoint, the nonce in the key proof matches the server-provided `c_nonce` value") and TS3 section 2.2.2.2 require its `c_nonce`: step 5 expects the rejection.

In a `jwt` proof (steps 3 and 4) the nonce that F.4 and TS3 section 2.2.2.2 ("the `jwt` element includes a valid `c_nonce`") require is the proof's own, which is valid. Appendix F.1 says the KA's `nonce` "MUST be set to a server-provided `c_nonce`", a rule for the wallet that F.4 does not turn into a check of the Credential Issuer; step 4 is the same request as the valid baseline of the area. Both steps are informational since the spec review of 2026-11-20 (issuer catalogue section 8.3).

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`, `P-DPN`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`, `P-DPN`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`, `P-DPN`).
