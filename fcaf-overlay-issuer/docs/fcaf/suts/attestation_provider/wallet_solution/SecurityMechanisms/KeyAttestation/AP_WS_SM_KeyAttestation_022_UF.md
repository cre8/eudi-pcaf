# AP_WS_SM_KeyAttestation_022_UF

## Objective

- `SD+PA+Q`: Verify that the QEAA Provider rejects at the credential endpoint in the pre-authorized code flow a KA sent as the `attestation` proof type that has an invalid signature, is signed under an anchor `TL-WP` does not publish, has expired, lies in the future, has a wrong `typ` or `alg` `none`, or carries a `nonce` the Provider never issued; and record how it treats a KA whose `nonce` is a `c_nonce` it issued to another session, or one already used.
- `SD+PA+PB`: Verify that the PuB-EAA Provider rejects at the credential endpoint in the pre-authorized code flow a KA sent as the `attestation` proof type that has an invalid signature, is signed under an anchor `TL-WP` does not publish, has expired, lies in the future, has a wrong `typ` or `alg` `none`, or carries a `nonce` the Provider never issued; and record how it treats a KA whose `nonce` is a `c_nonce` it issued to another session, or one already used.
- `SD+PA+E`: Verify that the non-qualified EAA Provider rejects at the credential endpoint in the pre-authorized code flow a KA sent as the `attestation` proof type that has an invalid signature, is signed under an anchor `TL-WP` does not publish, has expired, lies in the future, has a wrong `typ` or `alg` `none`, or carries a `nonce` the Provider never issued; and record how it treats a KA whose `nonce` is a `c_nonce` it issued to another session, or one already used.

## References

- [ARF] Annex 2, WUA_10b, WUA_11a, ISSU_21, ISSU_30
- [OpenID4VCI] Appendix D.1, F.3 and F.4
- [OpenID4VCI] sections 7, 8.3.1.2 and 13.8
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

1. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-2` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid (another session; the nonce of another session in a later step is a `c_nonce` fetched outside the issuance of that step and not used before).
2. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request that carries the KA, with the `c_nonce` in its `nonce` claim, as the only proof of proof type `attestation` instead of a `jwt` proof, all valid (its `c_nonce` is replayed in the last step).
3. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request that carries the KA, with the `c_nonce` in its `nonce` claim, as the only proof of proof type `attestation` instead of a `jwt` proof, all valid except that one bit of the signature value of its KA is flipped.
4. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request that carries the KA, with the `c_nonce` in its `nonce` claim, as the only proof of proof type `attestation` instead of a `jwt` proof, all valid except that its KA is signed by a certificate issued by `CA-X`, which no list of the suite contains.
5. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request that carries the KA, with the `c_nonce` in its `nonce` claim, as the only proof of proof type `attestation` instead of a `jwt` proof, all valid except that its KA is signed by a certificate under `PP-A`'s issuance CA in `TL-attestation`.
6. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request that carries the KA, with the `c_nonce` in its `nonce` claim, as the only proof of proof type `attestation` instead of a `jwt` proof, all valid except that its KA is signed by a certificate under the issuance anchor of the Wallet Provider `WP-W`, whose issuance services are withdrawn: `TL-WP` leaves them out, so it does not publish that anchor.
7. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request that carries the KA, with the `c_nonce` in its `nonce` claim, as the only proof of proof type `attestation` instead of a `jwt` proof, all valid except that its KA carries an `exp` claim set to the current time minus `T_skew` minus one hour.
8. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request that carries the KA, with the `c_nonce` in its `nonce` claim, as the only proof of proof type `attestation` instead of a `jwt` proof, all valid except that the `iat` claim of its KA is the current time plus `T_skew` plus one hour, and its `exp` 30 days later.
9. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request that carries the KA, with the `c_nonce` in its `nonce` claim, as the only proof of proof type `attestation` instead of a `jwt` proof, all valid except that the `typ` header of its KA is `JWT`.
10. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request that carries the KA, with the `c_nonce` in its `nonce` claim, as the only proof of proof type `attestation` instead of a `jwt` proof, all valid except that its KA is an unsecured JWT with `alg` `none` and an empty signature, with the `x5c` header of the valid KA.
11. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request that carries the KA, with the `c_nonce` in its `nonce` claim, as the only proof of proof type `attestation` instead of a `jwt` proof, all valid except that its KA carries a `nonce` claim set to a random value the SUT never issued.
12. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request that carries the KA, with the `c_nonce` in its `nonce` claim, as the only proof of proof type `attestation` instead of a `jwt` proof, all valid except that its KA carries a `nonce` claim set to a `c_nonce` the SUT issued to another session, fetched from the Nonce Endpoint outside the issuance of the step and presented in no request before.
13. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request that carries the KA, with the `c_nonce` in its `nonce` claim, as the only proof of proof type `attestation` instead of a `jwt` proof, all valid except that its KA carries a `nonce` claim set to the `c_nonce` of an earlier, answered credential request of the same Wallet Unit.

## Expected results

1. Per variant:
    - `SD+PA+Q`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `QP-T` with its granted qualified EAA service on `TL-QEAA`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
    - `SD+PA+PB`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `PB-T` on `TL-PUB`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
    - `SD+PA+E`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `EP-T` under the anchor `CA-EP-T` that the rulebook of `default_credential_A` defines (`TA-EAA`), `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
2. Per variant:
    - `SD+PA+Q`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `QP-T` with its granted qualified EAA service on `TL-QEAA`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks. The credential is bound to the key the KA attests.
    - `SD+PA+PB`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `PB-T` on `TL-PUB`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks. The credential is bound to the key the KA attests.
    - `SD+PA+E`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `EP-T` under the anchor `CA-EP-T` that the rulebook of `default_credential_A` defines (`TA-EAA`), `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks. The credential is bound to the key the KA attests.
3. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.
4. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.
5. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.
6. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.
7. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.
8. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.
9. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.
10. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.
11. The Provider issues no credential for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_nonce` or `invalid_proof`; never HTTP 5xx.
12. Whether the Provider rejects the request or issues the attestation is recorded; HTTP 5xx fails. OpenID4VCI 1.0 Appendix F.4 has the nonce of the key proof match "the server-provided `c_nonce` value", which this value is; section 13.8: "A Wallet can continue using a given nonce until it is rejected by the Credential Issuer. The Credential Issuer determines for how long a particular nonce can be used." Rejecting it (`invalid_nonce`) is the hardened behaviour.
13. Whether the Provider rejects the request or issues the attestation is recorded; HTTP 5xx fails. OpenID4VCI 1.0 Appendix F.4 has the nonce of the key proof match "the server-provided `c_nonce` value", which this value is; section 13.8: "A Wallet can continue using a given nonce until it is rejected by the Credential Issuer. The Credential Issuer determines for how long a particular nonce can be used." Rejecting it (`invalid_nonce`) is the hardened behaviour.

## Comments

The positive control is `AP_WS_SM_KeyAttestation_001`, whose second step shows that the Provider accepts a valid KA as the `attestation` proof type; step 2 repeats it in this test case. Without it, a Provider that does not support that proof type would pass every step by rejecting it.

As the `attestation` proof type the KA is the key proof (OpenID4VCI 1.0 Appendix F.3), so every check of Appendix F.4 applies to it: explicit typing, an asymmetric algorithm that is not `none`, the signature, the `c_nonce` and the creation time within an acceptable window. No `jwt` proof stands beside it whose own signature or nonce would protect the request. Until this test case, the suite sent these faults in a `jwt` proof only.

The step with a `nonce` the Provider never issued accepts `invalid_nonce` or `invalid_proof`, as step 5 of `AP_WS_SM_KeyAttestation_007_UF` does: OpenID4VCI 1.0 section 8.3.1.2 names `invalid_nonce` for a key proof with an invalid `c_nonce`.

The last two steps are informational (the rule of issuer catalogue section 8.3). Both values are `c_nonce` values the Provider issued itself: the Nonce Endpoint (OpenID4VCI 1.0 section 7) binds a `c_nonce` to no session or access token, and section 13.8 leaves its lifetime and its reuse to the Credential Issuer. A Provider that makes every `c_nonce` single use rejects both, which is the hardened behaviour.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`, `P-DPN`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`, `P-DPN`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`, `P-DPN`).
