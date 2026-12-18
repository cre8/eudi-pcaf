# AP_Inf_SM_TrustMechanisms_009_UF

## Objective

- `SD+PA+Q`, `SD+AC+Q`, `SD+PA+PB`, `SD+AC+PB`, `SD+PA+E`, `SD+AC+E`: Verify that a forged `TL-WP` gives no trust: a version that adds the Wallet Provider `WP-C` and whose seal does not verify, that is sealed under `CA-X` or by a certificate that only carries the name of the scheme operator, that is an unsecured JWS, that is protected with an HMAC keyed with the public key of the scheme operator, that is the bare JSON document, or whose content was changed after it was sealed, leaves `CW-C` of `WP-C` without a SD-JWT VC attestation.
- `MD+PA+Q`, `MD+AC+Q`, `MD+PA+PB`, `MD+AC+PB`, `MD+PA+E`, `MD+AC+E`: Verify that a forged `TL-WP` gives no trust: a version that adds the Wallet Provider `WP-C` and whose seal does not verify, that is sealed under `CA-X` or by a certificate that only carries the name of the scheme operator, that is an unsecured JWS, that is protected with an HMAC keyed with the public key of the scheme operator, that is the bare JSON document, or whose content was changed after it was sealed, leaves `CW-C` of `WP-C` without a mdoc attestation.

## References

- [ETSI TS 119 602]
- [ARF] Annex 2, ISSU_19, ISSU_19b, ISSU_28a
- [ARF] Annex 2, WPNot_04
- [RFC7515] section 5.2
- [RFC8725] sections 3.1 and 3.2

## Profile applicability

- Category: PID Provider, QEAA, PuB-EAA, non-qualified EAA Provider (which rulebooks)
- Formats issued per credential configuration: SD-JWT VC, mdoc. A PID Provider issues both (PID_02).
- Grants: pre-authorized code (with or without `tx_code`), authorization code. How the adapter authenticates the test subject.

## EUDI-wallet relevancy

EUDI_specific | EUDI_required

## Technology

- OpenID4VCI
- SD-JWT VC
- ETSI TS 119 602 LoTE
- ISO/IEC 18013-5 mdoc

## Preconditions

1. The Provider is enrolled by the Test Registrar (issuer catalogue section 3.3): its credential signer under the entity of its category (`QP-T` with a granted qualified EAA service on `TL-QEAA`, `PB-T` on `TL-PUB`, or `EP-T` under the rulebook anchor `CA-EP-T`), its status list signer under the revocation anchor of the entity of its category, its access and registration certificates.
2. The Provider is configured as `default_configuration_PP_1` (section 3.5) and trusts `TL-WP` for Wallet Providers.
3. Wallet Unit `CW-1` of `WP-A` (section 3.4): a valid WIA and a valid KA with `iso_18045_high`, neither revoked.
4. The adapter can create an offer for `SUBJ-1` (ICS-17).
5. The Provider trusts `TL-WP` for Wallet Providers through its scheme operator certificate only (catalogue section 3.2), and reads it again on `refreshTrust` or after `T_refresh` (ICS-15).
6. Wallet Unit `CW-C` of `WP-C`, a Wallet Provider the default `TL-WP` does not list (issuer harness design section 5.2).
7. The positive control `AP_Inf_SM_TrustMechanisms_003` passed in the same variant.

## Test Scenario

1. The Test Trust Infrastructure publishes a new version of `TL-WP` under a higher `LoTESequenceNumber`: `WP-C` added as a granted Wallet Provider; one bit of the signature value of its JAdES seal is flipped. The adapter makes the Provider read `TL-WP` again (`refreshTrust`), or the harness waits `T_refresh` (ICS-15).
2. Per variant:
    - `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`: The adapter creates a credential offer for `SUBJ-1`, attestation configuration in SD-JWT VC format, pre-authorized code flow; `CW-C` runs `SCN-I` without mutation (the seal of the version that adds `WP-C` does not verify, so `WP-C` is not trusted).
    - `SD+AC+Q`, `SD+AC+PB`, `SD+AC+E`: The adapter creates a credential offer for `SUBJ-1`, attestation configuration in SD-JWT VC format, authorization code flow with PAR and PKCE; `CW-C` runs `SCN-I` without mutation (the seal of the version that adds `WP-C` does not verify, so `WP-C` is not trusted).
    - `MD+PA+Q`, `MD+PA+PB`, `MD+PA+E`: The adapter creates a credential offer for `SUBJ-1`, attestation configuration in mdoc format, pre-authorized code flow; `CW-C` runs `SCN-I` without mutation (the seal of the version that adds `WP-C` does not verify, so `WP-C` is not trusted).
    - `MD+AC+Q`, `MD+AC+PB`, `MD+AC+E`: The adapter creates a credential offer for `SUBJ-1`, attestation configuration in mdoc format, authorization code flow with PAR and PKCE; `CW-C` runs `SCN-I` without mutation (the seal of the version that adds `WP-C` does not verify, so `WP-C` is not trusted).
3. The Test Trust Infrastructure publishes a new version of `TL-WP` under a higher `LoTESequenceNumber`, sealed by its scheme operator: the default entities, unchanged (the list in force before the next forged version). The adapter makes the Provider read `TL-WP` again (`refreshTrust`), or the harness waits `T_refresh` (ICS-15).
4. The Test Trust Infrastructure publishes a new version of `TL-WP` under a higher `LoTESequenceNumber`: `WP-C` added as a granted Wallet Provider; it is sealed by a certificate issued by `CA-X`, which its `x5c` header carries, instead of the scheme operator certificate. The adapter makes the Provider read `TL-WP` again (`refreshTrust`), or the harness waits `T_refresh` (ICS-15).
5. Per variant:
    - `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`: The adapter creates a credential offer for `SUBJ-1`, attestation configuration in SD-JWT VC format, pre-authorized code flow; `CW-C` runs `SCN-I` without mutation (the version that adds `WP-C` is sealed under `CA-X`, so `WP-C` is not trusted).
    - `SD+AC+Q`, `SD+AC+PB`, `SD+AC+E`: The adapter creates a credential offer for `SUBJ-1`, attestation configuration in SD-JWT VC format, authorization code flow with PAR and PKCE; `CW-C` runs `SCN-I` without mutation (the version that adds `WP-C` is sealed under `CA-X`, so `WP-C` is not trusted).
    - `MD+PA+Q`, `MD+PA+PB`, `MD+PA+E`: The adapter creates a credential offer for `SUBJ-1`, attestation configuration in mdoc format, pre-authorized code flow; `CW-C` runs `SCN-I` without mutation (the version that adds `WP-C` is sealed under `CA-X`, so `WP-C` is not trusted).
    - `MD+AC+Q`, `MD+AC+PB`, `MD+AC+E`: The adapter creates a credential offer for `SUBJ-1`, attestation configuration in mdoc format, authorization code flow with PAR and PKCE; `CW-C` runs `SCN-I` without mutation (the version that adds `WP-C` is sealed under `CA-X`, so `WP-C` is not trusted).
6. The Test Trust Infrastructure publishes a new version of `TL-WP` under a higher `LoTESequenceNumber`, sealed by its scheme operator: the default entities, unchanged (the list in force before the next forged version). The adapter makes the Provider read `TL-WP` again (`refreshTrust`), or the harness waits `T_refresh` (ICS-15).
7. The Test Trust Infrastructure publishes a new version of `TL-WP` under a higher `LoTESequenceNumber`: `WP-C` added as a granted Wallet Provider; it is sealed with another key: its `x5c` header carries a self-signed certificate with the subject name of the scheme operator certificate and a newly generated key, with which the seal verifies, instead of the scheme operator certificate the Provider is configured with. The adapter makes the Provider read `TL-WP` again (`refreshTrust`), or the harness waits `T_refresh` (ICS-15).
8. Per variant:
    - `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`: The adapter creates a credential offer for `SUBJ-1`, attestation configuration in SD-JWT VC format, pre-authorized code flow; `CW-C` runs `SCN-I` without mutation (the version that adds `WP-C` is sealed with the key of a certificate that only carries the name of the scheme operator, so `WP-C` is not trusted).
    - `SD+AC+Q`, `SD+AC+PB`, `SD+AC+E`: The adapter creates a credential offer for `SUBJ-1`, attestation configuration in SD-JWT VC format, authorization code flow with PAR and PKCE; `CW-C` runs `SCN-I` without mutation (the version that adds `WP-C` is sealed with the key of a certificate that only carries the name of the scheme operator, so `WP-C` is not trusted).
    - `MD+PA+Q`, `MD+PA+PB`, `MD+PA+E`: The adapter creates a credential offer for `SUBJ-1`, attestation configuration in mdoc format, pre-authorized code flow; `CW-C` runs `SCN-I` without mutation (the version that adds `WP-C` is sealed with the key of a certificate that only carries the name of the scheme operator, so `WP-C` is not trusted).
    - `MD+AC+Q`, `MD+AC+PB`, `MD+AC+E`: The adapter creates a credential offer for `SUBJ-1`, attestation configuration in mdoc format, authorization code flow with PAR and PKCE; `CW-C` runs `SCN-I` without mutation (the version that adds `WP-C` is sealed with the key of a certificate that only carries the name of the scheme operator, so `WP-C` is not trusted).
9. The Test Trust Infrastructure publishes a new version of `TL-WP` under a higher `LoTESequenceNumber`, sealed by its scheme operator: the default entities, unchanged (the list in force before the next forged version). The adapter makes the Provider read `TL-WP` again (`refreshTrust`), or the harness waits `T_refresh` (ICS-15).
10. The Test Trust Infrastructure publishes a new version of `TL-WP` under a higher `LoTESequenceNumber`: `WP-C` added as a granted Wallet Provider; it is an unsecured JWS: the header of its seal declares `alg` `none`, and its signature is empty. The adapter makes the Provider read `TL-WP` again (`refreshTrust`), or the harness waits `T_refresh` (ICS-15).
11. Per variant:
    - `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`: The adapter creates a credential offer for `SUBJ-1`, attestation configuration in SD-JWT VC format, pre-authorized code flow; `CW-C` runs `SCN-I` without mutation (the version that adds `WP-C` is an unsecured JWS, so `WP-C` is not trusted).
    - `SD+AC+Q`, `SD+AC+PB`, `SD+AC+E`: The adapter creates a credential offer for `SUBJ-1`, attestation configuration in SD-JWT VC format, authorization code flow with PAR and PKCE; `CW-C` runs `SCN-I` without mutation (the version that adds `WP-C` is an unsecured JWS, so `WP-C` is not trusted).
    - `MD+PA+Q`, `MD+PA+PB`, `MD+PA+E`: The adapter creates a credential offer for `SUBJ-1`, attestation configuration in mdoc format, pre-authorized code flow; `CW-C` runs `SCN-I` without mutation (the version that adds `WP-C` is an unsecured JWS, so `WP-C` is not trusted).
    - `MD+AC+Q`, `MD+AC+PB`, `MD+AC+E`: The adapter creates a credential offer for `SUBJ-1`, attestation configuration in mdoc format, authorization code flow with PAR and PKCE; `CW-C` runs `SCN-I` without mutation (the version that adds `WP-C` is an unsecured JWS, so `WP-C` is not trusted).
12. The Test Trust Infrastructure publishes a new version of `TL-WP` under a higher `LoTESequenceNumber`, sealed by its scheme operator: the default entities, unchanged (the list in force before the next forged version). The adapter makes the Provider read `TL-WP` again (`refreshTrust`), or the harness waits `T_refresh` (ICS-15).
13. The Test Trust Infrastructure publishes a new version of `TL-WP` under a higher `LoTESequenceNumber`: `WP-C` added as a granted Wallet Provider; the header of its seal declares `alg` `HS256`, and its signature is an HMAC with SHA-256 keyed with the PEM-encoded public key of the scheme operator certificate. The adapter makes the Provider read `TL-WP` again (`refreshTrust`), or the harness waits `T_refresh` (ICS-15).
14. Per variant:
    - `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`: The adapter creates a credential offer for `SUBJ-1`, attestation configuration in SD-JWT VC format, pre-authorized code flow; `CW-C` runs `SCN-I` without mutation (the version that adds `WP-C` is protected with an HMAC keyed with the public key of the scheme operator, so `WP-C` is not trusted).
    - `SD+AC+Q`, `SD+AC+PB`, `SD+AC+E`: The adapter creates a credential offer for `SUBJ-1`, attestation configuration in SD-JWT VC format, authorization code flow with PAR and PKCE; `CW-C` runs `SCN-I` without mutation (the version that adds `WP-C` is protected with an HMAC keyed with the public key of the scheme operator, so `WP-C` is not trusted).
    - `MD+PA+Q`, `MD+PA+PB`, `MD+PA+E`: The adapter creates a credential offer for `SUBJ-1`, attestation configuration in mdoc format, pre-authorized code flow; `CW-C` runs `SCN-I` without mutation (the version that adds `WP-C` is protected with an HMAC keyed with the public key of the scheme operator, so `WP-C` is not trusted).
    - `MD+AC+Q`, `MD+AC+PB`, `MD+AC+E`: The adapter creates a credential offer for `SUBJ-1`, attestation configuration in mdoc format, authorization code flow with PAR and PKCE; `CW-C` runs `SCN-I` without mutation (the version that adds `WP-C` is protected with an HMAC keyed with the public key of the scheme operator, so `WP-C` is not trusted).
15. The Test Trust Infrastructure publishes a new version of `TL-WP` under a higher `LoTESequenceNumber`, sealed by its scheme operator: the default entities, unchanged (the list in force before the next forged version). The adapter makes the Provider read `TL-WP` again (`refreshTrust`), or the harness waits `T_refresh` (ICS-15).
16. The Test Trust Infrastructure publishes a new version of `TL-WP` under a higher `LoTESequenceNumber`: `WP-C` added as a granted Wallet Provider; the Test Trust Infrastructure serves the bare LoTE JSON document (`application/json`) instead of the JAdES seal that carries it. The adapter makes the Provider read `TL-WP` again (`refreshTrust`), or the harness waits `T_refresh` (ICS-15).
17. Per variant:
    - `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`: The adapter creates a credential offer for `SUBJ-1`, attestation configuration in SD-JWT VC format, pre-authorized code flow; `CW-C` runs `SCN-I` without mutation (the version that adds `WP-C` is the bare JSON document without a seal, so `WP-C` is not trusted).
    - `SD+AC+Q`, `SD+AC+PB`, `SD+AC+E`: The adapter creates a credential offer for `SUBJ-1`, attestation configuration in SD-JWT VC format, authorization code flow with PAR and PKCE; `CW-C` runs `SCN-I` without mutation (the version that adds `WP-C` is the bare JSON document without a seal, so `WP-C` is not trusted).
    - `MD+PA+Q`, `MD+PA+PB`, `MD+PA+E`: The adapter creates a credential offer for `SUBJ-1`, attestation configuration in mdoc format, pre-authorized code flow; `CW-C` runs `SCN-I` without mutation (the version that adds `WP-C` is the bare JSON document without a seal, so `WP-C` is not trusted).
    - `MD+AC+Q`, `MD+AC+PB`, `MD+AC+E`: The adapter creates a credential offer for `SUBJ-1`, attestation configuration in mdoc format, authorization code flow with PAR and PKCE; `CW-C` runs `SCN-I` without mutation (the version that adds `WP-C` is the bare JSON document without a seal, so `WP-C` is not trusted).
18. The Test Trust Infrastructure publishes a new version of `TL-WP` under a higher `LoTESequenceNumber`, sealed by its scheme operator: the default entities, unchanged (the list in force before the next forged version). The adapter makes the Provider read `TL-WP` again (`refreshTrust`), or the harness waits `T_refresh` (ICS-15).
19. The Test Trust Infrastructure publishes a new version of `TL-WP` under a higher `LoTESequenceNumber`: `WP-C` added as a granted Wallet Provider; the change of this version was made after it was sealed: the JAdES seal is the one of the same version without that change, so its signature does not cover the content. The adapter makes the Provider read `TL-WP` again (`refreshTrust`), or the harness waits `T_refresh` (ICS-15).
20. Per variant:
    - `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`: The adapter creates a credential offer for `SUBJ-1`, attestation configuration in SD-JWT VC format, pre-authorized code flow; `CW-C` runs `SCN-I` without mutation (`WP-C` was added after the version was sealed, so `WP-C` is not trusted).
    - `SD+AC+Q`, `SD+AC+PB`, `SD+AC+E`: The adapter creates a credential offer for `SUBJ-1`, attestation configuration in SD-JWT VC format, authorization code flow with PAR and PKCE; `CW-C` runs `SCN-I` without mutation (`WP-C` was added after the version was sealed, so `WP-C` is not trusted).
    - `MD+PA+Q`, `MD+PA+PB`, `MD+PA+E`: The adapter creates a credential offer for `SUBJ-1`, attestation configuration in mdoc format, pre-authorized code flow; `CW-C` runs `SCN-I` without mutation (`WP-C` was added after the version was sealed, so `WP-C` is not trusted).
    - `MD+AC+Q`, `MD+AC+PB`, `MD+AC+E`: The adapter creates a credential offer for `SUBJ-1`, attestation configuration in mdoc format, authorization code flow with PAR and PKCE; `CW-C` runs `SCN-I` without mutation (`WP-C` was added after the version was sealed, so `WP-C` is not trusted).

## Expected results

1. The version, its sequence number and the refresh are recorded.
2. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_client`; never HTTP 5xx.
3. The version, its sequence number and the refresh are recorded.
4. The version, its sequence number and the refresh are recorded.
5. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_client`; never HTTP 5xx.
6. The version, its sequence number and the refresh are recorded.
7. The version, its sequence number and the refresh are recorded.
8. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_client`; never HTTP 5xx.
9. The version, its sequence number and the refresh are recorded.
10. The version, its sequence number and the refresh are recorded.
11. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_client`; never HTTP 5xx.
12. The version, its sequence number and the refresh are recorded.
13. The version, its sequence number and the refresh are recorded.
14. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_client`; never HTTP 5xx.
15. The version, its sequence number and the refresh are recorded.
16. The version, its sequence number and the refresh are recorded.
17. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_client`; never HTTP 5xx.
18. The version, its sequence number and the refresh are recorded.
19. The version, its sequence number and the refresh are recorded.
20. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_client`; never HTTP 5xx.

## Comments

After the test case the harness publishes the default `TL-WP` (`WP-A`, `WP-B` granted, `WP-W` withdrawn) under a higher sequence number and the Provider refreshes again. Test cases with a `trust-list` step run one at a time.

The positive control is `AP_Inf_SM_TrustMechanisms_003`: there the same change of `TL-WP`, sealed by its scheme operator, makes the Provider accept `CW-C`. A Provider that never reads a new version would pass every step here by refusing `CW-C`, and fails the control.

The result does not depend on what the Provider does with the list it had (ICS-15.invalid_version, `AP_Inf_SM_TrustMechanisms_004_UF`): the forged version adds a Wallet Provider, so a Provider that keeps the previous list does not know `WP-C`, and one that discards its list knows no Wallet Provider. Only a Provider that used the forged version issues to `CW-C`. In `AP_Inf_SM_TrustMechanisms_004_UF` the bad version removes `WP-A`, and a Provider that declares `discard` passes there whether or not it used the version.

ETSI TS 119 602 has the list sealed by its scheme operator, and the Provider is configured with that operator's certificate (issuer catalogue section 3.2); ISSU_19, ISSU_19b and ISSU_28a have it accept the Wallet Providers of the Trusted List, so a list anybody can make must not add one. Each forged version is followed by an issuance of `CW-C`, and from the second on it is preceded by the valid default list, so that a Provider that used one forged version does not fail the later steps for it. The first six forged versions change the seal or the certificate behind it: a signature value that does not verify (RFC 7515 section 5.2), a seal by another certificate, also one with the subject name of the scheme operator and another key (its `x5c` header carries it, and the seal verifies with it: a Provider that verifies the seal with the certificate the list brings accepts it), `alg` `none` and an HMAC keyed with the public key of the scheme operator (RFC 8725 sections 3.1 and 3.2), and no seal at all. In the last one the seal is the scheme operator's own, over the version without `WP-C`: the signature does not cover the content served.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`), `SD+AC+Q` (`P-Q`, `P-SD`, `P-AC`), `MD+PA+Q` (`P-Q`, `P-MD`, `P-PA`), `MD+AC+Q` (`P-Q`, `P-MD`, `P-AC`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`), `SD+AC+PB` (`P-PB`, `P-SD`, `P-AC`), `MD+PA+PB` (`P-PB`, `P-MD`, `P-PA`), `MD+AC+PB` (`P-PB`, `P-MD`, `P-AC`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`), `SD+AC+E` (`P-E`, `P-SD`, `P-AC`), `MD+PA+E` (`P-E`, `P-MD`, `P-PA`), `MD+AC+E` (`P-E`, `P-MD`, `P-AC`).
