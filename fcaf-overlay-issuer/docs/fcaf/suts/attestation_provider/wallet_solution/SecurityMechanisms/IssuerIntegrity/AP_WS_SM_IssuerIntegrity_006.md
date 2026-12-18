# AP_WS_SM_IssuerIntegrity_006

## Objective

- `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`: Verify that every disclosure salt of the SD-JWT VC attestation is unique within the credential, and record whether it reaches the RECOMMENDED 128 bits.
- `MD+PA+Q`, `MD+PA+PB`, `MD+PA+E`: Verify that the `random` of every IssuerSignedItem of the mdoc attestation has at least 16 bytes and is unique within the credential.

## References

- [ARF] Annex 2, ISSU_35 (a)
- [RFC9901] section 9.3
- [ISO/IEC 18013-5] section 9.1.2.5 (not verified)
- [CIR 2024/2979 amended] Article 8, Annex II clause 5.1 EAA-5.1-01, clause 5.4.1.1 EAA-5.4.1.1-01, clause 5.5 EAA-5.5-01, clause 6.1 EAA-6.1-01, EAA-6.1-07, clause 6.5 EAA-6.5-01

## Profile applicability

- Category: PID Provider, QEAA, PuB-EAA, non-qualified EAA Provider (which rulebooks)
- Formats issued per credential configuration: SD-JWT VC, mdoc. A PID Provider issues both (PID_02).
- Grants: pre-authorized code (with or without `tx_code`), authorization code. How the adapter authenticates the test subject.

## EUDI-wallet relevancy

EUDI_specific | EUDI_required

## Technology

- OpenID4VCI
- SD-JWT VC
- ISO/IEC 18013-5 mdoc

## Preconditions

1. The Provider is enrolled by the Test Registrar (issuer catalogue section 3.3): its credential signer under the entity of its category (`QP-T` with a granted qualified EAA service on `TL-QEAA`, `PB-T` on `TL-PUB`, or `EP-T` under the rulebook anchor `CA-EP-T`), its status list signer under the revocation anchor of the entity of its category, its access and registration certificates.
2. The Provider is configured as `default_configuration_PP_1` (section 3.5) and trusts `TL-WP` for Wallet Providers.
3. Wallet Unit `CW-1` of `WP-A` (section 3.4): a valid WIA and a valid KA with `iso_18045_high`, neither revoked.
4. The adapter can create an offer for `SUBJ-1` (ICS-17).

## Test Scenario

1. Per variant:
    - `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`: The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format, pre-authorized code. `CW-1` runs `SCN-I` without mutation.
    - `MD+PA+Q`, `MD+PA+PB`, `MD+PA+E`: The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in mdoc format, pre-authorized code. `CW-1` runs `SCN-I` without mutation.
2. Per variant:
    - `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`: The harness inspects the SD-JWT VC credential of step 1.
    - `MD+PA+Q`, `MD+PA+PB`, `MD+PA+E`: The harness inspects the mdoc credential of step 1.

## Expected results

1. Per variant:
    - `SD+PA+Q`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `QP-T` with its granted qualified EAA service on `TL-QEAA`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
    - `MD+PA+Q`: The Provider issues the credential (HTTP 200) in mdoc format (`mso_mdoc`). Every credential passes format, `issuer-trust` to `QP-T` with its granted qualified EAA service on `TL-QEAA`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
    - `SD+PA+PB`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `PB-T` on `TL-PUB`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
    - `MD+PA+PB`: The Provider issues the credential (HTTP 200) in mdoc format (`mso_mdoc`). Every credential passes format, `issuer-trust` to `PB-T` on `TL-PUB`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
    - `SD+PA+E`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `EP-T` under the anchor `CA-EP-T` that the rulebook of `default_credential_A` defines (`TA-EAA`), `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
    - `MD+PA+E`: The Provider issues the credential (HTTP 200) in mdoc format (`mso_mdoc`). Every credential passes format, `issuer-trust` to `EP-T` under the anchor `CA-EP-T` that the rulebook of `default_credential_A` defines (`TA-EAA`), `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
2. Per variant:
    - `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`: No salt repeats (RFC 9901 section 9.3: "A new salt MUST be chosen for each claim"); a salt below "The RECOMMENDED minimum length ... 128 bits" is recorded in the check detail, not failed. The named checks pass: `salt-entropy` (every disclosure salt, or mdoc `random`, has at least 128 bits, and none repeats within the credential).
    - `MD+PA+Q`, `MD+PA+PB`, `MD+PA+E`: The `random` values are long and unique enough that no element can be guessed from its digest. The named checks pass: `salt-entropy` (every disclosure salt, or mdoc `random`, has at least 128 bits, and none repeats within the credential).

## Comments

Execute this test case once for each format named and each grant the Provider declares in its ICS (ICS-02, ICS-03).

OIDF `happy-flow` and `batch-issuance` cover this objective partly (issuer catalogue section 7).

Spec review 2026-11-20 (issuer catalogue section 8.3): 128 bits is RECOMMENDED by RFC 9901 section 9.3, and ARF ISSU_35 is about uniqueness, so a shorter SD-JWT VC salt is no conformance failure. The ISO/IEC 18013-5 clause for the mdoc `random` was not available to the review.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`), `MD+PA+Q` (`P-Q`, `P-MD`, `P-PA`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`), `MD+PA+PB` (`P-PB`, `P-MD`, `P-PA`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`), `MD+PA+E` (`P-E`, `P-MD`, `P-PA`).
