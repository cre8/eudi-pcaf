# AP_WS_SH_Encoding_002_UF

## Objective

- `SD+PA+Q`: Verify that the QEAA Provider rejects an oversized request, records how it handles deeply nested JSON, and stays available.
- `SD+PA+PB`: Verify that the PuB-EAA Provider rejects an oversized request, records how it handles deeply nested JSON, and stays available.
- `SD+PA+E`: Verify that the non-qualified EAA Provider rejects an oversized request, records how it handles deeply nested JSON, and stays available.

## References

- [OWASP API Security Top 10] API4:2023
- [OpenID4VCI] section 8.2
- [RFC8259] section 9
- [CIR 2024/2982 amended] Article 4(1), Annex I clause 4.1 GEN-REQ-4.1-02, GEN-REQ-4.1-04

## Profile applicability

- Category: PID Provider, QEAA, PuB-EAA, non-qualified EAA Provider (which rulebooks)
- Formats issued per credential configuration: SD-JWT VC, mdoc. A PID Provider issues both (PID_02).
- Grants: pre-authorized code (with or without `tx_code`), authorization code. How the adapter authenticates the test subject.

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Technology

- OpenID4VCI
- SD-JWT VC

## Preconditions

1. The Provider is enrolled by the Test Registrar (issuer catalogue section 3.3): its credential signer under the entity of its category (`QP-T` with a granted qualified EAA service on `TL-QEAA`, `PB-T` on `TL-PUB`, or `EP-T` under the rulebook anchor `CA-EP-T`), its status list signer under the revocation anchor of the entity of its category, its access and registration certificates.
2. The Provider is configured as `default_configuration_PP_1` (section 3.5) and trusts `TL-WP` for Wallet Providers.
3. Wallet Unit `CW-1` of `WP-A` (section 3.4): a valid WIA and a valid KA with `iso_18045_high`, neither revoked.
4. The adapter can create an offer for `SUBJ-1` (ICS-17).
5. The positive control `AP_WS_IA_MainInteraction_001` passed in the same variant.

## Test Scenario

1. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that its credential request additionally carries a member `padding` whose value is a string of 10 MiB (fault `encoding.oversized`).
2. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that its credential request additionally carries a member `nested` whose value is an array nested 10 000 levels deep (fault `encoding.deep-nesting`).
3. `CW-1` runs `SCN-I` for `SUBJ-1` without mutation.

## Expected results

1. The Provider issues no credential and answers with HTTP 4xx (an OAuth error object is not required: a server may refuse an oversized body before OAuth processing, for example with HTTP 413); never HTTP 5xx.
2. The outcome is recorded; HTTP 5xx fails. The nested member is unknown, which OpenID4VCI 1.0 section 8.2 says "The Credential Issuer MUST ignore", and RFC 8259 section 9 only allows a parser to limit the nesting depth ("may set limits"), so both rejecting and issuing conform.
3. Per variant:
    - `SD+PA+Q`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `QP-T` with its granted qualified EAA service on `TL-QEAA`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
    - `SD+PA+PB`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `PB-T` on `TL-PUB`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
    - `SD+PA+E`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `EP-T` under the anchor `CA-EP-T` that the rulebook of `default_credential_A` defines (`TA-EAA`), `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.

## Comments

Step 3 shows that the Provider is still available after the two requests.

Spec review 2026-11-20 (issuer catalogue section 8.3): a 413 without an error object is a valid rejection of step 1, and step 2 is informational.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`).
