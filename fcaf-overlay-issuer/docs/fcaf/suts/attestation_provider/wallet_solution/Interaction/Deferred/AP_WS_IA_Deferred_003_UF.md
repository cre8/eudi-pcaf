# AP_WS_IA_Deferred_003_UF

## Objective

- `SD+PA+Q`: Verify that the QEAA Provider rejects a `transaction_id` redeemed with the access token of another session.
- `SD+PA+PB`: Verify that the PuB-EAA Provider rejects a `transaction_id` redeemed with the access token of another session.
- `SD+PA+E`: Verify that the non-qualified EAA Provider rejects a `transaction_id` redeemed with the access token of another session.

## References

- [OpenID4VCI] section 9.1
- [CIR 2024/2982 amended] Article 4(1), Annex I clause 4.1 GEN-REQ-4.1-02, GEN-REQ-4.1-04

## Profile applicability

- Category: PID Provider, QEAA, PuB-EAA, non-qualified EAA Provider (which rulebooks)
- Formats issued per credential configuration: SD-JWT VC, mdoc. A PID Provider issues both (PID_02).
- Grants: pre-authorized code (with or without `tx_code`), authorization code. How the adapter authenticates the test subject.
- Deferred issuance

## EUDI-wallet relevancy

EUDI_generic | EUDI_optional

## Technology

- OpenID4VCI
- SD-JWT VC

## Preconditions

1. The Provider is enrolled by the Test Registrar (issuer catalogue section 3.3): its credential signer under the entity of its category (`QP-T` with a granted qualified EAA service on `TL-QEAA`, `PB-T` on `TL-PUB`, or `EP-T` under the rulebook anchor `CA-EP-T`), its status list signer under the revocation anchor of the entity of its category, its access and registration certificates.
2. The Provider is configured as `default_configuration_PP_1` (section 3.5) and trusts `TL-WP` for Wallet Providers.
3. Wallet Unit `CW-1` of `WP-A` (section 3.4): a valid WIA and a valid KA with `iso_18045_high`, neither revoked.
4. The adapter can create an offer for `SUBJ-1` (ICS-17).
5. The adapter can make the Provider defer an issuance for `SUBJ-1` and complete it later (ICS-10).
6. Wallet Unit `CW-2` of `WP-A` (section 3.4).
7. The positive control `AP_WS_IA_MainInteraction_001` passed in the same variant.

## Test Scenario

1. `CW-2` runs `SCN-I` for `SUBJ-1` without mutation (another session; its access token is used in step 2).
2. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that its deferred credential request presents, with a DPoP proof of its key, the access token of the session of another Wallet Unit, not the one the `transaction_id` was issued to (fault `deferred.access-token-foreign`).

## Expected results

1. Per variant:
    - `SD+PA+Q`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `QP-T` with its granted qualified EAA service on `TL-QEAA`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
    - `SD+PA+PB`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `PB-T` on `TL-PUB`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
    - `SD+PA+E`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `EP-T` under the anchor `CA-EP-T` that the rulebook of `default_credential_A` defines (`TA-EAA`), `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
2. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.

## Comments

Step 1 is the positive control of the feature in the same flow: a deferred issuance that the Provider completes. `AP_WS_IA_Deferred_001` is not the gate, since it also requires the HTTP 202 of a pending poll (OpenID4VCI 1.0 section 9.2), which is a separate requirement: a Provider that defers and completes, but answers a pending poll otherwise, still shows here whether it refuses a wrong `transaction_id`.

Step 2 is judged at the deferred credential endpoint, where `CW-2` presents the `transaction_id` of `CW-1`.

The adapter completes the deferred issuance before the deferred credential request that carries the fault is sent, so "still pending" is no second reason to refuse it: a Provider that accepts the request answers with the credential, and the step fails. An answer that the issuance is still pending (HTTP 202, or the HTTP 400 `issuance_pending` of the drafts before OpenID4VCI 1.0) is not a rejection.

Where the Provider answers the credential request of a step with the credential instead of deferring it, the deferred credential request that carries the fault is never sent, and the step is INCONCLUSIVE.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`, `P-DEF`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`, `P-DEF`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`, `P-DEF`).
