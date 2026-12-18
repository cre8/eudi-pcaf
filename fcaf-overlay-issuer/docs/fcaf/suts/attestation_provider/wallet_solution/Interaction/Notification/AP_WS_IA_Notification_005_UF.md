# AP_WS_IA_Notification_005_UF

## Objective

- `SD+PA+Q`: Verify that the notification endpoint of the QEAA Provider rejects a request without a DPoP proof, with a DPoP proof signed with another key than the one the access token is bound to, or with a DPoP proof whose `htm`, `htu` or `ath` is missing or wrong; and record whether it accepts a DPoP proof it has seen before.
- `SD+PA+PB`: Verify that the notification endpoint of the PuB-EAA Provider rejects a request without a DPoP proof, with a DPoP proof signed with another key than the one the access token is bound to, or with a DPoP proof whose `htm`, `htu` or `ath` is missing or wrong; and record whether it accepts a DPoP proof it has seen before.
- `SD+PA+E`: Verify that the notification endpoint of the non-qualified EAA Provider rejects a request without a DPoP proof, with a DPoP proof signed with another key than the one the access token is bound to, or with a DPoP proof whose `htm`, `htu` or `ath` is missing or wrong; and record whether it accepts a DPoP proof it has seen before.

## References

- [RFC 9449] sections 4.3, 7.1 and 11.1
- [OpenID4VCI] section 11
- [CIR 2024/2982 amended] Article 4(1), Annex I clause 4.1 GEN-REQ-4.1-02, GEN-REQ-4.1-04

## Profile applicability

- Category: PID Provider, QEAA, PuB-EAA, non-qualified EAA Provider (which rulebooks)
- Formats issued per credential configuration: SD-JWT VC, mdoc. A PID Provider issues both (PID_02).
- Grants: pre-authorized code (with or without `tx_code`), authorization code. How the adapter authenticates the test subject.
- Notification endpoint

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
5. The positive control `AP_WS_IA_MainInteraction_001` passed in the same variant.

## Test Scenario

1. `CW-1` runs `SCN-I` for `SUBJ-1` without mutation; the credential response carries a `notification_id`.
2. `CW-1` sends a notification request with the `notification_id` of step 1, `event` `credential_accepted`, the access token of step 1 and a DPoP proof.
3. `CW-1` sends the notification request of step 2 again (the `notification_id` of step 1, `event` `credential_accepted`), except that its notification request carries no `DPoP` header (fault `dpop.notification-missing`).
4. `CW-1` sends the notification request of step 2 again (the `notification_id` of step 1, `event` `credential_accepted`), except that the DPoP proof of its notification request is signed with a newly generated P-256 key, carried in its `jwk` header, instead of the key the access token is bound to (fault `dpop.notification-other-key`).
5. `CW-1` sends the notification request of step 2 again (the `notification_id` of step 1, `event` `credential_accepted`), except that the `htm` claim of the DPoP proof of its notification request is `GET` (fault `dpop.notification-htm-wrong`).
6. `CW-1` sends the notification request of step 2 again (the `notification_id` of step 1, `event` `credential_accepted`), except that the `htu` claim of the DPoP proof of its notification request is the URL of the request with the path segment `/other` appended (fault `dpop.notification-htu-wrong`).
7. `CW-1` sends the notification request of step 2 again (the `notification_id` of step 1, `event` `credential_accepted`), except that the DPoP proof of its notification request carries no `ath` claim (fault `dpop.notification-ath-missing`).
8. `CW-1` sends the notification request of step 2 again (the `notification_id` of step 1, `event` `credential_accepted`), except that the `ath` claim of the DPoP proof of its notification request is the hash of another value than the access token (fault `dpop.notification-ath-wrong`).
9. `CW-1` sends the notification request of step 2 again (the `notification_id` of step 1, `event` `credential_accepted`), except that the DPoP proof of its notification request is the DPoP proof of the notification request of step 2, unchanged (same `jti`, `htm`, `htu` and `ath`) (fault `dpop.notification-jti-replayed`).

## Expected results

1. Per variant:
    - `SD+PA+Q`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `QP-T` with its granted qualified EAA service on `TL-QEAA`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
    - `SD+PA+PB`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `PB-T` on `TL-PUB`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
    - `SD+PA+E`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `EP-T` under the anchor `CA-EP-T` that the rulebook of `default_credential_A` defines (`TA-EAA`), `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
2. The notification endpoint answers with HTTP 2xx (OpenID4VCI 1.0 section 11.2: "MUST respond with an HTTP status code in the 2xx range"); whether it is the RECOMMENDED 204 is recorded.
3. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
4. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
5. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
6. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
7. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
8. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
9. Whether the Provider refuses the request (HTTP 4xx with an error object, the code recorded) or accepts it is recorded; HTTP 5xx fails. RFC 9449 section 11.1 says that servers "can store the jti value of each DPoP proof" to prevent its reuse, and states no rejection the server MUST give (issuer catalogue section 8.4).

## Comments

Step 2 is the positive control of the endpoint in the same flow: the valid notification request, which the faulty ones repeat with one property changed. OpenID4VCI 1.0 section 11 makes the notification idempotent ("When the Credential Issuer receives multiple identical calls from the Wallet for the same `notification_id`, it returns success"), so the repetition itself is no fault.

The notification endpoint is a protected resource as the credential endpoint is: RFC 9449 section 7.1 has the resource server check that a DPoP proof was received, check it by section 4.3 and check that its key is the one the access token is bound to, and it "MUST NOT grant access to the resource unless all checks are successful". `AP_WS_SM_TokenBinding_002_UF` to `_004_UF` send the same faults to the credential endpoint. The expected results name no error code (issuer catalogue decision 1).

Step 9 sends the DPoP proof of the notification request of step 2 unchanged, within `T_proof` of it; step 2 is its control, the same request with a fresh proof. A Provider that uses a DPoP server nonce may refuse the proof for its nonce (`use_dpop_nonce`); the Conformance Wallet sends the replayed proof once.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`, `P-NOT`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`, `P-NOT`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`, `P-NOT`).
