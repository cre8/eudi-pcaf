# AP_WS_IA_Notification_004_UF

## Objective

- `SD+PA+Q`: Verify that the notification endpoint of the QEAA Provider rejects a request that presents no access token, a value the Authorization Server never issued, its access token with one character changed, or its access token after it expired; and record how it answers the `notification_id` of one session sent with the access token of another.
- `SD+PA+PB`: Verify that the notification endpoint of the PuB-EAA Provider rejects a request that presents no access token, a value the Authorization Server never issued, its access token with one character changed, or its access token after it expired; and record how it answers the `notification_id` of one session sent with the access token of another.
- `SD+PA+E`: Verify that the notification endpoint of the non-qualified EAA Provider rejects a request that presents no access token, a value the Authorization Server never issued, its access token with one character changed, or its access token after it expired; and record how it answers the `notification_id` of one session sent with the access token of another.

## References

- [OpenID4VCI] section 11
- [OpenID4VCI] section 11.3
- [RFC 6750] sections 3 and 3.1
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
5. Wallet Unit `CW-2` of `WP-A` (section 3.4).
6. The positive control `AP_WS_IA_MainInteraction_001` passed in the same variant.

## Test Scenario

1. `CW-1` runs `SCN-I` for `SUBJ-1` without mutation; the credential response carries a `notification_id`.
2. `CW-1` sends a notification request with the `notification_id` of step 1, `event` `credential_accepted`, the access token of step 1 and a DPoP proof.
3. `CW-1` sends the notification request of step 2 again (the `notification_id` of step 1, `event` `credential_accepted`), except that its notification request carries no `Authorization` header, and so no access token; its DPoP proof is the valid one for the access token of the session (fault `access-token.notification-missing`).
4. `CW-1` sends the notification request of step 2 again (the `notification_id` of step 1, `event` `credential_accepted`), except that its notification request presents, with the scheme `DPoP`, a random value of 32 octets (base64url) the Authorization Server never issued, instead of its access token; the `ath` of its DPoP proof is the hash of the value it presents (fault `access-token.notification-random`).
5. `CW-1` sends the notification request of step 2 again (the `notification_id` of step 1, `event` `credential_accepted`), except that the access token its notification request presents is the one the token response issued with one character in its middle replaced by another one; the `ath` of its DPoP proof is the hash of the value it presents (fault `access-token.notification-tampered`).
6. `CW-2` runs `SCN-I` for `SUBJ-1` without mutation (another session; its access token and DPoP key are used in step 7).
7. `CW-2` sends a notification request with `event` `credential_accepted`, in which it presents the access token and the DPoP key of its own session of step 6, and carries the `notification_id` the credential response of the first session issued to `CW-1` in step 1 (fault `notification.id-foreign`).
8. `CW-1` sends the notification request of step 2 again (the `notification_id` of step 1, `event` `credential_accepted`), except that its notification request is sent once the `expires_in` of the access token, plus the `T_skew` the Provider declares, plus one minute has passed (fault `access-token.notification-expired`).

## Expected results

1. Per variant:
    - `SD+PA+Q`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `QP-T` with its granted qualified EAA service on `TL-QEAA`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
    - `SD+PA+PB`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `PB-T` on `TL-PUB`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
    - `SD+PA+E`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `EP-T` under the anchor `CA-EP-T` that the rulebook of `default_credential_A` defines (`TA-EAA`), `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
2. The notification endpoint answers with HTTP 2xx (OpenID4VCI 1.0 section 11.2: "MUST respond with an HTTP status code in the 2xx range"); whether it is the RECOMMENDED 204 is recorded.
3. The Provider issues no credential and answers with HTTP 4xx (HTTP 401 with a `WWW-Authenticate` header, RFC 6750 section 3). An error object is not required: RFC 6750 section 3.1 says that the resource server "SHOULD NOT include an error code or other error information" where the request lacks any authentication information. Never HTTP 5xx.
4. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
5. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
6. Per variant:
    - `SD+PA+Q`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `QP-T` with its granted qualified EAA service on `TL-QEAA`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
    - `SD+PA+PB`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `PB-T` on `TL-PUB`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
    - `SD+PA+E`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `EP-T` under the anchor `CA-EP-T` that the rulebook of `default_credential_A` defines (`TA-EAA`), `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
7. Whether the Provider refuses the request (HTTP 4xx with an error object, the code recorded) or accepts it is recorded; HTTP 5xx fails. OpenID4VCI 1.0 section 11.3 requires HTTP 400 "When the `notification_id` value is invalid" and does not say that a `notification_id` is invalid for another access token than the one of its credential response; section 11.1 only has it identify "an issuance flow". Refusing it is the hardened behaviour.
8. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.

## Comments

Step 2 is the positive control of the endpoint in the same flow: the valid notification request, which the faulty ones repeat with one property changed. OpenID4VCI 1.0 section 11 makes the notification idempotent ("When the Credential Issuer receives multiple identical calls from the Wallet for the same `notification_id`, it returns success"), so the repetition itself is no fault.

OpenID4VCI 1.0 section 11: "The Wallet MUST present to the Notification Endpoint a valid Access Token issued at the Token Endpoint as defined in Section 6"; section 11.3: "If the Notification Request does not contain an Access Token or contains an invalid Access Token, the Notification Endpoint returns an Authorization Error Response, such as defined in Section 3 of [RFC6750]." The expected results name no error code (issuer catalogue decision 1): RFC 6750 section 3 has the `error` attribute as a SHOULD, and RFC 9449 section 7.1 the error parameter.

Step 7 is informational by the rule of issuer catalogue section 8.3: no specification binds a `notification_id` to the access token of its credential response.

Step 8 waits out the access token of step 1: `expires_in`, plus the `T_skew` the Provider declares (ICS-14), plus one minute, counted from the token response of step 1. It runs last, since no later step could use that token. A run executes it only when `ISSUER_MAX_WAIT_SECONDS` (default 600) allows the wait; otherwise the step is NOT APPLICABLE.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`, `P-NOT`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`, `P-NOT`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`, `P-NOT`).
