# AP_WS_IA_Deferred_004_UF

## Objective

- `SD+PA+Q`: Verify that the deferred credential endpoint of the QEAA Provider rejects a request that presents no access token, a value the Authorization Server never issued, its access token with one character changed, or its access token after it expired.
- `SD+PA+PB`: Verify that the deferred credential endpoint of the PuB-EAA Provider rejects a request that presents no access token, a value the Authorization Server never issued, its access token with one character changed, or its access token after it expired.
- `SD+PA+E`: Verify that the deferred credential endpoint of the non-qualified EAA Provider rejects a request that presents no access token, a value the Authorization Server never issued, its access token with one character changed, or its access token after it expired.

## References

- [OpenID4VCI] sections 9, 9.3 and 8.3.1.1
- [RFC 6750] sections 3 and 3.1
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
6. The positive control `AP_WS_IA_MainInteraction_001` passed in the same variant.

## Test Scenario

1. `CW-1` runs `SCN-I` for `SUBJ-1` without mutation. The credential response is deferred (HTTP 202 with `transaction_id` and `interval`); `CW-1` polls the deferred credential endpoint with the `transaction_id` and its access token, at the `interval`, until the credential arrives.
2. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that its deferred credential request carries no `Authorization` header, and so no access token; its DPoP proof is the valid one for the access token of the session (fault `access-token.deferred-missing`).
3. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that its deferred credential request presents, with the scheme `DPoP`, a random value of 32 octets (base64url) the Authorization Server never issued, instead of its access token; the `ath` of its DPoP proof is the hash of the value it presents (fault `access-token.deferred-random`).
4. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that the access token its deferred credential request presents is the one the token response issued with one character in its middle replaced by another one; the `ath` of its DPoP proof is the hash of the value it presents (fault `access-token.deferred-tampered`).
5. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that its deferred credential request is sent once the `expires_in` of the access token, plus the `T_skew` the Provider declares, plus one minute has passed (fault `access-token.deferred-expired`).

## Expected results

1. Per variant:
    - `SD+PA+Q`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `QP-T` with its granted qualified EAA service on `TL-QEAA`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
    - `SD+PA+PB`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `PB-T` on `TL-PUB`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
    - `SD+PA+E`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `EP-T` under the anchor `CA-EP-T` that the rulebook of `default_credential_A` defines (`TA-EAA`), `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
2. The Provider issues no credential and answers with HTTP 4xx (HTTP 401 with a `WWW-Authenticate` header, RFC 6750 section 3). An error object is not required: RFC 6750 section 3.1 says that the resource server "SHOULD NOT include an error code or other error information" where the request lacks any authentication information. Never HTTP 5xx.
3. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
4. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
5. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.

## Comments

Step 1 is the positive control of the feature in the same flow: a deferred issuance that the Provider completes. `AP_WS_IA_Deferred_001` is not the gate, since it also requires the HTTP 202 of a pending poll (OpenID4VCI 1.0 section 9.2), which is a separate requirement: a Provider that defers and completes, but answers a pending poll otherwise, still shows here whether it requires the access token.

Steps 2 and later are judged at the deferred credential endpoint: the credential request before it is valid and is answered HTTP 202, and the first deferred credential request carries the fault.

OpenID4VCI 1.0 section 9: "The Wallet MUST present to the Deferred Endpoint an Access Token that is valid for the issuance of the Credential(s) previously requested at the Credential Endpoint"; section 9.3 has the Credential Issuer construct the error response "as defined in Section 8.3.1", whose section 8.3.1.1 names the authorization error response of RFC 6750 section 3. The expected results name no error code (issuer catalogue decision 1): RFC 6750 section 3 has the `error` attribute as a SHOULD; `invalid_token` is the code it defines, and the code the Provider answers with is recorded.

Where the Provider answers the credential request of a step with the credential instead of deferring it, the deferred credential request that carries the fault is never sent, and the step is INCONCLUSIVE.

In step 5 the credential request is sent with the fresh access token and answered HTTP 202. The adapter completes the deferred issuance before the deferred credential request that carries the fault is sent, so "still pending" is no second reason to refuse it: a Provider that accepts the request answers with the credential, and the step fails. An answer that the issuance is still pending (HTTP 202, or the HTTP 400 `issuance_pending` of the drafts before OpenID4VCI 1.0) is not a rejection.

Step 5 waits out the access token: `expires_in`, plus the `T_skew` the Provider declares (ICS-14), plus one minute, counted from the token response, as `AP_WS_SM_TokenBinding_007_UF` does at the credential endpoint. A run executes it only when `ISSUER_MAX_WAIT_SECONDS` (default 600) allows the wait; otherwise the step is NOT APPLICABLE and the verdict is that of the other steps.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`, `P-DEF`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`, `P-DEF`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`, `P-DEF`).
