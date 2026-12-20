# AP_WS_IA_Deferred_005_UF

## Objective

- `SD+PA+Q`: Verify that the deferred credential endpoint of the QEAA Provider rejects a request without a DPoP proof, with a DPoP proof signed with another key than the one the access token is bound to, or with a DPoP proof whose `htm`, `htu` or `ath` is missing or wrong.
- `SD+PA+PB`: Verify that the deferred credential endpoint of the PuB-EAA Provider rejects a request without a DPoP proof, with a DPoP proof signed with another key than the one the access token is bound to, or with a DPoP proof whose `htm`, `htu` or `ath` is missing or wrong.
- `SD+PA+E`: Verify that the deferred credential endpoint of the non-qualified EAA Provider rejects a request without a DPoP proof, with a DPoP proof signed with another key than the one the access token is bound to, or with a DPoP proof whose `htm`, `htu` or `ath` is missing or wrong.

## References

- [RFC 9449] sections 4.3 and 7.1
- [OpenID4VCI] section 9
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
2. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that its deferred credential request carries no `DPoP` header (fault `dpop.deferred-missing`).
3. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that the DPoP proof of its deferred credential request is signed with a newly generated P-256 key, carried in its `jwk` header, instead of the key the access token is bound to (fault `dpop.deferred-other-key`).
4. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that the `htm` claim of the DPoP proof of its deferred credential request is `GET` (fault `dpop.deferred-htm-wrong`).
5. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that the `htu` claim of the DPoP proof of its deferred credential request is the URL of the request with the path segment `/other` appended (fault `dpop.deferred-htu-wrong`).
6. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that the DPoP proof of its deferred credential request carries no `ath` claim (fault `dpop.deferred-ath-missing`).
7. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that the `ath` claim of the DPoP proof of its deferred credential request is the hash of another value than the access token (fault `dpop.deferred-ath-wrong`).

## Expected results

1. Per variant:
    - `SD+PA+Q`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `QP-T` with its granted qualified EAA service on `TL-QEAA`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
    - `SD+PA+PB`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `PB-T` on `TL-PUB`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
    - `SD+PA+E`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `EP-T` under the anchor `CA-EP-T` that the rulebook of `default_credential_A` defines (`TA-EAA`), `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
2. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
3. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
4. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
5. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
6. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
7. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.

## Comments

Step 1 is the positive control of the feature in the same flow: a deferred issuance that the Provider completes. `AP_WS_IA_Deferred_001` is not the gate, since it also requires the HTTP 202 of a pending poll (OpenID4VCI 1.0 section 9.2), which is a separate requirement: a Provider that defers and completes, but answers a pending poll otherwise, still shows here whether it checks the DPoP proof.

Steps 2 and later are judged at the deferred credential endpoint: the credential request before it is valid and is answered HTTP 202, and the first deferred credential request carries the fault.

Where the Provider answers the credential request of a step with the credential instead of deferring it, the deferred credential request that carries the fault is never sent, and the step is INCONCLUSIVE.

The deferred credential endpoint is a protected resource as the credential endpoint is: RFC 9449 section 7.1 has the resource server "check that a DPoP proof was also received in the DPoP header field of the HTTP request, check the DPoP proof according to the rules in Section 4.3" (items 8, 9 and 12: `htm`, `htu`, `ath`) "and check that the public key of the DPoP proof matches the public key to which the access token is bound per Section 6", and it "MUST NOT grant access to the resource unless all checks are successful". `AP_WS_SM_TokenBinding_002_UF` to `_004_UF` send the same faults to the credential endpoint.

The expected results name no error code (issuer catalogue decision 1): RFC 9449 section 7.1 has the error parameter as a SHOULD. The replay of a DPoP proof is not sent here: a `transaction_id` is redeemed once, so a second request that differs in the proof only does not exist.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`, `P-DEF`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`, `P-DEF`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`, `P-DEF`).
