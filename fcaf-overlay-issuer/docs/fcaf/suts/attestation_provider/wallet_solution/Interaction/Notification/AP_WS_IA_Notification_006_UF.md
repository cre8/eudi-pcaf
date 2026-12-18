# AP_WS_IA_Notification_006_UF

## Objective

- `SD+PA+Q`: Verify that the notification endpoint of the QEAA Provider rejects a request whose DPoP proof has a signature that does not verify, `alg` `none` or a MAC algorithm, another `typ`, a `jwk` header with a private key or none, an `iat` outside the acceptance window or none, or no `jti`.
- `SD+PA+PB`: Verify that the notification endpoint of the PuB-EAA Provider rejects a request whose DPoP proof has a signature that does not verify, `alg` `none` or a MAC algorithm, another `typ`, a `jwk` header with a private key or none, an `iat` outside the acceptance window or none, or no `jti`.
- `SD+PA+E`: Verify that the notification endpoint of the non-qualified EAA Provider rejects a request whose DPoP proof has a signature that does not verify, `alg` `none` or a MAC algorithm, another `typ`, a `jwk` header with a private key or none, an `iat` outside the acceptance window or none, or no `jti`.

## References

- [RFC 9449] sections 4.2, 4.3, 7.1 and 11.1
- [RFC 8725] section 2.1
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
3. `CW-1` sends the notification request of step 2 again (the `notification_id` of step 1, `event` `credential_accepted`), except that one bit of the signature value of the DPoP proof of its notification request is flipped (fault `dpop.notification-signature-bitflip`).
4. `CW-1` sends the notification request of step 2 again (the `notification_id` of step 1, `event` `credential_accepted`), except that the DPoP proof of its notification request is an unsecured JWT with `alg` `none` and an empty signature (fault `dpop.notification-alg-none`).
5. `CW-1` sends the notification request of step 2 again (the `notification_id` of step 1, `event` `credential_accepted`), except that the DPoP proof of its notification request is protected with `HS256`, keyed with the PEM encoding of the public key in its `jwk` header (fault `dpop.notification-hs256`).
6. `CW-1` sends the notification request of step 2 again (the `notification_id` of step 1, `event` `credential_accepted`), except that the `typ` header of the DPoP proof of its notification request is `JWT` (fault `dpop.notification-typ-jwt`).
7. `CW-1` sends the notification request of step 2 again (the `notification_id` of step 1, `event` `credential_accepted`), except that the `jwk` header of the DPoP proof of its notification request also carries the private key member `d` of the DPoP key (fault `dpop.notification-jwk-private`).
8. `CW-1` sends the notification request of step 2 again (the `notification_id` of step 1, `event` `credential_accepted`), except that the DPoP proof of its notification request carries no `jwk` header (fault `dpop.notification-jwk-missing`).
9. `CW-1` sends the notification request of step 2 again (the `notification_id` of step 1, `event` `credential_accepted`), except that the `iat` claim of the DPoP proof of its notification request is the current time plus `T_skew` plus one hour (fault `dpop.notification-iat-future`).
10. `CW-1` sends the notification request of step 2 again (the `notification_id` of step 1, `event` `credential_accepted`), except that the `iat` claim of the DPoP proof of its notification request is the current time minus `T_proof` minus `T_skew` minus one hour (fault `dpop.notification-iat-stale`).
11. `CW-1` sends the notification request of step 2 again (the `notification_id` of step 1, `event` `credential_accepted`), except that the DPoP proof of its notification request carries no `iat` claim (fault `dpop.notification-iat-missing`).
12. `CW-1` sends the notification request of step 2 again (the `notification_id` of step 1, `event` `credential_accepted`), except that the DPoP proof of its notification request carries no `jti` claim (fault `dpop.notification-jti-missing`).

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
9. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
10. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
11. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
12. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.

## Comments

Step 2 is the positive control of the endpoint in the same flow: the valid notification request, which the faulty ones repeat with one property changed. OpenID4VCI 1.0 section 11 makes the notification idempotent ("When the Credential Issuer receives multiple identical calls from the Wallet for the same `notification_id`, it returns success"), so the repetition itself is no fault.

RFC 9449 section 4.3: "To validate a DPoP proof, the receiving server MUST ensure" that "All required claims per Section 4.2 are contained in the JWT" (item 3: `jti`, `htm`, `htu`, `iat`), that the `typ` header "has the value dpop+jwt" (item 4), that `alg` "indicates a registered asymmetric digital signature algorithm", "is not none" (item 5), that "the JWT signature verifies with the public key contained in the jwk JOSE Header Parameter" (item 6), that the `jwk` header "does not contain a private key" (item 7), and that the creation time "is within an acceptable window" (item 11). Section 7.1 has the resource server "check the DPoP proof according to the rules in Section 4.3", and it "MUST NOT grant access to the resource unless all checks are successful"; the notification endpoint is a protected resource as the credential endpoint is (OpenID4VCI 1.0 section 11).

In every faulty step the proof carries the `htm` and `htu` of the request (at a resource also the `ath` of the access token) and a fresh `jti`, and where it is signed, the DPoP key of the session signs it; in the step with the private key the public members of `jwk` are those of that key. So the one changed property is the only reason to refuse the request.

The two steps that move `iat` out of the acceptance window (one hour beyond `T_skew` in the future, one hour beyond `T_proof` and `T_skew` in the past; issuer catalogue section 3.5) are NOT APPLICABLE where the Provider declares a DPoP server nonce (ICS-13.dpop_nonce Yes): item 11 has the creation time "determined by either the iat claim or a server managed timestamp via the nonce claim", so such a Provider need not look at `iat`. Without a server nonce `iat` is the only creation time there is, and section 11.1 applies: "servers MUST only accept DPoP proofs for a limited time after their creation". The step without `iat` applies to every Provider: `iat` is a required claim of section 4.2.

The expected results name no error code (issuer catalogue decision 1). `AP_WS_IA_Notification_005_UF` sends the binding faults (no proof, another key, `htm`, `htu`, `ath`) and the replay to this endpoint; `AP_WS_SM_TokenBinding_009_UF` and `_010_UF` send the faults of this test case to the credential endpoint.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`, `P-NOT`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`, `P-NOT`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`, `P-NOT`).
