# AP_WS_IA_Deferred_006_UF

## Objective

- `SD+PA+Q`: Verify that the deferred credential endpoint of the QEAA Provider rejects a request whose DPoP proof has a signature that does not verify, `alg` `none` or a MAC algorithm, another `typ`, a `jwk` header with a private key or none, an `iat` outside the acceptance window or none, or no `jti`.
- `SD+PA+PB`: Verify that the deferred credential endpoint of the PuB-EAA Provider rejects a request whose DPoP proof has a signature that does not verify, `alg` `none` or a MAC algorithm, another `typ`, a `jwk` header with a private key or none, an `iat` outside the acceptance window or none, or no `jti`.
- `SD+PA+E`: Verify that the deferred credential endpoint of the non-qualified EAA Provider rejects a request whose DPoP proof has a signature that does not verify, `alg` `none` or a MAC algorithm, another `typ`, a `jwk` header with a private key or none, an `iat` outside the acceptance window or none, or no `jti`.

## References

- [RFC 9449] sections 4.2, 4.3, 7.1 and 11.1
- [RFC 8725] section 2.1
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
2. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that one bit of the signature value of the DPoP proof of its deferred credential request is flipped (fault `dpop.deferred-signature-bitflip`).
3. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that the DPoP proof of its deferred credential request is an unsecured JWT with `alg` `none` and an empty signature (fault `dpop.deferred-alg-none`).
4. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that the DPoP proof of its deferred credential request is protected with `HS256`, keyed with the PEM encoding of the public key in its `jwk` header (fault `dpop.deferred-hs256`).
5. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that the `typ` header of the DPoP proof of its deferred credential request is `JWT` (fault `dpop.deferred-typ-jwt`).
6. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that the `jwk` header of the DPoP proof of its deferred credential request also carries the private key member `d` of the DPoP key (fault `dpop.deferred-jwk-private`).
7. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that the DPoP proof of its deferred credential request carries no `jwk` header (fault `dpop.deferred-jwk-missing`).
8. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that the `iat` claim of the DPoP proof of its deferred credential request is the current time plus `T_skew` plus one hour (fault `dpop.deferred-iat-future`).
9. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that the `iat` claim of the DPoP proof of its deferred credential request is the current time minus `T_proof` minus `T_skew` minus one hour (fault `dpop.deferred-iat-stale`).
10. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that the DPoP proof of its deferred credential request carries no `iat` claim (fault `dpop.deferred-iat-missing`).
11. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that the DPoP proof of its deferred credential request carries no `jti` claim (fault `dpop.deferred-jti-missing`).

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
8. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
9. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
10. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
11. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.

## Comments

Step 1 is the positive control of the feature in the same flow: a deferred issuance that the Provider completes. `AP_WS_IA_Deferred_001` is not the gate, since it also requires the HTTP 202 of a pending poll (OpenID4VCI 1.0 section 9.2), which is a separate requirement: a Provider that defers and completes, but answers a pending poll otherwise, still shows here whether it validates the DPoP proof.

Steps 2 and later are judged at the deferred credential endpoint: the credential request before it is valid and is answered HTTP 202, and the first deferred credential request carries the fault.

Where the Provider answers the credential request of a step with the credential instead of deferring it, the deferred credential request that carries the fault is never sent, and the step is INCONCLUSIVE.

RFC 9449 section 4.3: "To validate a DPoP proof, the receiving server MUST ensure" that "All required claims per Section 4.2 are contained in the JWT" (item 3: `jti`, `htm`, `htu`, `iat`), that the `typ` header "has the value dpop+jwt" (item 4), that `alg` "indicates a registered asymmetric digital signature algorithm", "is not none" (item 5), that "the JWT signature verifies with the public key contained in the jwk JOSE Header Parameter" (item 6), that the `jwk` header "does not contain a private key" (item 7), and that the creation time "is within an acceptable window" (item 11). Section 7.1 has the resource server "check the DPoP proof according to the rules in Section 4.3", and it "MUST NOT grant access to the resource unless all checks are successful"; the deferred credential endpoint is a protected resource as the credential endpoint is (OpenID4VCI 1.0 section 9).

In every faulty step the proof carries the `htm` and `htu` of the request (at a resource also the `ath` of the access token) and a fresh `jti`, and where it is signed, the DPoP key of the session signs it; in the step with the private key the public members of `jwk` are those of that key. So the one changed property is the only reason to refuse the request.

The two steps that move `iat` out of the acceptance window (one hour beyond `T_skew` in the future, one hour beyond `T_proof` and `T_skew` in the past; issuer catalogue section 3.5) are NOT APPLICABLE where the Provider declares a DPoP server nonce (ICS-13.dpop_nonce Yes): item 11 has the creation time "determined by either the iat claim or a server managed timestamp via the nonce claim", so such a Provider need not look at `iat`. Without a server nonce `iat` is the only creation time there is, and section 11.1 applies: "servers MUST only accept DPoP proofs for a limited time after their creation". The step without `iat` applies to every Provider: `iat` is a required claim of section 4.2.

The expected results name no error code (issuer catalogue decision 1): RFC 9449 section 7.1 has the error parameter as a SHOULD. `AP_WS_IA_Deferred_005_UF` sends the binding faults (no proof, another key, `htm`, `htu`, `ath`) to this endpoint; `AP_WS_SM_TokenBinding_009_UF` and `_010_UF` send the faults of this test case to the credential endpoint.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`, `P-DEF`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`, `P-DEF`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`, `P-DEF`).
