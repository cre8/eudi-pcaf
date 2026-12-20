# AP_WS_SM_KeyAttestation_017_UF

## Objective

- `SD+PA+Q`: Verify that the QEAA Provider rejects a KA of `CW-I` at the credential endpoint in the pre-authorized code flow whose `x5c` lacks the intermediate CA certificate, and one issued under an intermediate CA certificate that has expired, is not yet valid, carries a signature that does not verify (broken, or made by a CA with the name of the anchor), is no CA certificate, does not assert `keyCertSign`, or stands in a path longer than a `pathLenConstraint` allows.
- `SD+PA+PB`: Verify that the PuB-EAA Provider rejects a KA of `CW-I` at the credential endpoint in the pre-authorized code flow whose `x5c` lacks the intermediate CA certificate, and one issued under an intermediate CA certificate that has expired, is not yet valid, carries a signature that does not verify (broken, or made by a CA with the name of the anchor), is no CA certificate, does not assert `keyCertSign`, or stands in a path longer than a `pathLenConstraint` allows.
- `SD+PA+E`: Verify that the non-qualified EAA Provider rejects a KA of `CW-I` at the credential endpoint in the pre-authorized code flow whose `x5c` lacks the intermediate CA certificate, and one issued under an intermediate CA certificate that has expired, is not yet valid, carries a signature that does not verify (broken, or made by a CA with the name of the anchor), is no CA certificate, does not assert `keyCertSign`, or stands in a path longer than a `pathLenConstraint` allows.

## References

- [ARF] Annex 2, ISSU_21, ISSU_30
- [TS3] section 2.2.2.2
- [HAIP] section 4.5.1
- [RFC 5280] section 6.1
- [CIR 2024/2982 amended] Article 4(3)(b), Annex I clause 4.6.2.1 CRED-REQ-PROC-4.6.2.1-01, CRED-REQ-PROC-4.6.2.1-02, CRED-REQ-PROC-4.6.2.1-03, clause 4.6.2.2 CRED-REQ-PROC-4.6.2.2-01
- [CIR 2024/2979 amended] Article 6(2), Annex Ib point 2(b) TR_KA-5, TR_KA-6, TR_KA-6.1, TR_KA-7

## Profile applicability

- Category: PID Provider, QEAA, PuB-EAA, non-qualified EAA Provider (which rulebooks)
- Formats issued per credential configuration: SD-JWT VC, mdoc. A PID Provider issues both (PID_02).
- Grants: pre-authorized code (with or without `tx_code`), authorization code. How the adapter authenticates the test subject.

## EUDI-wallet relevancy

EUDI_specific | EUDI_required

## Technology

- OpenID4VCI
- SD-JWT VC

## Preconditions

1. The Provider is enrolled by the Test Registrar (issuer catalogue section 3.3): its credential signer under the entity of its category (`QP-T` with a granted qualified EAA service on `TL-QEAA`, `PB-T` on `TL-PUB`, or `EP-T` under the rulebook anchor `CA-EP-T`), its status list signer under the revocation anchor of the entity of its category, its access and registration certificates.
2. The Provider is configured as `default_configuration_PP_1` (section 3.5) and trusts `TL-WP` for Wallet Providers.
3. Wallet Unit `CW-1` of `WP-A` (section 3.4): a valid WIA and a valid KA with `iso_18045_high`, neither revoked.
4. The adapter can create an offer for `SUBJ-1` (ICS-17).
5. Wallet Unit `CW-I` of `WP-I` (issuer catalogue section 3.4), a granted Wallet Provider on `TL-WP` whose WIA and KA signing certificate is issued by the intermediate CA `CA-WP-I-INT` under the anchor `CA-WP-I` that `TL-WP` publishes: a valid WIA and a valid KA with `iso_18045_high`, neither revoked, each with the signing certificate and `CA-WP-I-INT` in `x5c`.
6. The positive control `AP_WS_SM_KeyAttestation_016` passed in the same variant.

## Test Scenario

1. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-I` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that the `x5c` header of its KA carries the signing certificate only, without the certificate of the intermediate CA `CA-WP-I-INT` that issued it.
2. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-I` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its KA is signed by a certificate that an intermediate CA of `WP-I` issued whose own certificate, issued under the anchor `CA-WP-I`, expired one day ago; `x5c` carries both certificates.
3. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-I` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its KA is signed by a certificate that an intermediate CA of `WP-I` issued whose own certificate, issued under the anchor `CA-WP-I`, becomes valid only one day from now; `x5c` carries both certificates.
4. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-I` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that the `x5c` header of its KA carries the valid signing certificate and the certificate of the intermediate CA `CA-WP-I-INT` with one bit of the signature value of that certificate flipped, so the signature of the anchor `CA-WP-I` on it does not verify.
5. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-I` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its KA is signed by a certificate that an intermediate CA issued whose own certificate names the anchor `CA-WP-I` as its issuer, by issuer name and authority key identifier, but carries the signature of another key: a CA with the name of that anchor that `TL-WP` does not publish issued it; `x5c` carries both certificates.
6. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-I` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its KA is signed by a certificate issued, under the anchor `CA-WP-I`, by a certificate whose `basicConstraints` have `cA` false; `x5c` carries both certificates.
7. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-I` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its KA is signed by a certificate that an intermediate CA of `WP-I` issued whose own certificate, issued under the anchor `CA-WP-I`, asserts the key usage `cRLSign` only, not `keyCertSign`; `x5c` carries both certificates.
8. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-I` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its KA is signed by a certificate at the end of a path of two intermediate CA certificates under the anchor `CA-WP-I`, of which the upper one has a `pathLenConstraint` of 0 and so allows no CA certificate below it; `x5c` carries the three certificates.

## Expected results

1. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.
2. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.
3. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.
4. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.
5. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.
6. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.
7. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.
8. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.

## Comments

The positive control is `AP_WS_SM_KeyAttestation_016`: a Provider that accepts no KA under an intermediate CA at all would pass these steps by refusing every KA of `CW-I`.

The WIA of the token request is the valid one of `CW-I`, with its full chain.

Steps 3 to 8 are the checks of RFC 5280 section 6.1 on the intermediate CA certificate, as in `AP_WS_SM_ClientAttestation_020_UF`: validity period, the signature of the anchor on it (broken, or made by a CA with the name of the anchor), `cA`, `keyCertSign` and the path length.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`).
