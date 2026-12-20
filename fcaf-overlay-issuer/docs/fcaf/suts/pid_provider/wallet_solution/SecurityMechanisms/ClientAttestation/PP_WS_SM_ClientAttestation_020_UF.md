# PP_WS_SM_ClientAttestation_020_UF

## Objective

- `SD+PA`: Verify that the PID Provider rejects a WIA of `CW-I` at the token endpoint in the pre-authorized code flow whose `x5c` lacks the intermediate CA certificate, and one issued under an intermediate CA certificate that has expired, is not yet valid, carries a signature that does not verify (broken, or made by a CA with the name of the anchor), is no CA certificate, does not assert `keyCertSign`, or stands in a path longer than a `pathLenConstraint` allows.
- `SD+AC`: Verify that the PID Provider rejects a WIA of `CW-I` at the pushed authorization request endpoint in the authorization code flow with PAR and PKCE whose `x5c` lacks the intermediate CA certificate, and one issued under an intermediate CA certificate that has expired, is not yet valid, carries a signature that does not verify (broken, or made by a CA with the name of the anchor), is no CA certificate, does not assert `keyCertSign`, or stands in a path longer than a `pathLenConstraint` allows.

## References

- [ARF] Annex 2, ISSU_21, ISSU_30a
- [TS3] section 2.2.1.2
- [HAIP] section 4.4.1
- [RFC7515] section 4.1.6
- [RFC 5280] section 6.1
- [RFC 9126] section 2.1
- [CIR 2024/2982 amended] Article 4(3)(b), Annex I clause 4.4.3 AUTH-REQ-PROC-4.4.3-01, AUTH-REQ-PROC-4.4.3-02, AUTH-REQ-PROC-4.4.3-03, clause 4.5.2 TOKEN-REQ-PROC-4.5.2-01, TOKEN-REQ-PROC-4.5.2-02, TOKEN-REQ-PROC-4.5.2-03
- [CIR 2024/2979 amended] Article 6(2), Annex Ib point 2(b) TR-WIA-4, TR-WIA-4.1, TR-WIA-4.2, TR-WIA-4.3

## Profile applicability

- Category: PID Provider, QEAA, PuB-EAA, non-qualified EAA Provider (which rulebooks)
- Formats issued per credential configuration: SD-JWT VC, mdoc. A PID Provider issues both (PID_02).
- Grants: pre-authorized code (with or without `tx_code`), authorization code. How the adapter authenticates the test subject.

## EUDI-wallet relevancy

EUDI_specific | EUDI_required

## Technology

- OpenID4VCI
- SD-JWT VC
- Attestation-Based Client Authentication

## Preconditions

1. The Provider is enrolled by the Test Registrar (issuer catalogue section 3.3): its credential signer under `PP-T` on `TL-PID`, its status list signer under the revocation anchor of `PP-T`, its access and registration certificates.
2. The Provider is configured as `default_configuration_PP_1` (section 3.5) and trusts `TL-WP` for Wallet Providers.
3. Wallet Unit `CW-1` of `WP-A` (section 3.4): a valid WIA and a valid KA with `iso_18045_high`, neither revoked.
4. The adapter can create an offer for `SUBJ-1` (ICS-17).
5. Wallet Unit `CW-I` of `WP-I` (issuer catalogue section 3.4), a granted Wallet Provider on `TL-WP` whose WIA and KA signing certificate is issued by the intermediate CA `CA-WP-I-INT` under the anchor `CA-WP-I` that `TL-WP` publishes: a valid WIA and a valid KA with `iso_18045_high`, neither revoked, each with the signing certificate and `CA-WP-I-INT` in `x5c`.
6. The positive control `PP_WS_SM_ClientAttestation_019` passed in the same variant.

## Test Scenario

1. Per variant:
    - `SD+PA`: The adapter creates a credential offer for `SUBJ-1` and the PID configuration in SD-JWT VC format (pre-authorized code flow). `CW-I` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that the `x5c` header of its WIA carries the signing certificate only, without the certificate of the intermediate CA `CA-WP-I-INT` that issued it.
    - `SD+AC`: The adapter creates a credential offer for `SUBJ-1` and the PID configuration in SD-JWT VC format (authorization code flow with PAR and PKCE). `CW-I` runs `SCN-I`: pushed authorization request with WIA, PoP and DPoP proof, authorization request (the adapter authenticates `SUBJ-1`), token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that the `x5c` header of its WIA carries the signing certificate only, without the certificate of the intermediate CA `CA-WP-I-INT` that issued it.
2. Per variant:
    - `SD+PA`: The adapter creates a credential offer for `SUBJ-1` and the PID configuration in SD-JWT VC format (pre-authorized code flow). `CW-I` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its WIA is signed by a certificate that an intermediate CA of `WP-I` issued whose own certificate, issued under the anchor `CA-WP-I`, expired one day ago; `x5c` carries both certificates.
    - `SD+AC`: The adapter creates a credential offer for `SUBJ-1` and the PID configuration in SD-JWT VC format (authorization code flow with PAR and PKCE). `CW-I` runs `SCN-I`: pushed authorization request with WIA, PoP and DPoP proof, authorization request (the adapter authenticates `SUBJ-1`), token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its WIA is signed by a certificate that an intermediate CA of `WP-I` issued whose own certificate, issued under the anchor `CA-WP-I`, expired one day ago; `x5c` carries both certificates.
3. Per variant:
    - `SD+PA`: The adapter creates a credential offer for `SUBJ-1` and the PID configuration in SD-JWT VC format (pre-authorized code flow). `CW-I` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its WIA is signed by a certificate that an intermediate CA of `WP-I` issued whose own certificate, issued under the anchor `CA-WP-I`, becomes valid only one day from now; `x5c` carries both certificates.
    - `SD+AC`: The adapter creates a credential offer for `SUBJ-1` and the PID configuration in SD-JWT VC format (authorization code flow with PAR and PKCE). `CW-I` runs `SCN-I`: pushed authorization request with WIA, PoP and DPoP proof, authorization request (the adapter authenticates `SUBJ-1`), token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its WIA is signed by a certificate that an intermediate CA of `WP-I` issued whose own certificate, issued under the anchor `CA-WP-I`, becomes valid only one day from now; `x5c` carries both certificates.
4. Per variant:
    - `SD+PA`: The adapter creates a credential offer for `SUBJ-1` and the PID configuration in SD-JWT VC format (pre-authorized code flow). `CW-I` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that the `x5c` header of its WIA carries the valid signing certificate and the certificate of the intermediate CA `CA-WP-I-INT` with one bit of the signature value of that certificate flipped, so the signature of the anchor `CA-WP-I` on it does not verify.
    - `SD+AC`: The adapter creates a credential offer for `SUBJ-1` and the PID configuration in SD-JWT VC format (authorization code flow with PAR and PKCE). `CW-I` runs `SCN-I`: pushed authorization request with WIA, PoP and DPoP proof, authorization request (the adapter authenticates `SUBJ-1`), token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that the `x5c` header of its WIA carries the valid signing certificate and the certificate of the intermediate CA `CA-WP-I-INT` with one bit of the signature value of that certificate flipped, so the signature of the anchor `CA-WP-I` on it does not verify.
5. Per variant:
    - `SD+PA`: The adapter creates a credential offer for `SUBJ-1` and the PID configuration in SD-JWT VC format (pre-authorized code flow). `CW-I` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its WIA is signed by a certificate that an intermediate CA issued whose own certificate names the anchor `CA-WP-I` as its issuer, by issuer name and authority key identifier, but carries the signature of another key: a CA with the name of that anchor that `TL-WP` does not publish issued it; `x5c` carries both certificates.
    - `SD+AC`: The adapter creates a credential offer for `SUBJ-1` and the PID configuration in SD-JWT VC format (authorization code flow with PAR and PKCE). `CW-I` runs `SCN-I`: pushed authorization request with WIA, PoP and DPoP proof, authorization request (the adapter authenticates `SUBJ-1`), token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its WIA is signed by a certificate that an intermediate CA issued whose own certificate names the anchor `CA-WP-I` as its issuer, by issuer name and authority key identifier, but carries the signature of another key: a CA with the name of that anchor that `TL-WP` does not publish issued it; `x5c` carries both certificates.
6. Per variant:
    - `SD+PA`: The adapter creates a credential offer for `SUBJ-1` and the PID configuration in SD-JWT VC format (pre-authorized code flow). `CW-I` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its WIA is signed by a certificate issued, under the anchor `CA-WP-I`, by a certificate whose `basicConstraints` have `cA` false; `x5c` carries both certificates.
    - `SD+AC`: The adapter creates a credential offer for `SUBJ-1` and the PID configuration in SD-JWT VC format (authorization code flow with PAR and PKCE). `CW-I` runs `SCN-I`: pushed authorization request with WIA, PoP and DPoP proof, authorization request (the adapter authenticates `SUBJ-1`), token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its WIA is signed by a certificate issued, under the anchor `CA-WP-I`, by a certificate whose `basicConstraints` have `cA` false; `x5c` carries both certificates.
7. Per variant:
    - `SD+PA`: The adapter creates a credential offer for `SUBJ-1` and the PID configuration in SD-JWT VC format (pre-authorized code flow). `CW-I` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its WIA is signed by a certificate that an intermediate CA of `WP-I` issued whose own certificate, issued under the anchor `CA-WP-I`, asserts the key usage `cRLSign` only, not `keyCertSign`; `x5c` carries both certificates.
    - `SD+AC`: The adapter creates a credential offer for `SUBJ-1` and the PID configuration in SD-JWT VC format (authorization code flow with PAR and PKCE). `CW-I` runs `SCN-I`: pushed authorization request with WIA, PoP and DPoP proof, authorization request (the adapter authenticates `SUBJ-1`), token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its WIA is signed by a certificate that an intermediate CA of `WP-I` issued whose own certificate, issued under the anchor `CA-WP-I`, asserts the key usage `cRLSign` only, not `keyCertSign`; `x5c` carries both certificates.
8. Per variant:
    - `SD+PA`: The adapter creates a credential offer for `SUBJ-1` and the PID configuration in SD-JWT VC format (pre-authorized code flow). `CW-I` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its WIA is signed by a certificate at the end of a path of two intermediate CA certificates under the anchor `CA-WP-I`, of which the upper one has a `pathLenConstraint` of 0 and so allows no CA certificate below it; `x5c` carries the three certificates.
    - `SD+AC`: The adapter creates a credential offer for `SUBJ-1` and the PID configuration in SD-JWT VC format (authorization code flow with PAR and PKCE). `CW-I` runs `SCN-I`: pushed authorization request with WIA, PoP and DPoP proof, authorization request (the adapter authenticates `SUBJ-1`), token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its WIA is signed by a certificate at the end of a path of two intermediate CA certificates under the anchor `CA-WP-I`, of which the upper one has a `pathLenConstraint` of 0 and so allows no CA certificate below it; `x5c` carries the three certificates.

## Expected results

1. Per variant:
    - `SD+PA`: The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_client`; never HTTP 5xx.
    - `SD+AC`: The Provider refuses the pushed authorization request, the first request that carries the WIA and its PoP, with HTTP 4xx and an OAuth error object with `error` `invalid_client`: it issues no `request_uri`, and so no authorization code, token or credential; never HTTP 5xx. A Provider that accepts the pushed authorization request and refuses only the token request has not rejected it.
2. Per variant:
    - `SD+PA`: The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_client`; never HTTP 5xx.
    - `SD+AC`: The Provider refuses the pushed authorization request, the first request that carries the WIA and its PoP, with HTTP 4xx and an OAuth error object with `error` `invalid_client`: it issues no `request_uri`, and so no authorization code, token or credential; never HTTP 5xx. A Provider that accepts the pushed authorization request and refuses only the token request has not rejected it.
3. Per variant:
    - `SD+PA`: The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_client`; never HTTP 5xx.
    - `SD+AC`: The Provider refuses the pushed authorization request, the first request that carries the WIA and its PoP, with HTTP 4xx and an OAuth error object with `error` `invalid_client`: it issues no `request_uri`, and so no authorization code, token or credential; never HTTP 5xx. A Provider that accepts the pushed authorization request and refuses only the token request has not rejected it.
4. Per variant:
    - `SD+PA`: The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_client`; never HTTP 5xx.
    - `SD+AC`: The Provider refuses the pushed authorization request, the first request that carries the WIA and its PoP, with HTTP 4xx and an OAuth error object with `error` `invalid_client`: it issues no `request_uri`, and so no authorization code, token or credential; never HTTP 5xx. A Provider that accepts the pushed authorization request and refuses only the token request has not rejected it.
5. Per variant:
    - `SD+PA`: The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_client`; never HTTP 5xx.
    - `SD+AC`: The Provider refuses the pushed authorization request, the first request that carries the WIA and its PoP, with HTTP 4xx and an OAuth error object with `error` `invalid_client`: it issues no `request_uri`, and so no authorization code, token or credential; never HTTP 5xx. A Provider that accepts the pushed authorization request and refuses only the token request has not rejected it.
6. Per variant:
    - `SD+PA`: The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_client`; never HTTP 5xx.
    - `SD+AC`: The Provider refuses the pushed authorization request, the first request that carries the WIA and its PoP, with HTTP 4xx and an OAuth error object with `error` `invalid_client`: it issues no `request_uri`, and so no authorization code, token or credential; never HTTP 5xx. A Provider that accepts the pushed authorization request and refuses only the token request has not rejected it.
7. Per variant:
    - `SD+PA`: The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_client`; never HTTP 5xx.
    - `SD+AC`: The Provider refuses the pushed authorization request, the first request that carries the WIA and its PoP, with HTTP 4xx and an OAuth error object with `error` `invalid_client`: it issues no `request_uri`, and so no authorization code, token or credential; never HTTP 5xx. A Provider that accepts the pushed authorization request and refuses only the token request has not rejected it.
8. Per variant:
    - `SD+PA`: The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_client`; never HTTP 5xx.
    - `SD+AC`: The Provider refuses the pushed authorization request, the first request that carries the WIA and its PoP, with HTTP 4xx and an OAuth error object with `error` `invalid_client`: it issues no `request_uri`, and so no authorization code, token or credential; never HTTP 5xx. A Provider that accepts the pushed authorization request and refuses only the token request has not rejected it.

## Comments

The positive control is `PP_WS_SM_ClientAttestation_019`: a Provider that accepts no WIA under an intermediate CA at all would pass these steps by refusing every WIA of `CW-I`.

Without the intermediate CA certificate no path leads from the signing certificate to an anchor of `TL-WP`: the list publishes `CA-WP-I`, not `CA-WP-I-INT`. With an expired one the path exists and fails RFC 5280 section 6.1.3 (a) (2).

RFC 7515 section 4.1.6 on `x5c`: "The recipient MUST validate the certificate chain according to RFC 5280 [RFC5280] and consider the certificate or certificate chain to be invalid if any validation failure occurs."

Steps 3 to 8 are the other checks RFC 5280 makes on a CA certificate of the path: its validity period (section 6.1.3 (a)(2)); the signature of its issuer on it (section 6.1.3 (a)(1)), with the valid certificate broken and with a certificate that a CA with the name of the anchor and another key signed; `cA` true (section 6.1.4 (k)); `keyCertSign` (section 6.1.4 (n)); and the path length (section 6.1.4 (l)). In each the signing certificate verifies under the certificate above it, so a Provider that checks the WIA against `x5c[0]` and `x5c[0]` against `x5c[1]` without validating `x5c[1]` up to the listed anchor accepts a forged chain.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA` (`P-PID`, `P-SD`, `P-PA`), `SD+AC` (`P-PID`, `P-SD`, `P-AC`).
