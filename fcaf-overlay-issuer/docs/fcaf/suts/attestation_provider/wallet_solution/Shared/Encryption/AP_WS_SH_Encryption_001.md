# AP_WS_SH_Encryption_001

## Objective

- `SD+PA+Q`: Verify that with `credential_response_encryption` the QEAA Provider answers with a JWE to the key of the Wallet Unit, with an advertised `alg` and `enc`.
- `SD+PA+PB`: Verify that with `credential_response_encryption` the PuB-EAA Provider answers with a JWE to the key of the Wallet Unit, with an advertised `alg` and `enc`.
- `SD+PA+E`: Verify that with `credential_response_encryption` the non-qualified EAA Provider answers with a JWE to the key of the Wallet Unit, with an advertised `alg` and `enc`.

## References

- [OpenID4VCI] section 8.2
- [OpenID4VCI] section 8.3
- [OpenID4VCI] section 10
- [CIR 2024/2982 amended] Article 4(1), Annex I clause 4.1 GEN-REQ-4.1-02, clause 5 CRYPTO-5-01

## Profile applicability

- Category: PID Provider, QEAA, PuB-EAA, non-qualified EAA Provider (which rulebooks)
- Formats issued per credential configuration: SD-JWT VC, mdoc. A PID Provider issues both (PID_02).
- Grants: pre-authorized code (with or without `tx_code`), authorization code. How the adapter authenticates the test subject.
- Credential request and response encryption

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

## Test Scenario

1. `CW-1` runs `SCN-I` for `SUBJ-1` without mutation, except that the credential request is a JWE (`ECDH-ES`, the first advertised `enc`) to the key of `credential_request_encryption`, and carries `credential_response_encryption` with an ephemeral P-256 key (`alg` `ECDH-ES`) and the first advertised `enc`.

## Expected results

1. Per variant:
    - `SD+PA+Q`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `QP-T` with its granted qualified EAA service on `TL-QEAA`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks. The credential response is a compact JWE with media type `application/jwt`; its `alg` is the `alg` of the `jwk` of the request (`ECDH-ES`), its `enc` the `enc` of the request and its `kid` the `kid` of that `jwk`; it has no `zip` header, since the request named none; and `CW-1` decrypts it with its ephemeral key (`response-encrypted`).
    - `SD+PA+PB`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `PB-T` on `TL-PUB`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks. The credential response is a compact JWE with media type `application/jwt`; its `alg` is the `alg` of the `jwk` of the request (`ECDH-ES`), its `enc` the `enc` of the request and its `kid` the `kid` of that `jwk`; it has no `zip` header, since the request named none; and `CW-1` decrypts it with its ephemeral key (`response-encrypted`).
    - `SD+PA+E`: The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `EP-T` under the anchor `CA-EP-T` that the rulebook of `default_credential_A` defines (`TA-EAA`), `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks. The credential response is a compact JWE with media type `application/jwt`; its `alg` is the `alg` of the `jwk` of the request (`ECDH-ES`), its `enc` the `enc` of the request and its `kid` the `kid` of that `jwk`; it has no `zip` header, since the request named none; and `CW-1` decrypts it with its ephemeral key (`response-encrypted`).

## Comments

A response in the clear fails the test case, although the credential in it may be valid: OpenID4VCI 1.0 section 8.3 has the Credential Issuer encode the response as section 10 says when the request carries `credential_response_encryption`, and section 10 fixes the media type, the `alg` of the chosen JWK, and its `kid`.

The positive control of `AP_WS_SH_Encryption_002_UF` and `_003_UF`.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`, `P-ENC`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`, `P-ENC`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`, `P-ENC`).
