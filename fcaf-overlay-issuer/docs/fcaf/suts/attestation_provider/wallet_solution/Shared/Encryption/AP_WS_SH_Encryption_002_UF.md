# AP_WS_SH_Encryption_002_UF

## Objective

- `SD+PA+Q`: Verify that the QEAA Provider rejects credential response encryption with an `alg` or `enc` it does not advertise.
- `SD+PA+PB`: Verify that the PuB-EAA Provider rejects credential response encryption with an `alg` or `enc` it does not advertise.
- `SD+PA+E`: Verify that the non-qualified EAA Provider rejects credential response encryption with an `alg` or `enc` it does not advertise.

## References

- [OpenID4VCI] section 8.3.1.2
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
5. The positive control `AP_WS_SH_Encryption_001` passed in the same variant.

## Test Scenario

1. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_SH_Encryption_001`, except that the `jwk` of its `credential_response_encryption` is an RSA key with `alg` `RSA-OAEP-256`, which the Credential Issuer does not advertise (fault `encryption.alg-unsupported`).
2. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_SH_Encryption_001`, except that the `enc` of its `credential_response_encryption` is `A128CBC-HS256`, which the Credential Issuer does not advertise (fault `encryption.enc-unsupported`).

## Expected results

1. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_encryption_parameters`; never HTTP 5xx.
2. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_encryption_parameters`; never HTTP 5xx.

## Comments

The positive control is `AP_WS_SH_Encryption_001` in the same variant: it shows that the Provider reads `credential_response_encryption` and encrypts the response, so the rejection here is of the one changed parameter and not of encryption as such.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`, `P-ENC`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`, `P-ENC`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`, `P-ENC`).
