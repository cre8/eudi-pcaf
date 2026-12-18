# AP_WS_SH_Encryption_004_UF

## Objective

- `SD+PA+Q`: Verify that the QEAA Provider rejects an encrypted credential request whose JWE does not decrypt; and record how it answers a credential request in the clear that asks for an encrypted response, and one in the clear where its metadata requires encrypted requests.
- `SD+PA+PB`: Verify that the PuB-EAA Provider rejects an encrypted credential request whose JWE does not decrypt; and record how it answers a credential request in the clear that asks for an encrypted response, and one in the clear where its metadata requires encrypted requests.
- `SD+PA+E`: Verify that the non-qualified EAA Provider rejects an encrypted credential request whose JWE does not decrypt; and record how it answers a credential request in the clear that asks for an encrypted response, and one in the clear where its metadata requires encrypted requests.

## References

- [OpenID4VCI] section 8.2
- [OpenID4VCI] section 10
- [OpenID4VCI] section 8.3.1.2
- [RFC 7516] section 5.2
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

1. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_SH_Encryption_001`, except that one bit of the authentication tag of the JWE that carries its credential request is flipped, so the JWE does not decrypt (fault `encryption.request-jwe-corrupted`).
2. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_SH_Encryption_001`, except that its credential request is sent in the clear (`application/json`), although it carries `credential_response_encryption` (fault `encryption.request-in-clear`).
3. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_SH_Encryption_001`, except that its credential request is sent in the clear (`application/json`), without `credential_response_encryption`, to a Credential Issuer whose metadata says that credential requests must be encrypted (`credential_request_encryption.encryption_required` true) (fault `encryption.request-not-encrypted`).

## Expected results

1. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
2. Whether the Provider refuses the request (HTTP 4xx with an error object, the code recorded) or accepts it is recorded; HTTP 5xx fails. OpenID4VCI 1.0 section 8.2: "Credential Request encryption MUST be used if the `credential_response_encryption` parameter is included", a rule for the Wallet; no rule has the Credential Issuer refuse the request. Refusing it is the hardened behaviour: the key for the response then travels unprotected.
3. Whether the Provider refuses the request (HTTP 4xx with an error object, the code recorded) or accepts it is recorded; HTTP 5xx fails. OpenID4VCI 1.0 section 10: "When encryption of a message was required but the received message is unencrypted, it SHOULD be rejected": a SHOULD, so the outcome is recorded.

## Comments

Step 1: the request is the valid encrypted request of the positive control with one bit of the JWE authentication tag flipped. RFC 7516 section 5.2 has the recipient validate the tag, "rejecting the input without emitting any decrypted output if the JWE Authentication Tag is incorrect", so the Provider has no credential request to serve. The expected result names no error code (issuer catalogue decision 1): OpenID4VCI 1.0 section 8.3.1.2 offers `invalid_credential_request` and `invalid_encryption_parameters`, both as SHOULD.

Steps 2 and 3 are informational by the rule of issuer catalogue section 8.3. Step 3 applies only where the Credential Issuer metadata says `credential_request_encryption.encryption_required` true and is NOT APPLICABLE otherwise; against such a Provider the request in the clear is the plain request of `AP_WS_IA_MainInteraction_001`.

The positive control is `AP_WS_SH_Encryption_001` in the same variant: it shows that the Provider decrypts an encrypted credential request and encrypts the response, so the rejection here is of the one changed property and not of encryption as such.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`, `P-ENC`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`, `P-ENC`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`, `P-ENC`).
