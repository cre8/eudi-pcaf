# AP_WS_SM_TokenBinding_003_UF

## Objective

- `SD+PA+Q`: Verify that the QEAA Provider rejects a DPoP proof signed with a key other than the one the access token is bound to.
- `SD+PA+PB`: Verify that the PuB-EAA Provider rejects a DPoP proof signed with a key other than the one the access token is bound to.
- `SD+PA+E`: Verify that the non-qualified EAA Provider rejects a DPoP proof signed with a key other than the one the access token is bound to.

## References

- [RFC 9449] section 4.3
- [CIR 2024/2982 amended] Article 4(1), Annex I clause 4.1 GEN-REQ-4.1-02, GEN-REQ-4.1-04

## Profile applicability

- Category: PID Provider, QEAA, PuB-EAA, non-qualified EAA Provider (which rulebooks)
- Formats issued per credential configuration: SD-JWT VC, mdoc. A PID Provider issues both (PID_02).
- Grants: pre-authorized code (with or without `tx_code`), authorization code. How the adapter authenticates the test subject.

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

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

1. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that the DPoP proof of its credential request is signed with a newly generated P-256 key, carried in its `jwk` header, instead of the key the access token is bound to (fault `dpop.other-key`).

## Expected results

1. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.

## Comments

The expected result names no error code (issuer catalogue decision 1): the code the Provider answers with is recorded. A Provider may answer every DPoP failure with one code (for example `invalid_token`); the response then does not tell which check refused the request. What shows it is the stimulus: the request differs from the valid one of the positive control in this one property only.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`).
