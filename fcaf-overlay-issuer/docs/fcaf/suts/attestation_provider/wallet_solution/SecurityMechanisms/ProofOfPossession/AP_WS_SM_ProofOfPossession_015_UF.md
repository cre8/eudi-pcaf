# AP_WS_SM_ProofOfPossession_015_UF

## Objective

- `SD+PA+Q`: Record whether the QEAA Provider refuses at the credential endpoint in the pre-authorized code flow a key proof over a `c_nonce` that is older than the lifetime of a `c_nonce` it declares.
- `SD+PA+PB`: Record whether the PuB-EAA Provider refuses at the credential endpoint in the pre-authorized code flow a key proof over a `c_nonce` that is older than the lifetime of a `c_nonce` it declares.
- `SD+PA+E`: Record whether the non-qualified EAA Provider refuses at the credential endpoint in the pre-authorized code flow a key proof over a `c_nonce` that is older than the lifetime of a `c_nonce` it declares.

## References

- [OpenID4VCI] sections 7.2 and 13.8
- [OpenID4VCI] Appendix F.4
- [OpenID4VCI] section 8.3.1.2
- [CIR 2024/2982 amended] Article 4(1), Annex I clause 4.6.2.1 CRED-REQ-PROC-4.6.2.1-02, CRED-REQ-PROC-4.6.2.1-03, CRED-REQ-PROC-4.6.2.1-05

## Profile applicability

- Category: PID Provider, QEAA, PuB-EAA, non-qualified EAA Provider (which rulebooks)
- Formats issued per credential configuration: SD-JWT VC, mdoc. A PID Provider issues both (PID_02).
- Grants: pre-authorized code (with or without `tx_code`), authorization code. How the adapter authenticates the test subject.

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

1. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that the `nonce` of its key proof is a `c_nonce` it fetched from the Nonce Endpoint before its token request and uses once the lifetime of a `c_nonce` the Provider declares (ICS-14.c_nonce), plus the `T_skew` it declares, plus one minute has passed (fault `proof.nonce-expired`).

## Expected results

1. Whether the Provider refuses the request (HTTP 4xx with an error object, the code recorded) or accepts it is recorded; HTTP 5xx fails. OpenID4VCI 1.0 section 13.8: "A Wallet can continue using a given nonce until it is rejected by the Credential Issuer. The Credential Issuer determines for how long a particular nonce can be used." No specification sets a lifetime or has the Provider refuse a `c_nonce` it issued; the lifetime is the one the Provider declares (ICS-14.c_nonce), and whether it enforces it is recorded. A refusal is expected to carry `invalid_nonce` (section 8.3.1.2).

## Comments

Informational by the rule of issuer catalogue section 8.3, as the used `c_nonce` and the one of another session of `AP_WS_SM_KeyAttestation_022_UF` are.

The Conformance Wallet fetches the `c_nonce` first, waits the declared lifetime, plus the `T_skew` the Provider declares, plus one minute, and only then sends the token request, so the access token is fresh when the credential request with the old `c_nonce` is sent; the `iat` of the key proof is the time of that request. The step is NOT APPLICABLE where the ICS declares no lifetime of a `c_nonce`, or where the wait exceeds what the run allows (`ISSUER_MAX_WAIT_SECONDS`, default 600).

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`).
