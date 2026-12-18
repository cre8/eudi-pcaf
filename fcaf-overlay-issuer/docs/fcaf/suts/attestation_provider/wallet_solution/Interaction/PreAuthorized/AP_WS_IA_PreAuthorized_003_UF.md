# AP_WS_IA_PreAuthorized_003_UF

## Objective

- `SD+PA+Q`: Verify that the QEAA Provider rejects a pre-authorized code after its lifetime with `invalid_grant`.
- `SD+PA+PB`: Verify that the PuB-EAA Provider rejects a pre-authorized code after its lifetime with `invalid_grant`.
- `SD+PA+E`: Verify that the non-qualified EAA Provider rejects a pre-authorized code after its lifetime with `invalid_grant`.

## References

- [OpenID4VCI] sections 4.1.1 and 6.3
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

1. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format, pre-authorized code with `tx_code`. `CW-1` runs `SCN-I` as in `AP_WS_IA_MainInteraction_001`, except that its token request is sent once the lifetime of the pre-authorized code the SUT declares (ICS-14.pre_authorized_code), plus the `T_skew` it declares, plus one minute has passed (fault `token-request.pre-authorized-code-expired`).

## Expected results

1. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_grant`; never HTTP 5xx.

## Comments

The lifetime is the one the Provider declares (ICS-14.pre_authorized_code); the token request is sent once it has passed, plus the `T_skew` the Provider declares (ICS-14, at most 5 minutes), plus one minute (issuer catalogue sections 3.5 and 8.6).

The step waits that long only when the run allows it (`--max-wait`), and then runs last; otherwise it is NOT APPLICABLE in the run. Against EUDIPLO (ICS-14.pre_authorized_code PT24H) it waits a day, so the reference run does not execute it.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`).
