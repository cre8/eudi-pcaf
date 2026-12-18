# PP_WS_SM_Validity_005

## Objective

- `SD+PA`, `SD+AC`: Record whether the validity period of the PID in SD-JWT VC format (`iat` to `exp`) lies within the validity period of the certificate that signed it.
- `MD+PA`, `MD+AC`: Verify that the MSO of the PID in mdoc format was signed within the validity period of the document signer certificate, and record whether `validUntil` lies within it.

## References

- [ISO/IEC 18013-5] section 9.3.1
- [RFC 5280] section 6.1
- [HAIP] section 6.1.1

## Profile applicability

- Category: PID Provider, QEAA, PuB-EAA, non-qualified EAA Provider (which rulebooks)
- Formats issued per credential configuration: SD-JWT VC, mdoc. A PID Provider issues both (PID_02).
- Grants: pre-authorized code (with or without `tx_code`), authorization code. How the adapter authenticates the test subject.

## EUDI-wallet relevancy

EUDI_generic | EUDI_optional

## Technology

- OpenID4VCI
- SD-JWT VC
- ISO/IEC 18013-5 mdoc

## Preconditions

1. The Provider is enrolled by the Test Registrar (issuer catalogue section 3.3): its credential signer under `PP-T` on `TL-PID`, its status list signer under the revocation anchor of `PP-T`, its access and registration certificates.
2. The Provider is configured as `default_configuration_PP_1` (section 3.5) and trusts `TL-WP` for Wallet Providers.
3. Wallet Unit `CW-1` of `WP-A` (section 3.4): a valid WIA and a valid KA with `iso_18045_high`, neither revoked.
4. The adapter can create an offer for `SUBJ-1` (ICS-17).

## Test Scenario

1. Per variant:
    - `SD+PA`: The adapter creates a credential offer for `SUBJ-1` and the PID configuration in SD-JWT VC format; `CW-1` runs `SCN-I` in the pre-authorized code flow without mutation.
    - `SD+AC`: The adapter creates a credential offer for `SUBJ-1` and the PID configuration in SD-JWT VC format; `CW-1` runs `SCN-I` in the authorization code flow with PAR and PKCE without mutation.
    - `MD+PA`: The adapter creates a credential offer for `SUBJ-1` and the PID configuration in mdoc format; `CW-1` runs `SCN-I` in the pre-authorized code flow without mutation.
    - `MD+AC`: The adapter creates a credential offer for `SUBJ-1` and the PID configuration in mdoc format; `CW-1` runs `SCN-I` in the authorization code flow with PAR and PKCE without mutation.

## Expected results

1. Per variant:
    - `SD+PA`, `SD+AC`: The Provider issues the credential (HTTP 200) in SD-JWT VC format, it passes every check of the reference validator, and the check records whether `iat` (or `nbf`) and `exp` lie within `notBefore` and `notAfter` of the signing certificate; neither comparison fails (`validity-signer`).
    - `MD+PA`, `MD+AC`: The Provider issues the credential (HTTP 200) in mdoc format, it passes every check of the reference validator, and `signed` lies within `notBefore` and `notAfter` of the document signer certificate; whether `validUntil` lies within them is recorded (`validity-signer`).

## Comments

SD-JWT VC: no specification the suite cites relates `iat` or `exp` to the signing certificate, so the test case fails for neither (issuer catalogue section 8.7). It records the two because a Relying Party validates the `x5c` chain at the time of the presentation (RFC 5280 section 6.1; HAIP 1.0 section 6.1.1 has the certificate in `x5c`): a credential whose `exp` lies after the certificate's `notAfter` is no longer accepted from that day on. An `iat` rounded down to the declared timestamp precision (ISSU_36) may lie before the `notBefore` of a certificate issued the same day.

mdoc: ISO/IEC 18013-5 section 9.3.1 has the verifier check that `signed` lies within the validity period of the document signer certificate; `ISS` checks the same in `issuer-trust`. No clause relates `validUntil` to the certificate, so a `validUntil` after `notAfter` is recorded: a Relying Party that validates the chain at presentation time no longer accepts the mdoc from then on.

The named check runs in this test case only; the other checks of the reference validator run as in `PP_WS_IA_MainInteraction_001` and must pass too.

Execute this test case once for each format named and each grant the Provider declares in its ICS (ICS-02, ICS-03).

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA` (`P-PID`, `P-SD`, `P-PA`), `SD+AC` (`P-PID`, `P-SD`, `P-AC`), `MD+PA` (`P-PID`, `P-MD`, `P-PA`), `MD+AC` (`P-PID`, `P-MD`, `P-AC`).
