# PP_WS_DM_Portrait_002

## Objective

- `SD+PA`, `SD+AC`: Verify that the portrait of the PID in SD-JWT VC format, where the PID carries one, is a data URL of media type `image/jpeg` with the base64-encoded image.
- `MD+PA`, `MD+AC`: Verify that the portrait of the PID in mdoc format, where the PID carries one, is a `bstr` with the image data of a JPEG.

## References

- [ARF] Annex 3.01 (PID Rulebook), chapters 4 and 5
- [ARF] Annex 2, PID_17, PID_18
- [RFC 2397]

## Profile applicability

- Category: PID Provider, QEAA, PuB-EAA, non-qualified EAA Provider (which rulebooks)
- Formats issued per credential configuration: SD-JWT VC, mdoc. A PID Provider issues both (PID_02).
- Grants: pre-authorized code (with or without `tx_code`), authorization code. How the adapter authenticates the test subject.

## EUDI-wallet relevancy

EUDI_specific | EUDI_required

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
    - `SD+PA`, `SD+AC`: The Provider issues the credential (HTTP 200) in SD-JWT VC format, it passes every check of the reference validator, and `picture`, where present and not empty, is a string of the form `data:image/jpeg;base64,` followed by base64 data that begins with the JPEG start-of-image marker (`FF D8 FF`) (`pid-picture`).
    - `MD+PA`, `MD+AC`: The Provider issues the credential (HTTP 200) in mdoc format, it passes every check of the reference validator, and `portrait`, where present and not empty, is a byte string that begins with the JPEG start-of-image marker (`FF D8 FF`) (`pid-picture`).

## Comments

PID Rulebook, SD-JWT VC encoding of `portrait`: the claim `picture`, "string; data URL containing the base64-encoded portrait in JPEG format".

PID Rulebook, attribute `portrait`: "provided as encoded image data without the headers or blocks as specified in clause 5 of [ISO/IEC 19794-5], except for the image data itself (a JPEG)", encoded as `bstr` in mdoc.

A PID without a portrait and the empty value of a portrait opt-out (`PP_WS_DM_Portrait_001`) are recorded: the Rulebook makes the portrait mandatory only from the date it names. A JPEG 2000 image, which ISO/IEC 19794-5 also allows, is recorded as well. The size of the image is given in the check; one above 1 MiB is noted (SD-JWT VC section 7.9 says that implementations "should restrict the set of accepted media types, enforce reasonable size and content limits", a lower-case "should" for the consumer).

The named check runs in this test case only; the other checks of the reference validator run as in `PP_WS_IA_MainInteraction_001` and must pass too.

Execute this test case once for each format named and each grant the Provider declares in its ICS (ICS-02, ICS-03).

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA` (`P-PID`, `P-SD`, `P-PA`), `SD+AC` (`P-PID`, `P-SD`, `P-AC`), `MD+PA` (`P-PID`, `P-MD`, `P-PA`), `MD+AC` (`P-PID`, `P-MD`, `P-AC`).
