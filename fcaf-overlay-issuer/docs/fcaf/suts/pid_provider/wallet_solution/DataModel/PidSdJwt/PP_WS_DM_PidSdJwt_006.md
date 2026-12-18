# PP_WS_DM_PidSdJwt_006

## Objective

Verify that `vct#integrity` of the PID in SD-JWT VC format, if present, is an integrity metadata string, and that the Type Metadata an https `vct` serves names that `vct` and matches it.

## References

- [SD-JWT VC] section 4.3.1
- [SD-JWT VC] section 5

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

1. The Provider is enrolled by the Test Registrar (issuer catalogue section 3.3): its credential signer under `PP-T` on `TL-PID`, its status list signer under the revocation anchor of `PP-T`, its access and registration certificates.
2. The Provider is configured as `default_configuration_PP_1` (section 3.5) and trusts `TL-WP` for Wallet Providers.
3. Wallet Unit `CW-1` of `WP-A` (section 3.4): a valid WIA and a valid KA with `iso_18045_high`, neither revoked.
4. The adapter can create an offer for `SUBJ-1` (ICS-17).

## Test Scenario

1. Per variant:
    - `SD+PA`: The adapter creates a credential offer for `SUBJ-1` and the PID configuration in SD-JWT VC format; `CW-1` runs `SCN-I` in the pre-authorized code flow without mutation.
    - `SD+AC`: The adapter creates a credential offer for `SUBJ-1` and the PID configuration in SD-JWT VC format; `CW-1` runs `SCN-I` in the authorization code flow with PAR and PKCE without mutation.

## Expected results

1. The Provider issues the credential (HTTP 200) in SD-JWT VC format, it passes every check of the reference validator, and `vct#integrity`, when present, is a string of one or more `sha256-`, `sha384-` or `sha512-` hash expressions; for an https `vct`, what a GET of that URL answers with HTTP 200 is a JSON object that names the same `vct` and matches `vct#integrity`; an https `vct` that does not serve the document, and a URN `vct`, for which SD-JWT VC defines no retrieval, are recorded (`type-metadata`).

## Comments

SD-JWT VC section 4.3.1: "If the type is a URL using the HTTPS scheme, Type Metadata MAY be retrieved from it" (section 6.3.1 in draft 13). The earlier drafts' `/.well-known/vct` path is gone from the specification, and the suite no longer requests it.

The retrieval from the `vct` URL is a MAY, beside a registry, a defined retrieval method and a local cache (sections 4.3.2 to 4.3.4): a URL that does not answer HTTP 200 is recorded, not failed. What it serves must be right: "A successful response MUST use an HTTP 200 status code and return a JSON object", and section 5 has the Consumer verify the document against `vct#integrity`.

The named check runs in this test case only; the other checks of the reference validator run as in `PP_WS_IA_MainInteraction_001` and must pass too.

Execute this test case once for each format named and each grant the Provider declares in its ICS (ICS-02, ICS-03).

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA` (`P-PID`, `P-SD`, `P-PA`), `SD+AC` (`P-PID`, `P-SD`, `P-AC`).
