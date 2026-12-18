# PP_WS_DM_PidSdJwt_010

## Objective

Verify that every `uri#integrity` of a logo, background image or SVG template in the Type Metadata the PID Provider publishes for the PID in SD-JWT VC format matches the resource, and that the placeholders of its SVG templates name claims of the Type Metadata.

## References

- [SD-JWT VC draft-28] section 5.5.1
- [SD-JWT VC draft-28] section 5.5.1.2.2
- [SD-JWT VC draft-28] section 6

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

1. The Provider issues the credential (HTTP 200) in SD-JWT VC format, it passes every check of the reference validator, and each `uri#integrity` of `rendering.simple.logo`, `rendering.simple.background_image` and of an entry of `rendering.svg_templates` is an integrity metadata string and matches what its `uri` serves (an https or data URL); every `{{svg_id}}` placeholder of an SVG template retrieved names an `svg_id` of the claim metadata and stands in text content, not in a tag or a comment; a resource that cannot be retrieved is recorded (`type-metadata-rendering`).

## Comments

NOT APPLICABLE where the Provider publishes no Type Metadata for the type: a `vct` that is no https URL without a URL declared in the ICS (`ICS-02.type_metadata.SD`), or an https `vct` that does not answer HTTP 200. SD-JWT VC section 5.3.1 says only that Type Metadata "might be retrievable" from an https `vct`, so a type without it there is no failure. A URL the ICS declares must serve the document.

SD-JWT VC section 6: "The value MUST be an "integrity metadata" string as defined in Section 3 of [W3C.SRI]", and the Consumer verifies the retrieved document against it, so a wallet does not show a logo or template whose value is wrong ("If verification fails ... the retrieved document MUST be rejected and MUST NOT be processed further"). Section 5.5.1.2.2: placeholders use "an identifier defined in the claim metadata" and "MUST only be used in the text content of the SVG template".

NOT APPLICABLE also where the published Type Metadata names no logo, background image or SVG template.

The named check runs in this test case only; the other checks of the reference validator run as in `PP_WS_IA_MainInteraction_001` and must pass too.

Execute this test case once for each format named and each grant the Provider declares in its ICS (ICS-02, ICS-03).

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA` (`P-PID`, `P-SD`, `P-PA`), `SD+AC` (`P-PID`, `P-SD`, `P-AC`).
