# AP_WS_DM_Rulebook_103

## Objective

- `SD+PA+Q`: Verify that the type of the QEAA in SD-JWT VC format is published consistently: `vct#integrity`, if present, is an integrity metadata string, and the Type Metadata an https `vct` serves names the same `vct` and matches `vct#integrity`.
- `SD+PA+PB`: Verify that the type of the PuB-EAA in SD-JWT VC format is published consistently: `vct#integrity`, if present, is an integrity metadata string, and the Type Metadata an https `vct` serves names the same `vct` and matches `vct#integrity`.
- `SD+PA+E`: Verify that the type of the non-qualified EAA in SD-JWT VC format is published consistently: `vct#integrity`, if present, is an integrity metadata string, and the Type Metadata an https `vct` serves names the same `vct` and matches `vct#integrity`.

## References

- [SD-JWT VC draft-28] section 5.3
- [SD-JWT VC draft-28] section 5.3.1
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

1. The Provider is enrolled by the Test Registrar (issuer catalogue section 3.3) as the entity of its category: its credential signer under `QP-T` (a granted qualified EAA service on `TL-QEAA`), `PB-T` (on `TL-PUB`) or `EP-T` (under the rulebook anchor `CA-EP-T`), its status list signer under the revocation anchor of that entity, its access and registration certificates.
2. The Provider is configured as `default_configuration_PP_1` (section 3.5) with FCAF `default_credential_A` as its attestation, and trusts `TL-WP` for Wallet Providers.
3. Wallet Unit `CW-1` of `WP-A` (section 3.4): a valid WIA and a valid KA with `iso_18045_high`, neither revoked.
4. The adapter can create an offer for `SUBJ-1` (ICS-17).

## Test Scenario

1. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format, pre-authorized code. `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA, all valid.

## Expected results

1. The Provider issues the attestation (HTTP 200) in SD-JWT VC format. It passes format, `issuer-trust` to the entity of the Provider's category, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks. `vct#integrity`, if the attestation carries it, is a string of one or more `sha256-`, `sha384-` or `sha512-` hash expressions. For an https `vct`, what a GET of that URL answers with HTTP 200 is a JSON object whose `vct` is the one of the attestation and whose bytes match `vct#integrity`. An https `vct` that does not serve the document (section 5.3.1 says only that Type Metadata "might be retrievable" from it), and a `vct` that is no https URL, for which the specification defines no retrieval, are recorded (`type-metadata`).

## Comments

The counterpart of `PP_WS_DM_PidSdJwt_006` for an Attestation Provider. `vct` of `default_credential_A` is the URN `urn:rp-conformance:credential_a:1`, so against the suite's own attestation the check is of the form of `vct#integrity` only; the retrieval applies to a Provider whose type is an https URL.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`).
