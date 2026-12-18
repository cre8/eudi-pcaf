# AP_WS_DM_Rulebook_104

## Objective

- `SD+PA+Q`: Verify that the Type Metadata the QEAA Provider publishes for the type of the QEAA in SD-JWT VC format, and for every type it extends, is a document as SD-JWT VC defines it, served as `application/json`.
- `SD+PA+PB`: Verify that the Type Metadata the PuB-EAA Provider publishes for the type of the PuB-EAA in SD-JWT VC format, and for every type it extends, is a document as SD-JWT VC defines it, served as `application/json`.
- `SD+PA+E`: Verify that the Type Metadata the non-qualified EAA Provider publishes for the type of the non-qualified EAA in SD-JWT VC format, and for every type it extends, is a document as SD-JWT VC defines it, served as `application/json`.

## References

- [SD-JWT VC draft-28] section 5.2
- [SD-JWT VC draft-28] section 5.3.1
- [SD-JWT VC draft-28] section 5.5
- [SD-JWT VC draft-28] section 5.6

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

1. The Provider issues the attestation (HTTP 200) in SD-JWT VC format. It passes format, `issuer-trust` to the entity of the Provider's category, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks. Every Type Metadata document retrieved is a JSON object with `vct`; `display`, where present, is an array of objects with `locale` and `name`, its `rendering` an object whose `simple` logo and background image have a `uri` and whose `svg_templates` is an array of objects with a `uri` (and `properties` where there is more than one), each `uri` an HTTPS URL or a `data:` URI; a `dir`, where a display object has one, is `ltr`, `rtl` or `auto`; `claims`, where present, is an array of objects with a `path` that is a non-empty array of strings, null values and non-negative integers, a boolean `mandatory`, an `sd` of `always`, `allowed` or `never`, a `display` array of objects with `locale` and `label`, and an `svg_id` of letters, digits and underscores that is unique in the document and stands in no object whose `path` has a null component; a document served at the URL of its type has the `application/json` content type, and another content type at a URL the ICS declares is recorded (`type-metadata-document`).

## Comments

The counterpart of `PP_WS_DM_PidSdJwt_007` for an Attestation Provider.

NOT APPLICABLE where the Provider publishes no Type Metadata for the type: a `vct` that is no https URL without a URL declared in the ICS (`ICS-02.type_metadata.SD`), or an https `vct` that does not answer HTTP 200. SD-JWT VC section 5.3.1 says only that Type Metadata "might be retrievable" from an https `vct`, so a type without it there is no failure. `vct` of `default_credential_A` is the URN `urn:rp-conformance:credential_a:1`, so the test case applies to a Provider that declares where it publishes the Type Metadata of that type, or whose type is an https URL.

Unknown members are no failure: SD-JWT VC section 5.2, "A Type Metadata document MAY contain additional top level or subordinate properties."

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`).
