# AP_WS_DM_Rulebook_106

## Objective

- `SD+PA+Q`: Verify that the QEAA in SD-JWT VC format follows the claim metadata of its published Type Metadata, including what it inherits: every `path` fits the credential, every mandatory claim is present, and every claim is selectively disclosable as `sd` says.
- `SD+PA+PB`: Verify that the PuB-EAA in SD-JWT VC format follows the claim metadata of its published Type Metadata, including what it inherits: every `path` fits the credential, every mandatory claim is present, and every claim is selectively disclosable as `sd` says.
- `SD+PA+E`: Verify that the non-qualified EAA in SD-JWT VC format follows the claim metadata of its published Type Metadata, including what it inherits: every `path` fits the credential, every mandatory claim is present, and every claim is selectively disclosable as `sd` says.

## References

- [SD-JWT VC draft-28] section 5.6
- [SD-JWT VC draft-28] section 5.6.1.2
- [SD-JWT VC draft-28] section 5.6.3
- [SD-JWT VC draft-28] section 5.6.4
- [SD-JWT VC draft-28] section 5.6.5
- [SD-JWT VC draft-28] section 5.7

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

1. The Provider issues the attestation (HTTP 200) in SD-JWT VC format. It passes format, `issuer-trust` to the entity of the Provider's category, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks. With every Disclosure applied, each `path` of the claim metadata of the type and of the types it extends is processed as section 5.6.1.2 says, without a component that selects a key of a value that is no object or an element of a value that is no array; for a claim with `mandatory` `true`, no object the path traverses lacks its key and no array its index (an empty array under a null component is no missing claim); every element a claim with `sd` `always` selects has a Disclosure of its own, and no element a claim with `sd` `never` selects has one (`type-metadata-claims`).

## Comments

The counterpart of `PP_WS_DM_PidSdJwt_009` for an Attestation Provider.

NOT APPLICABLE where the Provider publishes no Type Metadata for the type: a `vct` that is no https URL without a URL declared in the ICS (`ICS-02.type_metadata.SD`), or an https `vct` that does not answer HTTP 200. SD-JWT VC section 5.3.1 says only that Type Metadata "might be retrievable" from an https `vct`, so a type without it there is no failure. `vct` of `default_credential_A` is the URN `urn:rp-conformance:credential_a:1`, so the test case applies to a Provider that declares where it publishes the Type Metadata of that type, or whose type is an https URL.

SD-JWT VC section 5.6.3: "if set to true, the claim MUST be included in the credential by the Issuer"; section 5.6.1.2: for a mandatory claim "every object traversed contains the respective key and every array traversed contains the respective index", and "A null component applied to an empty array selects nothing without violating this requirement"; section 5.6.4: `always`, "The Issuer MUST make the claim selectively disclosable", and `never`, "The Issuer MUST NOT make the claim selectively disclosable". `AP_WS_DM_Rulebook_100` and `_101` check the same properties against the rulebook; this test case checks them against what the Provider itself publishes. Section 5.7 has a Holder or Verifier that processes Type Metadata reject such a credential: "If claim metadata processing or validation fails, the SD-JWT VC MUST be rejected."

NOT APPLICABLE also where the published Type Metadata has no `claims`.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`).
