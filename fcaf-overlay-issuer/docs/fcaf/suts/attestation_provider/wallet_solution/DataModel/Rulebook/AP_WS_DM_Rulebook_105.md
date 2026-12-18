# AP_WS_DM_Rulebook_105

## Objective

- `SD+PA+Q`: Verify that the `extends` chain of the Type Metadata the QEAA Provider publishes for the QEAA in SD-JWT VC format ends without a cycle, that each document matches its `extends#integrity`, and that no extending type loosens `sd` or `mandatory` of a type it extends.
- `SD+PA+PB`: Verify that the `extends` chain of the Type Metadata the PuB-EAA Provider publishes for the PuB-EAA in SD-JWT VC format ends without a cycle, that each document matches its `extends#integrity`, and that no extending type loosens `sd` or `mandatory` of a type it extends.
- `SD+PA+E`: Verify that the `extends` chain of the Type Metadata the non-qualified EAA Provider publishes for the non-qualified EAA in SD-JWT VC format ends without a cycle, that each document matches its `extends#integrity`, and that no extending type loosens `sd` or `mandatory` of a type it extends.

## References

- [SD-JWT VC draft-28] section 5.4
- [SD-JWT VC draft-28] section 5.6.5.1
- [SD-JWT VC draft-28] section 6
- [SD-JWT VC draft-28] section 7.4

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

1. The Provider issues the attestation (HTTP 200) in SD-JWT VC format. It passes format, `issuer-trust` to the entity of the Provider's category, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks. Each `extends` is a URI; the Type Metadata an https `extends` serves names that type as its `vct` and matches `extends#integrity`, which, where present, is an integrity metadata string; no type occurs twice in the chain; an extending type changes neither an `sd` of `always` or `never` nor a `mandatory` of `true`; a type that extends no other passes, and an `extends` whose Type Metadata cannot be retrieved is recorded (`type-metadata-extends`).

## Comments

The counterpart of `PP_WS_DM_PidSdJwt_008` for an Attestation Provider.

NOT APPLICABLE where the Provider publishes no Type Metadata for the type: a `vct` that is no https URL without a URL declared in the ICS (`ICS-02.type_metadata.SD`), or an https `vct` that does not answer HTTP 200. SD-JWT VC section 5.3.1 says only that Type Metadata "might be retrievable" from an https `vct`, so a type without it there is no failure. `vct` of `default_credential_A` is the URN `urn:rp-conformance:credential_a:1`, so the test case applies to a Provider that declares where it publishes the Type Metadata of that type, or whose type is an https URL.

SD-JWT VC section 7.4: "A type MUST NOT extend another type that extends (either directly or with steps in-between) the first type." Section 5.6.5.1: an extending type "MUST NOT change a claim that is marked as always or never in the extended type to a different value" and "MUST NOT change a claim that is mandatory in the extended type to false".

The suite follows a chain of at most 16 types; a longer one fails as a chain that does not end. The specification names no limit.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`).
