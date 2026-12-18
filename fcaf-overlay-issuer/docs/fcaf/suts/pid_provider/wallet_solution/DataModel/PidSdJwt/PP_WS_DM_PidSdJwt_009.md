# PP_WS_DM_PidSdJwt_009

## Objective

Verify that the PID in SD-JWT VC format follows the claim metadata of its published Type Metadata, including what it inherits: every `path` fits the credential, every mandatory claim is present, and every claim is selectively disclosable as `sd` says.

## References

- [SD-JWT VC] section 4.6.1.2
- [SD-JWT VC] section 4.6.3
- [SD-JWT VC] section 4.6.4
- [SD-JWT VC] section 4.6.5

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

1. The Provider issues the credential (HTTP 200) in SD-JWT VC format, it passes every check of the reference validator, and with every Disclosure applied, each `path` of the claim metadata of the type and of the types it extends is processed as section 4.6.1.2 says, without a component that selects a key of a value that is no object or an element of a value that is no array; a claim with `mandatory` `true` selects at least one element; every element a claim with `sd` `always` selects has a Disclosure of its own, and no element a claim with `sd` `never` selects has one (`type-metadata-claims`).

## Comments

NOT APPLICABLE where the Provider publishes no Type Metadata for the type: a `vct` that is no https URL without a URL declared in the ICS (`ICS-02.type_metadata.SD`), or an https `vct` that does not answer HTTP 200. SD-JWT VC section 4.3.1 makes the retrieval from the `vct` URL a MAY. A URL the ICS declares must serve the document.

SD-JWT VC section 4.6.3: "if set to true, the claim MUST be included in the credential by the Issuer"; section 4.6.4: `always`, "The Issuer MUST make the claim selectively disclosable", and `never`, "The Issuer MUST NOT make the claim selectively disclosable". `PP_WS_DM_PidSdJwt_002` and `PP_WS_SM_IssuerIntegrity_005` check the same properties against the PID Rulebook; this test case checks them against what the Provider itself publishes.

NOT APPLICABLE also where the published Type Metadata has no `claims`.

The named check runs in this test case only; the other checks of the reference validator run as in `PP_WS_IA_MainInteraction_001` and must pass too.

Execute this test case once for each format named and each grant the Provider declares in its ICS (ICS-02, ICS-03).

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA` (`P-PID`, `P-SD`, `P-PA`), `SD+AC` (`P-PID`, `P-SD`, `P-AC`).
