# AP_WS_SM_IssuerIntegrity_008

## Objective

Verify that the `iss` claim of the SD-JWT VC attestation, where the attestation carries one, is a StringOrURI, and record whether it names the signing certificate.

## References

- [SD-JWT VC draft-28] section 2.2.2.3
- [SD-JWT VC draft-28] section 2.5
- [RFC 7519] sections 2 and 4.1.1
- [HAIP] section 6.1.1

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

## Test Scenario

1. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format; `CW-1` runs `SCN-I` in the pre-authorized code flow without mutation.

## Expected results

1. The Provider issues the credential (HTTP 200) in SD-JWT VC format, it passes every check of the reference validator, and `iss`, where present, is a non-empty JSON string, and a URI where it contains ":"; a credential without `iss` passes; whether `iss` is a URI or the host among the subject alternative names of the signing certificate is recorded (`issuer-identifier`).

## Comments

SD-JWT VC section 2.2.2.3 makes `iss` OPTIONAL: it "explicitly indicates the Issuer of the Verifiable Digital Credential when it is not conveyed by other means (e.g., the subject of the end-entity certificate of an x5c header)". With `x5c`, which HAIP 1.0 section 6.1.1 requires, "the Issuer of the Verifiable Digital Credential is the subject of the end-entity certificate" (section 2.5). The same section says that an `iss` claim "is not authenticated by this mechanism" and that "Issuers using this mechanism should not include an iss claim without such a binding", a lower-case "should". So neither an absent `iss` nor one that the certificate does not name fails; the second is recorded.

RFC 7519 section 4.1.1: "The "iss" value is a case-sensitive string containing a StringOrURI value"; section 2: "any value containing a ":" character MUST be a URI". That `iss` is in no Disclosure is `disclosures` of `ISS`.

Whether a Relying Party compares `iss` with the certificate is its policy (`POLICY` in the RP catalogue): section 2.5 says that "a recipient MAY reject an SD-JWT VC whose iss value is not bound to the end-entity certificate according to its policy" and names "a Subject Alternative Name" or "a configured mapping" as a binding, without saying how the two are compared. The JWT VC Issuer Metadata of SD-JWT VC section 4 (`/.well-known/jwt-vc-issuer`) is not used in this profile and is not requested.

The named check runs in this test case only; the other checks of the reference validator run as in `AP_WS_IA_MainInteraction_001` and must pass too.

Execute this test case once for each format named and each grant the Provider declares in its ICS (ICS-02, ICS-03).

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`).
