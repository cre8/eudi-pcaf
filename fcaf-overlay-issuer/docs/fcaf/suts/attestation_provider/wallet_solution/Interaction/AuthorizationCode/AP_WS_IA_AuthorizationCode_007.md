# AP_WS_IA_AuthorizationCode_007

## Objective

- `SD+AC+Q`: Verify that the QEAA Provider returns the `state` of the authorization request unaltered, and its issuer identifier as `iss`, in the authorization response, and that the redirect carries no token.
- `SD+AC+PB`: Verify that the PuB-EAA Provider returns the `state` of the authorization request unaltered, and its issuer identifier as `iss`, in the authorization response, and that the redirect carries no token.
- `SD+AC+E`: Verify that the non-qualified EAA Provider returns the `state` of the authorization request unaltered, and its issuer identifier as `iss`, in the authorization response, and that the redirect carries no token.

## References

- [RFC 6749] section 4.1.2
- [RFC 9207] section 2
- [HAIP] section 4
- [FAPI 2.0 Security Profile] section 5.3.2.2
- [CIR 2024/2982 amended] Article 4(1), Annex I clause 4.1 GEN-REQ-4.1-02, GEN-REQ-4.1-04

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
5. The adapter completes the authentication of `SUBJ-1` at the Provider (`authenticateSubject`, ICS-03).
6. The positive control `AP_WS_IA_MainInteraction_001` passed in the same variant.

## Test Scenario

1. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format, authorization code grant with `issuer_state`. `CW-1` runs `SCN-I` without mutation up to the authorization response, and captures it.

## Expected results

1. The redirect to the `redirect_uri` of `CW-1` carries `state` equal to the `state` of the pushed authorization request, and `iss` equal to the `issuer` of the Authorization Server metadata. Neither its query nor its fragment carries `access_token`, `refresh_token`, `id_token` or `token`.

## Comments

OIDF `fapi2-…-happy-flow`. A positive check: it is gated on the positive control like the `_UF` test cases of the area, since it needs the same working flow.

`authorization-response-no-token` (issuer catalogue section 8.7): the Conformance Wallet asks with `response_type` `code`, to which RFC 6749 section 4.1.2 answers with `code` and `state`; the FAPI 2.0 Security Profile section 5.3.2.2, which HAIP 1.0 section 4 applies, says the Authorization Server "shall require the value of `response_type` described in [RFC6749] to be `code`". A token in the redirect would be issued without the token request, its client authentication and its DPoP proof, and would appear in the URL.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+AC+Q` (`P-Q`, `P-SD`, `P-AC`), `SD+AC+PB` (`P-PB`, `P-SD`, `P-AC`), `SD+AC+E` (`P-E`, `P-SD`, `P-AC`).
