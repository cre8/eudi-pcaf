# AP_WS_IA_AuthorizationCode_011

## Objective

- `SD+AC+Q`: Verify that the QEAA Provider answers a pushed authorization request as RFC 9126 defines it: HTTP 201 with the media type `application/json`, a `request_uri`, and an `expires_in` that is a positive integer.
- `SD+AC+PB`: Verify that the PuB-EAA Provider answers a pushed authorization request as RFC 9126 defines it: HTTP 201 with the media type `application/json`, a `request_uri`, and an `expires_in` that is a positive integer.
- `SD+AC+E`: Verify that the non-qualified EAA Provider answers a pushed authorization request as RFC 9126 defines it: HTTP 201 with the media type `application/json`, a `request_uri`, and an `expires_in` that is a positive integer.

## References

- [RFC 9126] section 2.2
- [HAIP] section 4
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

1. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format, authorization code grant with `issuer_state`. `CW-1` runs `SCN-I` without mutation up to the authorization response, and captures the response to its pushed authorization request.

## Expected results

1. The response to the pushed authorization request is HTTP 201 with the media type `application/json`. Its body is a JSON object with `request_uri`, a non-empty string, and `expires_in`, a positive integer as a JSON number. Its `Cache-Control` header and the length of the `request_uri` are recorded.

## Comments

RFC 9126 section 2.2: "If the verification is successful, the server MUST generate a request URI and provide it in the response with a 201 HTTP status code. The following parameters are included as top-level members in the message body of the HTTP response using the application/json media type"; `expires_in` is "A JSON number that represents the lifetime of the request URI in seconds as a positive integer". The section lists `request_uri` and `expires_in` without marking either optional, so an absent `expires_in` fails (issuer catalogue section 8.8).

The Conformance Wallet itself goes on with a `request_uri` from HTTP 200 as well, so a Provider that answers 200 fails here and nowhere else. `expires_in` is enforced in `AP_WS_IA_AuthorizationCode_004_UF`.

Recorded, not judged: `Cache-Control` (the example of RFC 9126 section 2.2 shows `no-cache, no-store`; no sentence requires it), and the length of the `request_uri`, whose format "is at the discretion of the authorization server".

A positive check, gated on the positive control like `AP_WS_IA_AuthorizationCode_007`, since it needs the same working flow. OIDF `fapi2-…-happy-flow` (the PAR response checks).

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+AC+Q` (`P-Q`, `P-SD`, `P-AC`), `SD+AC+PB` (`P-PB`, `P-SD`, `P-AC`), `SD+AC+E` (`P-E`, `P-SD`, `P-AC`).
