# AP_WS_SM_TokenBinding_012_UF

## Objective

- `SD+AC+Q`: Verify that the QEAA Provider checks the DPoP proof of a pushed authorization request: a proof whose `htm` or `htu` is not that of the request is rejected, and a token request signed with another DPoP key than the pushed authorization request gets no access token.
- `SD+AC+PB`: Verify that the PuB-EAA Provider checks the DPoP proof of a pushed authorization request: a proof whose `htm` or `htu` is not that of the request is rejected, and a token request signed with another DPoP key than the pushed authorization request gets no access token.
- `SD+AC+E`: Verify that the non-qualified EAA Provider checks the DPoP proof of a pushed authorization request: a proof whose `htm` or `htu` is not that of the request is rejected, and a token request signed with another DPoP key than the pushed authorization request gets no access token.

## References

- [RFC 9449] section 10.1
- [RFC 9449] section 4.3
- [RFC 9126] section 2.1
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

1. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that the `htm` claim of the DPoP proof of its pushed authorization request is `GET` (fault `dpop.par-htm-wrong`).
2. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that the `htu` claim of the DPoP proof of its pushed authorization request is the URL of the request with the path segment `/other` appended (fault `dpop.par-htu-wrong`).
3. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that the DPoP proof of its token request is signed with a newly generated P-256 key, carried in its `jwk` header, instead of the key of the DPoP proof of its pushed authorization request (fault `dpop.token-other-key`).

## Expected results

1. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
2. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
3. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.

## Comments

RFC 9449 section 10.1: when a pushed authorization request carries a `DPoP` header, "the authorization server MUST check the provided DPoP proof JWT as defined in Section 4.3. It MUST further behave as if the contained public key's thumbprint was provided using `dpop_jkt`", that is, it binds the authorization code to that key and must "reject the subsequent token request unless a DPoP proof for the same key is provided". The Conformance Wallet sends a DPoP proof with every pushed authorization request, as the positive control shows.

Steps 1 and 2 are judged at the pushed authorization request: a Provider that accepts it and refuses only the token request has not checked the proof where RFC 9449 has it checked. Step 3 is judged at the token request and must leave no access token. A pushed authorization request without a `DPoP` header is not a fault (the header is optional there) and is not sent.

The expected results name no error code (issuer catalogue decision 1): RFC 9449 names none for the pushed authorization request, nor for the token request with another key.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+AC+Q` (`P-Q`, `P-SD`, `P-AC`), `SD+AC+PB` (`P-PB`, `P-SD`, `P-AC`), `SD+AC+E` (`P-E`, `P-SD`, `P-AC`).
