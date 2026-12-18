# AP_WS_SM_TokenBinding_015_UF

## Objective

- `SD+AC+Q`: Verify that the QEAA Provider rejects a pushed authorization request whose DPoP proof has a signature that does not verify, `alg` `none` or a MAC algorithm, another `typ`, a `jwk` header with a private key or none, an `iat` outside the acceptance window or none, or no `jti`; and one whose `dpop_jkt` parameter names another key than its DPoP proof.
- `SD+AC+PB`: Verify that the PuB-EAA Provider rejects a pushed authorization request whose DPoP proof has a signature that does not verify, `alg` `none` or a MAC algorithm, another `typ`, a `jwk` header with a private key or none, an `iat` outside the acceptance window or none, or no `jti`; and one whose `dpop_jkt` parameter names another key than its DPoP proof.
- `SD+AC+E`: Verify that the non-qualified EAA Provider rejects a pushed authorization request whose DPoP proof has a signature that does not verify, `alg` `none` or a MAC algorithm, another `typ`, a `jwk` header with a private key or none, an `iat` outside the acceptance window or none, or no `jti`; and one whose `dpop_jkt` parameter names another key than its DPoP proof.

## References

- [RFC 9449] section 10.1
- [RFC 9449] section 10
- [RFC 9449] section 4.2
- [RFC 9449] section 4.3
- [RFC 9126] section 2.1
- [RFC 8725] section 2.1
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

1. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that one bit of the signature value of the DPoP proof of its pushed authorization request is flipped (fault `dpop.par-signature-bitflip`).
2. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that the DPoP proof of its pushed authorization request is an unsecured JWT with `alg` `none` and an empty signature (fault `dpop.par-alg-none`).
3. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that the DPoP proof of its pushed authorization request is protected with `HS256`, keyed with the PEM encoding of the public key in its `jwk` header (fault `dpop.par-hs256`).
4. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that the `typ` header of the DPoP proof of its pushed authorization request is `JWT` (fault `dpop.par-typ-jwt`).
5. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that the `jwk` header of the DPoP proof of its pushed authorization request also carries the private key member `d` of the DPoP key (fault `dpop.par-jwk-private`).
6. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that the DPoP proof of its pushed authorization request carries no `jwk` header (fault `dpop.par-jwk-missing`).
7. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that the `iat` claim of the DPoP proof of its pushed authorization request is the current time plus `T_skew` plus one hour (fault `dpop.par-iat-future`).
8. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that the `iat` claim of the DPoP proof of its pushed authorization request is the current time minus `T_proof` minus `T_skew` minus one hour (fault `dpop.par-iat-stale`).
9. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that the DPoP proof of its pushed authorization request carries no `iat` claim (fault `dpop.par-iat-missing`).
10. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that the DPoP proof of its pushed authorization request carries no `jti` claim (fault `dpop.par-jti-missing`).
11. `CW-1` runs `SCN-I` for `SUBJ-1` without mutation in the authorization code flow, up to the token response; its pushed authorization request carries, besides its DPoP proof, the parameter `dpop_jkt` with the JWK SHA-256 Thumbprint of the key of that proof.
12. `CW-1` runs `SCN-I` for `SUBJ-1` as in the positive control `AP_WS_IA_MainInteraction_001`, except that its pushed authorization request carries, besides its valid DPoP proof, the parameter `dpop_jkt` with the JWK SHA-256 Thumbprint of a newly generated P-256 key, not of the key of the proof (fault `dpop.par-jkt-mismatch`).

## Expected results

1. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
2. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
3. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
4. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
5. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
6. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
7. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
8. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
9. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
10. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.
11. The Provider accepts the pushed authorization request and issues an access token: the token response carries `token_type` `DPoP`. Where the access token is a JWT, its `cnf.jkt` is the JWK SHA-256 thumbprint of the DPoP key of `CW-1`.
12. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object; never HTTP 5xx.

## Comments

RFC 9449 section 10.1: when a pushed authorization request carries a `DPoP` header, "the authorization server MUST check the provided DPoP proof JWT as defined in Section 4.3." RFC 9449 section 4.3: "To validate a DPoP proof, the receiving server MUST ensure" that "All required claims per Section 4.2 are contained in the JWT" (item 3: `jti`, `htm`, `htu`, `iat`), that the `typ` header "has the value dpop+jwt" (item 4), that `alg` "indicates a registered asymmetric digital signature algorithm", "is not none" (item 5), that "the JWT signature verifies with the public key contained in the jwk JOSE Header Parameter" (item 6), that the `jwk` header "does not contain a private key" (item 7), and that the creation time "is within an acceptable window" (item 11).

The steps are judged at the pushed authorization request: a Provider that accepts it and refuses only the token request has not checked the proof where RFC 9449 has it checked. The expected results name no error code (issuer catalogue decision 1): RFC 9449 names none for the pushed authorization request.

In every faulty step the proof carries the `htm` and `htu` of the request (at a resource also the `ath` of the access token) and a fresh `jti`, and where it is signed, the DPoP key of the session signs it; in the step with the private key the public members of `jwk` are those of that key. So the one changed property is the only reason to refuse the request.

The two steps that move `iat` out of the acceptance window (one hour beyond `T_skew` in the future, one hour beyond `T_proof` and `T_skew` in the past; issuer catalogue section 3.5) are NOT APPLICABLE where the Provider declares a DPoP server nonce (ICS-13.dpop_nonce Yes): item 11 has the creation time "determined by either the iat claim or a server managed timestamp via the nonce claim", so such a Provider need not look at `iat`. Without a server nonce `iat` is the only creation time there is, and section 11.1 applies: "servers MUST only accept DPoP proofs for a limited time after their creation". The step without `iat` applies to every Provider: `iat` is a required claim of section 4.2.

The last two steps: RFC 9449 section 10.1, "Both mechanisms MUST be supported by an authorization server that supports PAR and DPoP. If both mechanisms are used at the same time, the authorization server MUST reject the request if the JWK Thumbprint in `dpop_jkt` does not match the public key in the DPoP header." The step before the last is the positive control of the last one in the same flow: both mechanisms at once, naming the same key, which the Provider must accept; a Provider that refuses any request with `dpop_jkt` fails there and does not pass the last step unseen. In the last step the DPoP proof is valid and `dpop_jkt` is the thumbprint of a newly generated key.

`AP_WS_SM_TokenBinding_012_UF` sends a wrong `htm` and `htu` to the pushed authorization request endpoint and a token request with another key. `dpop_jkt` without a DPoP proof at the pushed authorization request is not sent: the Conformance Wallet always sends the proof (issuer catalogue section 8.8).

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+AC+Q` (`P-Q`, `P-SD`, `P-AC`), `SD+AC+PB` (`P-PB`, `P-SD`, `P-AC`), `SD+AC+E` (`P-E`, `P-SD`, `P-AC`).
