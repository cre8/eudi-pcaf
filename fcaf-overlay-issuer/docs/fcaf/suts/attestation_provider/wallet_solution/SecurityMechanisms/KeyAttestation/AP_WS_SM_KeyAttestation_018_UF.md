# AP_WS_SM_KeyAttestation_018_UF

## Objective

- `SD+PA+Q`: Verify that the QEAA Provider rejects at the credential endpoint in the pre-authorized code flow a KA with `alg` `none` or protected with `HS256` keyed with the public key of its certificate; a KA whose payload was changed after signing; a KA of two or of four parts; and a KA without `typ`; and record how it treats a KA that its Wallet Provider signed with `RS256`.
- `SD+PA+PB`: Verify that the PuB-EAA Provider rejects at the credential endpoint in the pre-authorized code flow a KA with `alg` `none` or protected with `HS256` keyed with the public key of its certificate; a KA whose payload was changed after signing; a KA of two or of four parts; and a KA without `typ`; and record how it treats a KA that its Wallet Provider signed with `RS256`.
- `SD+PA+E`: Verify that the non-qualified EAA Provider rejects at the credential endpoint in the pre-authorized code flow a KA with `alg` `none` or protected with `HS256` keyed with the public key of its certificate; a KA whose payload was changed after signing; a KA of two or of four parts; and a KA without `typ`; and record how it treats a KA that its Wallet Provider signed with `RS256`.

## References

- [OpenID4VCI] Appendix D.1
- [OpenID4VCI] Appendix F.4
- [ARF] Annex 2, WUA_04
- [TS3] sections 2.2.2.2 and 2.6
- [RFC 8725] sections 3.1 and 3.2
- [CIR 2024/2982 amended] Article 4(3)(b), Annex I clause 4.6.2.1 CRED-REQ-PROC-4.6.2.1-01, CRED-REQ-PROC-4.6.2.1-02, CRED-REQ-PROC-4.6.2.1-03, clause 4.6.2.2 CRED-REQ-PROC-4.6.2.2-01
- [CIR 2024/2979 amended] Article 6(2), Annex Ib point 2(b) TR_KA-5, TR_KA-6, TR_KA-6.1, TR_KA-7

## Profile applicability

- Category: PID Provider, QEAA, PuB-EAA, non-qualified EAA Provider (which rulebooks)
- Formats issued per credential configuration: SD-JWT VC, mdoc. A PID Provider issues both (PID_02).
- Grants: pre-authorized code (with or without `tx_code`), authorization code. How the adapter authenticates the test subject.

## EUDI-wallet relevancy

EUDI_specific | EUDI_required

## Technology

- OpenID4VCI
- SD-JWT VC

## Preconditions

1. The Provider is enrolled by the Test Registrar (issuer catalogue section 3.3): its credential signer under the entity of its category (`QP-T` with a granted qualified EAA service on `TL-QEAA`, `PB-T` on `TL-PUB`, or `EP-T` under the rulebook anchor `CA-EP-T`), its status list signer under the revocation anchor of the entity of its category, its access and registration certificates.
2. The Provider is configured as `default_configuration_PP_1` (section 3.5) and trusts `TL-WP` for Wallet Providers.
3. Wallet Unit `CW-1` of `WP-A` (section 3.4): a valid WIA and a valid KA with `iso_18045_high`, neither revoked.
4. The adapter can create an offer for `SUBJ-1` (ICS-17).
5. The positive control `AP_WS_IA_MainInteraction_001` passed in the same variant.

## Test Scenario

1. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its KA is an unsecured JWT with `alg` `none` and an empty signature, with the `x5c` header of the valid KA.
2. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its KA is protected with `HS256`, keyed with the PEM encoding of the public key of the signing certificate in its `x5c` header.
3. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its KA is signed with `RS256` by an RSA key of 2048 bits, whose certificate is issued under `WP-A`'s KA anchor and carried in `x5c`.
4. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that the `certification` claim in the payload of its KA is changed after the KA was signed, and the signature is not renewed.
5. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its KA is a JWT of two parts, header and payload, without the signature part and its separator.
6. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its KA is the valid JWT with a fourth part appended (`.AAAA`).
7. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that the header of its KA has no `typ` member.

## Expected results

1. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.
2. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.
3. Whether the Provider rejects the request or issues the attestation is recorded; HTTP 5xx fails. TS3 section 2.6 has the Wallet Provider sign a KA with `ES256`, `ES384` or `ES512` ("No other curve-algorithm combinations are allowed for these purposes") and the Provider "support all of these"; OpenID4VCI 1.0 Appendix F.1 has the `alg` of a `key_attestation` header "match one of the values listed in the `proof_signing_alg_values_supported` metadata parameter", a rule for the wallet. For the Provider, Appendix D.1 forbids `none` and symmetric algorithms only, and Appendix F.4 leaves the algorithm of the key proof, which is the `jwt` proof here, to what is "supported by the application" and "acceptable per local policy". ARF WUA_04 has the Provider "only use cryptographic algorithms included in the [ECCG Agreed Cryptographic Mechanisms v2.0]" when it verifies a KA: RSA with PKCS#1 v1.5 is one of them (legacy), and for a modulus between 1900 and 3000 bits section 4.1 of that document ends the acceptability on 31 December 2025 but lets "a later acceptability deadline for user/data authentication" be "set on a national level", so it does not decide the step for every Provider. Rejecting a KA signed with an algorithm outside the Provider's own metadata (`invalid_proof`) is the hardened behaviour, and what the reference validator does.
4. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.
5. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.
6. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.
7. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.

## Comments

Complements `AP_WS_SM_KeyAttestation_003_UF` (signature corrupted) and `_012_UF` (`typ` `JWT`, `ES256K`). OpenID4VCI 1.0 Appendix D.1: the `alg` of a key attestation "MUST NOT be `none` or an identifier for a symmetric algorithm (MAC)", and its `typ` "MUST be `key-attestation+jwt`".

Step 3 is informational (the rule of issuer catalogue section 8.3): the KA is validly signed with `RS256`, an asymmetric algorithm that Appendix D.1 allows, by a certificate under the listed anchor. TS3 section 2.6 and Appendix F.1 bind the party that builds the KA; neither has the Provider refuse it, and ARF WUA_04 (algorithms of ECCG ACM v2.0 only, also when verifying) leaves the acceptability of an RSA key of 2048 bits after 2025 to a national decision. `AP_WS_SM_KeyAttestation_012_UF` has the algorithm that document does not hold (`ES256K`).

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`).
