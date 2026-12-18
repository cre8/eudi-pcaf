# AP_WS_SM_KeyAttestation_015_UF

## Objective

- `SD+PA+Q`: Verify that the QEAA Provider rejects a KA at the credential endpoint in the pre-authorized code flow that carries no `x5c`, and a KA whose `x5c` holds a trusted certificate of another key than the one that signed it; and record how it treats a KA whose `x5c` also carries the trust anchor, and one whose signing certificate does not assert `digitalSignature`.
- `SD+PA+PB`: Verify that the PuB-EAA Provider rejects a KA at the credential endpoint in the pre-authorized code flow that carries no `x5c`, and a KA whose `x5c` holds a trusted certificate of another key than the one that signed it; and record how it treats a KA whose `x5c` also carries the trust anchor, and one whose signing certificate does not assert `digitalSignature`.
- `SD+PA+E`: Verify that the non-qualified EAA Provider rejects a KA at the credential endpoint in the pre-authorized code flow that carries no `x5c`, and a KA whose `x5c` holds a trusted certificate of another key than the one that signed it; and record how it treats a KA whose `x5c` also carries the trust anchor, and one whose signing certificate does not assert `digitalSignature`.

## References

- [TS3] section 2.2.2.2
- [HAIP] section 4.5.1
- [RFC 5280] section 4.2.1.3
- [OpenID4VCI] Appendix F.4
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

1. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its KA, signed by `WP-A`'s KA signer, carries no `x5c` header.
2. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its KA is signed with a newly generated P-256 key, while its `x5c` header carries `WP-A`'s valid KA signing certificate, which does not hold that key.
3. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid, and the `x5c` header of its KA carries, after `WP-A`'s KA signing certificate, the certificate of the trust anchor that issued it.
4. The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format (pre-authorized code flow). `CW-1` runs `SCN-I`: token request with WIA, PoP and DPoP proof, nonce request, credential request with an `openid4vci-proof+jwt` that carries the KA in its `key_attestation` header, all valid except that its KA is signed by a certificate issued under `WP-A`'s KA anchor whose key usage extension asserts only `keyAgreement`, not `digitalSignature`.

## Expected results

1. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.
2. The Provider issues no credential and no token for the request and answers with HTTP 4xx and an OAuth or OpenID4VCI error object with `error` `invalid_proof`; never HTTP 5xx.
3. Whether the Provider rejects the request or issues the attestation is recorded; HTTP 5xx fails. HAIP 1.0 section 4.5.1 forbids the wallet to include the trust anchor in the `x5c` of the key attestation; no rule has the Credential Issuer refuse a chain that carries it, and the path validates without it.
4. Whether the Provider rejects the request or issues the attestation is recorded; HTTP 5xx fails. RFC 5280 section 4.2.1.3 defines `digitalSignature` as the bit for keys that verify signatures other than on certificates and CRLs; it states no rule that the verifier of a JWS refuse a key without it. Rejecting is the hardened behaviour, and what the reference validator does.

## Comments

Step 2 is the forgery a Provider must not fall for: the certificate in `x5c` is `WP-A`'s own and chains to `TL-WP`, but the KA was signed with another key.

Steps 3 and 4 are informational: the rule broken binds the party that builds the KA, and no specification names the rejection (the rule of issuer catalogue section 8.3).

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`).
