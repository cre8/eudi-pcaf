# PP_WS_SM_TokenBinding_005_UF

## Objective

Record whether the PID Provider rejects a replayed DPoP proof (same `jti`).

## References

- [RFC 9449] section 11.1
- [RFC 9449] section 8
- [CIR 2024/2982 amended] Article 4(1), Annex I clause 4.1 GEN-REQ-4.1-02, GEN-REQ-4.1-04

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
5. The positive control `PP_WS_IA_MainInteraction_001` passed in the same variant.

## Test Scenario

1. `CW-1` runs `SCN-I` for `SUBJ-1` without mutation.
2. `CW-1` sends a second credential request with the access token of step 1, a fresh `c_nonce` and key proof, and a fresh DPoP proof (a new `jti`): the request of step 3 without the replay.
3. `CW-1` sends a third credential request with the access token of step 1, a fresh `c_nonce` and key proof, and the DPoP proof of the credential request of step 1 unchanged.

## Expected results

1. The Provider issues the credential (HTTP 200) in SD-JWT VC format (`dc+sd-jwt`). Every credential passes format, `issuer-trust` to `PP-T` on `TL-PID`, `issuer-signature`, `disclosures`, `validity`, `holder-binding` (bound to a proof key the KA attests) and `status-reference`, and the Status List Token it references passes the status list checks.
2. Whether the Provider issues a second credential for the access token is recorded; HTTP 5xx fails. Where it does not, step 3 is NOT APPLICABLE.
3. Whether the Provider rejects the request (HTTP 4xx with an error object, the code recorded) or issues a credential for the replayed proof is recorded; HTTP 5xx fails. RFC 9449 section 11.1 says that servers "can store the jti value of each DPoP proof" to prevent its reuse, and states no rejection the server MUST give.

## Comments

Informational since the coverage audit of 2026-12-17 (issuer catalogue section 8.4), by the rule of section 8.3: RFC 9449 section 11.1 has a MUST only for a limited acceptance window of a DPoP proof; of the `jti` it says "servers can store the jti value" (section 4.2: "The jti can be used by the server for replay detection"), and notes that the single-use check "may not always be feasible". Rejecting the replay is the hardened behaviour; the OIDF suite reports an accepted replay as a WARNING.

Step 3 is sent within `T_proof` of step 1, so only the reuse of the proof distinguishes it from step 2.

Step 2 is the control that isolates step 3: the same request with a fresh DPoP proof. A Provider that serves one credential request per access token refuses both, and its rejection of step 3 would say nothing about the replay; step 3 is then NOT APPLICABLE and nothing is recorded for it. No specification requires a second credential for the same configuration and access token, so step 2 is recorded, not judged.

A Provider that uses a DPoP server nonce (ICS-13.dpop_nonce) may refuse the proof of step 1 for its nonce: `use_dpop_nonce` (RFC 9449 section 8: a proof whose `nonce` is not one recently supplied MUST be rejected). The Conformance Wallet sends the replayed proof once and does not answer `use_dpop_nonce` with a retry, which would be the same proof again. The report then says that the nonce, not the `jti`, refused the replay.

Variant `SD+PA` (`P-PID`, `P-SD`, `P-PA`) (issuer catalogue section 2.3); it applies when the Provider's ICS puts it in these profiles.
