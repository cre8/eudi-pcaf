# Suggestion: refuse a key attestation signed with an algorithm outside `proof_signing_alg_values_supported`

**Not a conformance finding.** OpenID4VCI 1.0 Appendix D.1 has the `alg` of a key attestation "MUST NOT be `none` or
an identifier for a symmetric algorithm (MAC)"; `RS256` is neither. Appendix F.1 says of the `jwt` proof type: "If
Credential Issuer metadata is provided, the alg JWT header of the key proof, and if present, the alg JOSE headers of
both key_attestation and trust_chain, MUST match one of the values listed in the proof_signing_alg_values_supported
metadata parameter", a rule for the wallet that builds the proof; the checks of the Credential Issuer in Appendix F.4
leave the algorithm of the key proof to what "is supported by the application, and is acceptable per local policy".
TS3 section 2.6 ("For signing WIAs, KAs, related proof-of-possessions and Token Status Lists, one of the following
algorithms SHALL be used: ES256 … ES384 … ES512", "No other curve-algorithm combinations are allowed for these
purposes") binds the Wallet Provider that signs. ARF Annex 2, WUA_04, has a Provider "only use cryptographic
algorithms included in the [ECCG Agreed Cryptographic Mechanisms v2.0]" when verifying a KA; that document holds RSA with
PKCS#1 v1.5 as a legacy mechanism and ends the acceptability of a modulus below 3000 bits on 31 December 2025, unless "a
later acceptability deadline for user/data authentication" is "set on a national level" (section 4.1, note 30), so the
key size of this request (2048 bits) is a second reason to refuse it where no such national deadline applies. The suite records the outcome (`PP_WS_SM_KeyAttestation_018_UF` step 3
and its `AP_*` forms, `INFO`; issuer catalogue section 8.10). The wallet attestation has the same suggestion:
[wallet-attestation-rs256-accepted.md](wallet-attestation-rs256-accepted.md).

EUDIPLO 10.0.0-main.7586139 (`ghcr.io/eudiplo/eudiplo@sha256:ab07b8101f19debaa1382a75202101cdd82d1698947c04efd4e8d9ccb862ee02`).
The Credential Issuer metadata says for the configuration

```json
"proof_types_supported": {
  "attestation": { "proof_signing_alg_values_supported": ["ES256", "ES384", "ES512"], "key_attestations_required": { … } },
  "jwt": { "proof_signing_alg_values_supported": ["ES256", "ES384", "ES512"], "key_attestations_required": { … } }
}
```

A credential request carries an `openid4vci-proof+jwt` (`ES256`, signed with the attested key, valid `c_nonce`) whose
`key_attestation` header holds a key attestation with the header
`{"alg":"RS256","x5c":[…],"typ":"key-attestation+jwt"}`, signed with an RSA key of 2048 bits whose certificate the
listed key attestation CA of the Wallet Provider issued; its claims are valid. EUDIPLO answers HTTP 200 with the
credential. A key attestation signed with `ES256K` is refused (`PP_WS_SM_KeyAttestation_012_UF`), and so is one
protected with `HS256` ("The JWS uses the symmetric algorithm 'HS256'"), so the list is not what decides: the signature
of the key attestation is verified by `issuer.verifyCredentialRequestJwtProof`
(`apps/backend/src/issuer/issuance/oid4vci/adapters/openid-credential-proof-verifier.ts`, line 76) with whatever
algorithm the library can verify.

Suggestion: compare the `alg` of the key attestation in a `jwt` proof with `proof_signing_alg_values_supported` of the
configuration and answer `invalid_proof` for any other, so that the metadata says what the Credential Issuer accepts
and a tenant that follows TS3 accepts `ES256`, `ES384` and `ES512` only.

To reproduce:

```bash
EUDIPLO_PORT=3228 pnpm eudi-pcaf issuer run --adapter eudiplo --ics adapters/issuer-eudiplo/ics.yaml --only PP_WS_SM_KeyAttestation_018_UF
```

Step 3 passes with the reason `recorded: issued 1 credential(s)`; the requests and answers are in `report.json` under
the step's `exchanges`.
