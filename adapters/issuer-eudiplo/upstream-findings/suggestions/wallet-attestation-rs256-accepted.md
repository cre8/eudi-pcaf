# Suggestion: refuse a wallet attestation signed with an algorithm outside `client_attestation_signing_alg_values_supported`

**Not a conformance finding.** draft-ietf-oauth-attestation-based-client-auth-12, the latest draft, section 7.1, item 3,
has the receiving server ensure that the `alg` of the Client Attestation JWT "contains a registered algorithm
[IANA.JOSE.ALGS], is not none, is supported by the application, and is acceptable per local policy" (draft 07 section 9,
item 4, asked for "a registered asymmetric digital signature algorithm"). `RS256` is such an algorithm, and
what the application supports is its own choice. TS3 section 2.6 ("For signing WIAs, KAs, related proof-of-possessions
and Token Status Lists, one of the following algorithms SHALL be used: ES256 … ES384 … ES512", "No other
curve-algorithm combinations are allowed for these purposes") binds the Wallet Provider that signs. ARF Annex 2,
WUA_04, has a Provider "only use cryptographic algorithms included in the [ECCG Agreed Cryptographic Mechanisms v2.0]"
when verifying a WIA; that document holds RSA with PKCS#1 v1.5 as a legacy mechanism and ends the acceptability of a
modulus below 3000 bits on 31 December 2025, unless "a later acceptability deadline for user/data authentication" is
"set on a national level" (section 4.1, note 30), so the key size of this request (2048 bits) is a second reason to
refuse it where no such national deadline applies. The suite records
the outcome (`PP_WS_SM_ClientAttestation_021_UF` step 2 and its `AP_*` forms, `INFO`; issuer catalogue section 8.10).

EUDIPLO 10.0.0-main.7586139 (`ghcr.io/eudiplo/eudiplo@sha256:ab07b8101f19debaa1382a75202101cdd82d1698947c04efd4e8d9ccb862ee02`).
The Authorization Server metadata of a tenant with `walletAttestationRequired` says

```json
"client_attestation_signing_alg_values_supported": ["ES256"],
"client_attestation_pop_signing_alg_values_supported": ["ES256"]
```

(`DEFAULT_CLIENT_ATTESTATION_SIGNING_ALG_VALUES_SUPPORTED`,
`apps/backend/src/issuer/issuance/oid4vci/authorization/shared/authorization-server-metadata.util.ts`, line 26). A token
request (pre-authorized code flow) or a pushed authorization request carries a wallet attestation with the header
`{"alg":"RS256","x5c":[…],"typ":"oauth-client-attestation+jwt"}`, signed with an RSA key of 2048 bits whose certificate
the listed CA of the Wallet Provider issued; its claims and the PoP (`ES256`, the `cnf` key) are valid. EUDIPLO issues
the access token (the `request_uri`) and the credential. A wallet attestation signed with `ES256K` is refused
(`PP_WS_SM_ClientAttestation_014_UF`), so the list is not what decides.

Suggestion: compare the `alg` of the wallet attestation and of its PoP with the lists the metadata publishes and answer
`invalid_client` for any other, so that the metadata says what the server accepts; for a tenant that follows TS3, the
lists would be `ES256`, `ES384` and `ES512`, which TS3 section 2.6 has a Provider support.

To reproduce:

```bash
EUDIPLO_PORT=3228 pnpm eudi-pcaf issuer run --adapter eudiplo --ics adapters/issuer-eudiplo/ics.yaml --only PP_WS_SM_ClientAttestation_021_UF
```

Step 2 passes with the reason `recorded: issued 1 credential(s)`; the requests and answers are in `report.json` under
the step's `exchanges`.
