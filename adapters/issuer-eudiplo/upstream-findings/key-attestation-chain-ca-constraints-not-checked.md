# Key attestation accepted through an intermediate certificate that is no CA, lacks `keyCertSign`, or exceeds a path length constraint

Draft, not reported yet. The same cause and the same fix as
[attestation-chain-ca-constraints-not-checked.md](attestation-chain-ca-constraints-not-checked.md), which has the wallet
attestation at the token and pushed authorization endpoints: report the two as one issue. This text holds what the key
attestation at the credential endpoint adds.

Found by the issuer suite on 2026-12-18 against
`ghcr.io/eudiplo/eudiplo@sha256:ab07b8101f19debaa1382a75202101cdd82d1698947c04efd4e8d9ccb862ee02`
(`10.0.0-main.7586139`, revision `7586139b2de610464390a8ce2896a097b4810541`). `PP_WS_SM_KeyAttestation_017_UF` steps 6,
7 and 8 fail in `SD+PA`, and so does its Attestation Provider form `AP_WS_SM_KeyAttestation_017_UF` in `SD+PA+Q`,
`SD+PA+PB` and `SD+PA+E`. Steps 1 to 5 of the same test case pass with `invalid_proof` (no intermediate certificate in
`x5c`; an intermediate that has expired, is not yet valid, has a broken signature, or was signed by another key under
the name of the anchor), and so does the positive control `PP_WS_SM_KeyAttestation_016`. The code is unchanged on
`main` at `7f7e557` (2026-12-17).

**Before reporting: decide whether this goes to EUDIPLO's security contact instead of a public issue**
(CONTRIBUTING.md, "Findings against a product"). The holder of any end-entity certificate that a listed Wallet Provider
CA, or an intermediate CA below it, has issued can sign certificates for keys of its own, and EUDIPLO accepts key
attestations signed under them as that Wallet Provider's: keys that no WSCD holds are then attested with
`key_storage` `iso_18045_high`, and a PID is bound to them.

Basis: RFC 7515 section 4.1.6 on the `x5c` header parameter ("The recipient MUST validate the certificate chain
according to RFC 5280 [RFC5280] and consider the certificate or certificate chain to be invalid if any validation
failure occurs."), with RFC 5280 section 6.1.4 (k) ("verify that the basicConstraints extension is present and that cA
is set to TRUE"), (l) ("If the certificate was not self-issued, verify that max_path_length is greater than zero") and
(n) ("If a key usage extension is present, verify that the keyCertSign bit is set"), and section 4.2.1.9 ("If the basic
constraints extension is not present in a version 3 certificate, or the extension is present but the cA boolean is not
asserted, then the certified public key MUST NOT be used to verify certificate signatures."). TS3 section 2.2.2.2 has
the Provider "verify that this signing certificate can be verified with a trust anchor found on the Trusted List for
Wallet Providers, potentially using intermediate certificates included in the `x5c` parameter"; HAIP 1.0 section 4.5.1
puts the chain into the `x5c` of the key attestation.

## What happens

The trust list of Wallet Providers publishes the CA certificate `CA-WP-I` for the Wallet Provider `WP-I`. Its valid key
attestation carries `x5c` = [signing certificate, `CA-WP-I-INT`], where `CA-WP-I` issued the intermediate CA
`CA-WP-I-INT` (accepted, `PP_WS_SM_KeyAttestation_016`). In each failing step the token request carries the valid
wallet attestation of the Wallet Unit, and the credential request carries an `openid4vci-proof+jwt` (`ES256`, the
`c_nonce` of the request, signed with the attested key) whose `key_attestation` header holds a key attestation that is
valid in every claim (`typ` `key-attestation+jwt`, `alg` `ES256`, `iat`, `exp`, `attested_keys`, `key_storage` and
`user_authentication` `iso_18045_high`, `certification`, `key_storage_status` with an entry that is `VALID`) and
validly signed by its signing certificate. That certificate is issued under another certificate that `CA-WP-I` issued.
Every signature of the chain verifies and every certificate is within its validity period; one constraint of the
certificate above the signing certificate does not hold:

| Step | `x5c` of the key attestation (signing certificate first) | What RFC 5280 section 6.1.4 refuses |
| --- | --- | --- |
| 6 | `CN=WP-I signer under a faulty intermediate`; `CN=WP-I certificate without cA` with `basicConstraints` critical, `CA:FALSE` (key usage `keyCertSign`, `cRLSign`) | (k): the issuer of the signer is no CA |
| 7 | signer; `CN=CA-WP-I-INT without keyCertSign` with `CA:TRUE`, `pathlen:0`, key usage critical, `cRLSign` only | (n): the issuer of the signer may not sign certificates |
| 8 | signer; `CN=CA-WP-I-SUB` (`CA:TRUE`, `pathlen:0`); `CN=CA-WP-I-INT path length 0` (`CA:TRUE`, `pathlen:0`) | (l): a CA certificate stands below one whose `pathLenConstraint` is 0 |

EUDIPLO answers the credential request with the credential, bound to the attested key:

```
POST /issuers/<tenant>/authorize/token      -> 200 {"access_token":"…"}
POST /issuers/<tenant>/vci/nonce            -> 200 {"c_nonce":"…"}
POST /issuers/<tenant>/vci/credential       -> 200 {"credentials":[{"credential":"…"}]}
```

For comparison, step 2 of the same test case (the intermediate CA certificate expired a day ago) is answered with HTTP
400 `invalid_proof`, "Attestation proof certificate chain is not valid: Intermediate certificate has expired".

## Why

`validateAttestationProofTrust` (`apps/backend/src/issuer/issuance/oid4vci/attestation-proof-trust.util.ts`, line 102)
calls `X509ValidationService.matchAttestationSigner` (`apps/backend/src/trust/x509-validation.service.ts`, line 269),
which builds the path, matches its end against the listed certificates and checks the validity periods
(`assertMatchedPathValidAt`, line 292). Nothing reads `basicConstraints`, `keyUsage` or `pathLenConstraint` of the
certificates between the signing certificate and the listed one.

EUDIPLO has the check: `assertCertificatePathConstraints`
(`apps/backend/src/shared/utils/certificate-path-constraints.util.ts`, line 112) enforces RFC 5280 section 6.1.4 (k),
(l), (m) and (n) and refuses unprocessed critical extensions. Its only callers are the verifier's credential paths
(`verifier/presentations/credential/credential-chain-validation.service.ts`, line 83, and
`verifier/presentations/mdoc-context.ts`, line 350); the attestation path of the issuer does not call it.

## Suggested fix

Call `assertCertificatePathConstraints` on the matched path in `matchAttestationSigner` (and in
`matchAttestationStatusListSigner`, line 483, for the status list of both attestations), from the signing certificate
up to and including the listed CA certificate, and answer `invalid_proof` (`invalid_client` for the wallet attestation)
as for a certificate outside its validity period.

## To reproduce

```bash
EUDIPLO_PORT=3228 docker compose --env-file adapters/issuer-eudiplo/reference.env -p eudi-pcaf-fix -f adapters/eudiplo/docker-compose.yml up -d --wait
```

```bash
EUDIPLO_PORT=3228 pnpm eudi-pcaf issuer run --adapter eudiplo --ics adapters/issuer-eudiplo/ics.yaml --only PP_WS_SM_KeyAttestation_017_UF
```

Steps 6 to 8 fail with the reason `the Provider issued 1 credential(s)`; the requests, with the key proof, its key
attestation and the `x5c`, and the answers are in `report.json` under the step's `exchanges` and in
`artifacts/PP_WS_SM_KeyAttestation_017_UF/<variant>/step-<n>/issuance.json`.
