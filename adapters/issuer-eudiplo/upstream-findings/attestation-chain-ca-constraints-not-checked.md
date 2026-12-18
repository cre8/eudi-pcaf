# Wallet attestation accepted through an intermediate certificate that is no CA, lacks `keyCertSign`, or exceeds a path length constraint

Draft, not reported yet. Found by the issuer suite on 2026-12-18 against
`ghcr.io/eudiplo/eudiplo@sha256:ab07b8101f19debaa1382a75202101cdd82d1698947c04efd4e8d9ccb862ee02`
(`10.0.0-main.7586139`, revision `7586139b2de610464390a8ce2896a097b4810541`). `PP_WS_SM_ClientAttestation_020_UF` steps 6,
7 and 8 fail in `SD+PA` and `SD+AC`, and so does its Attestation Provider form `AP_WS_SM_ClientAttestation_020_UF` in
`SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`, `SD+AC+Q`, `SD+AC+PB` and `SD+AC+E`. Steps 1 to 5 of the same test case pass (no
intermediate certificate in `x5c`; an intermediate that has expired, is not yet valid, has a broken signature, or was
signed by another key under the name of the anchor), and so does the positive control `PP_WS_SM_ClientAttestation_019`.
`PP_WS_SM_KeyAttestation_017_UF` steps 6 to 8 send the same three chains for the key attestation and fail the same way;
the key attestation takes the same path builder.

**Before reporting: decide whether this goes to EUDIPLO's security contact instead of a public issue**
(CONTRIBUTING.md, "Findings against a product"). The holder of any end-entity certificate that a listed Wallet Provider
CA, or an intermediate CA below it, has issued can sign certificates for keys of its own, and EUDIPLO accepts wallet
attestations signed under them as that Wallet Provider's.

Basis: RFC 7515 section 4.1.6 on the `x5c` header parameter ("The recipient MUST validate the certificate chain
according to RFC 5280 [RFC5280] and consider the certificate or certificate chain to be invalid if any validation
failure occurs."), with RFC 5280 section 6.1.4 (k) ("verify that the basicConstraints extension is present and that cA
is set to TRUE"), (l) ("If the certificate was not self-issued, verify that max_path_length is greater than zero") and
(n) ("If a key usage extension is present, verify that the keyCertSign bit is set"). TS3 section 2.2.1.2 has the
Provider verify that the signing certificate "can be verified with a trust anchor found on the Trusted List for Wallet
Providers, potentially using intermediate certificates included in the `x5c` parameter"; HAIP 1.0 section 4.4.1 puts
the chain into `x5c`.

## What happens

The trust list of Wallet Providers publishes the CA certificate `CA-WP-I` for the Wallet Provider `WP-I`. Its valid
wallet attestation carries `x5c` = [signing certificate, `CA-WP-I-INT`], where `CA-WP-I` issued the intermediate CA
`CA-WP-I-INT` (accepted, `PP_WS_SM_ClientAttestation_019`). In each failing step the token request (pre-authorized code
flow) or the pushed authorization request (authorization code flow) carries a wallet attestation that is valid in
every claim, with a valid PoP, whose signing certificate is issued under another certificate that `CA-WP-I` issued.
Every signature of the chain verifies and every certificate is within its validity period; one constraint of the
certificate above the signing certificate does not hold:

| Step | `x5c` (signing certificate first) | What RFC 5280 section 6.1.4 refuses |
| --- | --- | --- |
| 6 | signer; `CN=WP-I certificate without cA` with `basicConstraints` critical, `CA:FALSE` (key usage `keyCertSign`, `cRLSign`) | (k): the issuer of the signer is no CA |
| 7 | signer; `CN=CA-WP-I-INT without keyCertSign` with `CA:TRUE`, `pathlen:0`, key usage critical, `cRLSign` only | (n): the issuer of the signer may not sign certificates |
| 8 | signer; `CN=CA-WP-I-SUB` (`CA:TRUE`, `pathlen:0`); `CN=CA-WP-I-INT path length 0` (`CA:TRUE`, `pathlen:0`) | (l): a CA certificate stands below one whose `pathLenConstraint` is 0 |

EUDIPLO answers the token request with HTTP 200 and an access token (the pushed authorization request with HTTP 201 and
a `request_uri`), and the credential request with the credential:

```
POST /issuers/<tenant>/authorize/token      -> 200 {"access_token":"…"}
POST /issuers/<tenant>/vci/nonce            -> 200 {"c_nonce":"…"}
POST /issuers/<tenant>/vci/credential       -> 200 {"credentials":[{"credential":"…"}]}
```

## Why

`X509ValidationService.matchAttestationSigner` (`apps/backend/src/trust/x509-validation.service.ts`, line 269) builds
the path with `CertificatePathBuilder` (`apps/backend/src/shared/utils/certificate-path.util.ts`, line 76), matches its
end against the listed certificates and checks the validity periods (`assertMatchedPathValidAt`, line 292). The path
builder takes as issuer the first certificate of the pool whose subject is the issuer name, whose subject key
identifier fits, and whose key verifies the signature (`cert.verify({ publicKey: issuer, signatureOnly: true })`); its
description says the path "is not checked against trust anchors, validity periods or constraints". Nothing afterwards
reads `basicConstraints`, `keyUsage` or `pathLenConstraint` of the certificates between the signing certificate and the
listed one; `isCaCert` (line 213) is applied to the listed certificate only, to tell a CA from a pinned certificate.

## Suggested fix

After the path is matched, check every certificate above the signing certificate up to and including the listed CA
certificate as RFC 5280 section 6.1.4 does: `basicConstraints` present with `cA` true, `keyCertSign` set where a key
usage extension is present, and the number of non-self-issued CA certificates below each one within its
`pathLenConstraint`. The same check then covers the key attestation and the status list of both, which take the same
path builder (`matchAttestationStatusListSigner`).

## To reproduce

```bash
EUDIPLO_PORT=3228 docker compose --env-file adapters/issuer-eudiplo/reference.env -p eudi-pcaf-fix -f adapters/eudiplo/docker-compose.yml up -d --wait
```

```bash
EUDIPLO_PORT=3228 pnpm eudi-pcaf issuer run --adapter eudiplo --ics adapters/issuer-eudiplo/ics.yaml --only PP_WS_SM_ClientAttestation_020_UF
```

Steps 6 to 8 fail with the reason `the Provider issued 1 credential(s)`; the requests, with the wallet attestation and
its `x5c`, and the answers are in `report.json` under the step's `exchanges` and in
`artifacts/PP_WS_SM_ClientAttestation_020_UF/<variant>/step-<n>/issuance.json`.
