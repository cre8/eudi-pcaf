# [BUG] Wallet and key attestations are accepted through an intermediate certificate that is no CA, lacks keyCertSign, or exceeds a path length constraint

Reported as [EUDIPLO/eudiplo#1948](https://github.com/EUDIPLO/eudiplo/issues/1948) on 2026-12-18.

The certificate path of a wallet attestation and of a key attestation is checked for signatures, validity periods and a match with the Wallet Provider trust list, but not for the CA constraints of RFC 5280. An attestation whose signing certificate was issued under a certificate with `basicConstraints` `CA:FALSE`, under a CA certificate without `keyCertSign`, or below a CA whose `pathLenConstraint` is exhausted is accepted, and the credential is issued. The consequence, by reading the code: the holder of any end-entity certificate issued under a listed Wallet Provider CA can sign certificates for keys of its own, and EUDIPLO accepts wallet and key attestations signed under them as that Wallet Provider's.

#1628 added this check for presented credentials (#1616) and noted "Wallet and key attestation paths are not changed yet". This issue is that remaining part.

Found by the issuer suite of [eudi-pcaf](https://github.com/cre8/eudi-pcaf): test cases `PP_WS_SM_ClientAttestation_020_UF` (wallet attestation) and `PP_WS_SM_KeyAttestation_017_UF` (key attestation), steps 6, 7 and 8 of each, and their Attestation Provider forms `AP_WS_SM_ClientAttestation_020_UF` and `AP_WS_SM_KeyAttestation_017_UF`. Observed on 2026-12-18 against `ghcr.io/eudiplo/eudiplo@sha256:ab07b8101f19debaa1382a75202101cdd82d1698947c04efd4e8d9ccb862ee02` (`10.0.0-main.7586139`, revision `7586139b2de610464390a8ce2896a097b4810541`). `main` at `f57df4ff798d67923770cfde241530b32f04df1a` was not run. By reading the code, the path check described below is the same there: `x509-validation.service.ts` differs only in the function that parses a certificate, and the attestation paths still do not call the constraint check. The permalinks below point to that commit.

**Basis:** RFC 7515 section 4.1.6 on the `x5c` header parameter: "The recipient MUST validate the certificate chain according to RFC 5280 [RFC5280] and consider the certificate or certificate chain to be invalid if any validation failure occurs." RFC 5280 section 6.1.4:

- (k): "If certificate i is a version 3 certificate, verify that the basicConstraints extension is present and that cA is set to TRUE."
- (l): "If the certificate was not self-issued, verify that max_path_length is greater than zero and decrement max_path_length by 1."
- (n): "If a key usage extension is present, verify that the keyCertSign bit is set."

RFC 5280 section 4.2.1.9: "If the basic constraints extension is not present in a version 3 certificate, or the extension is present but the cA boolean is not asserted, then the certified public key MUST NOT be used to verify certificate signatures."

The EUDI Wallet specification TS3 (Wallet Unit Attestation), sections 2.2.1.2 and 2.2.2.2, has the PID Provider or Attestation Provider "verify that this signing certificate can be verified with a trust anchor found on the Trusted List for Wallet Providers, potentially using intermediate certificates included in the `x5c` parameter". HAIP 1.0 sections 4.4.1 and 4.5.1 put the certificates into the `x5c` header of the wallet attestation and of the key attestation.

## What happens

The Wallet Provider trust list publishes the CA certificate `CA-WP-I` for the Wallet Provider `WP-I`. A valid attestation carries `x5c` = [signing certificate, `CA-WP-I-INT`], where `CA-WP-I` issued the intermediate CA `CA-WP-I-INT`. EUDIPLO accepts it (`PP_WS_SM_ClientAttestation_019`, `PP_WS_SM_KeyAttestation_016`).

In the failing steps the attestation is valid in every claim and validly signed by its signing certificate. That certificate is issued under another certificate that `CA-WP-I` issued. Every signature of the chain verifies and every certificate is within its validity period, but one constraint of a certificate above the signing certificate does not hold:

| Step | `x5c` (signing certificate first) | What RFC 5280 section 6.1.4 refuses |
| --- | --- | --- |
| 6 | signer; `CN=WP-I certificate without cA` with `basicConstraints` critical, `CA:FALSE` (key usage `keyCertSign`, `cRLSign`) | (k): the issuer of the signer is no CA |
| 7 | signer; `CN=CA-WP-I-INT without keyCertSign` with `CA:TRUE`, `pathlen:0`, key usage critical, `cRLSign` only | (n): the issuer of the signer may not sign certificates |
| 8 | signer; `CN=CA-WP-I-SUB` (`CA:TRUE`, `pathlen:0`); `CN=CA-WP-I-INT path length 0` (`CA:TRUE`, `pathlen:0`) | (l): a CA certificate stands below one whose `pathLenConstraint` is 0 |

**Wallet attestation** (`PP_WS_SM_ClientAttestation_020_UF`): the token request (pre-authorized code flow) or the pushed authorization request (authorization code flow) carries the wallet attestation with a valid PoP. EUDIPLO answers the token request with HTTP 200 and an access token, the pushed authorization request with HTTP 201 and a `request_uri`, and issues the credential.

**Key attestation** (`PP_WS_SM_KeyAttestation_017_UF`): the token request carries the regular wallet attestation. The credential request carries an `openid4vci-proof+jwt` whose `key_attestation` header holds the key attestation with one of the chains above (`key_storage` and `user_authentication` `iso_18045_high`). EUDIPLO issues the credential, bound to the attested key.

```
POST /issuers/<tenant>/authorize/token      -> 200 {"access_token":"…"}
POST /issuers/<tenant>/vci/nonce            -> 200 {"c_nonce":"…"}
POST /issuers/<tenant>/vci/credential       -> 200 {"credentials":[{"credential":"…"}]}
```

Steps 1 to 5 of both test cases are refused as expected (no intermediate certificate in `x5c`; an intermediate that has expired, is not yet valid, has a broken signature, or was signed by another key under the name of the anchor). For example, step 2 of the key attestation test case is answered with HTTP 400 `invalid_proof`, "Attestation proof certificate chain is not valid: Intermediate certificate has expired".

## Why

Both attestations are matched by [`X509ValidationService.matchAttestationSigner`](https://github.com/EUDIPLO/eudiplo/blob/f57df4ff798d67923770cfde241530b32f04df1a/apps/backend/src/trust/x509-validation.service.ts#L257-L283): the wallet attestation from [`wallet-attestation.service.ts` line 343](https://github.com/EUDIPLO/eudiplo/blob/f57df4ff798d67923770cfde241530b32f04df1a/apps/backend/src/trust/wallet-attestation.service.ts#L343), the key attestation from [`validateAttestationProofTrust`](https://github.com/EUDIPLO/eudiplo/blob/f57df4ff798d67923770cfde241530b32f04df1a/apps/backend/src/issuer/issuance/oid4vci/attestation-proof-trust.util.ts#L102). It builds the path with `CertificatePathBuilder`, matches the path end against the listed certificates and checks the validity periods ([`assertMatchedPathValidAt`](https://github.com/EUDIPLO/eudiplo/blob/f57df4ff798d67923770cfde241530b32f04df1a/apps/backend/src/trust/x509-validation.service.ts#L318-L328)).

The path builder takes as issuer the first certificate of the pool whose subject is the issuer name, whose subject key identifier fits, and whose key verifies the signature. Its description says the path "is not checked against trust anchors, validity periods or constraints" ([certificate-path.util.ts lines 70 and 71](https://github.com/EUDIPLO/eudiplo/blob/f57df4ff798d67923770cfde241530b32f04df1a/apps/backend/src/shared/utils/certificate-path.util.ts#L70-L71)). Nothing afterwards reads `basicConstraints`, `keyUsage` or `pathLenConstraint` of the certificates between the signing certificate and the listed one. [`isCaCert`](https://github.com/EUDIPLO/eudiplo/blob/f57df4ff798d67923770cfde241530b32f04df1a/apps/backend/src/trust/x509-validation.service.ts#L201) is applied to the listed certificate only, to tell a CA from a pinned certificate.

EUDIPLO has the check: [`assertCertificatePathConstraints`](https://github.com/EUDIPLO/eudiplo/blob/f57df4ff798d67923770cfde241530b32f04df1a/apps/backend/src/shared/utils/certificate-path-constraints.util.ts#L112) enforces RFC 5280 section 6.1.4 (k), (l), (m) and (n) and refuses unprocessed critical extensions. Its only callers are the verifier's credential paths ([credential-chain-validation.service.ts line 98](https://github.com/EUDIPLO/eudiplo/blob/f57df4ff798d67923770cfde241530b32f04df1a/apps/backend/src/verifier/presentations/credential/credential-chain-validation.service.ts#L98) and [mdoc-context.ts line 345](https://github.com/EUDIPLO/eudiplo/blob/f57df4ff798d67923770cfde241530b32f04df1a/apps/backend/src/verifier/presentations/mdoc-context.ts#L345)). The attestation paths do not call it.

The status list of an attestation takes the same path builder and the same validity check in [`matchAttestationStatusListSigner`](https://github.com/EUDIPLO/eudiplo/blob/f57df4ff798d67923770cfde241530b32f04df1a/apps/backend/src/trust/x509-validation.service.ts#L471-L493), also without the constraint check. The suite has no test case for that path; this is from reading the code.

## Suggested fix

Call `assertCertificatePathConstraints` on the matched path in `matchAttestationSigner` and in `matchAttestationStatusListSigner`, next to `assertMatchedPathValidAt`: from the signing certificate up to and including the listed CA certificate, and only the signing certificate when it is pinned, as `pathConstraintViolation` does for presented credentials. Add `CertificatePathConstraintViolation` to [`isAttestationChainRejection`](https://github.com/EUDIPLO/eudiplo/blob/f57df4ff798d67923770cfde241530b32f04df1a/apps/backend/src/trust/domain/attestation-certificate-validity.ts#L58-L69), so that the wallet gets the same answer as for a certificate outside its validity period: `invalid_client` for the wallet attestation, `invalid_proof` for the key attestation.

## To reproduce

With [eudi-pcaf](https://github.com/cre8/eudi-pcaf), on the branch `fcaf-2026-12-coverage` until [pull request 89](https://github.com/cre8/eudi-pcaf/pull/89) is merged:

```bash
EUDIPLO_PORT=3228 docker compose --env-file adapters/issuer-eudiplo/reference.env -p eudi-pcaf-fix -f adapters/eudiplo/docker-compose.yml up -d --wait
EUDIPLO_PORT=3228 pnpm eudi-pcaf issuer run --adapter eudiplo --ics adapters/issuer-eudiplo/ics.yaml --only PP_WS_SM_ClientAttestation_020_UF
EUDIPLO_PORT=3228 pnpm eudi-pcaf issuer run --adapter eudiplo --ics adapters/issuer-eudiplo/ics.yaml --only PP_WS_SM_KeyAttestation_017_UF
```

`reference.env` names the image above. Steps 6 to 8 of each test case get the verdict `FAIL` with the reason `the Provider issued 1 credential(s)`. The requests, with the attestation and its `x5c`, and the answers are in `report.json` under the step's `exchanges` and in `artifacts/<test case>/<variant>/step-<n>/issuance.json`.
