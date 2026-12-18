# Prepared upstream issues for EUDIPLO

Issue texts for the known findings in [`../known-findings.yaml`](../known-findings.yaml) that are not reported upstream
yet. Each file is one issue for `EUDIPLO/eudiplo`: the first heading is the title, the rest is the body. The confirmed
findings were filed on 2026-11-21 and the table links their issues; the others are opened by hand once the maintainer agrees, the issue reference then goes into the `reference` of the
entries and the file is removed.

All findings were reviewed against the primary specifications and EUDIPLO's source on 2026-11-20 (spec review of the
EUDIPLO findings). Each text names the specification version it quotes and says whether the requirement is one of the
base specification (`basis: confirmed` in the findings list) or of the EUDI profile only (`basis: profile`). Findings
whose test was wrong were removed with their texts; findings without a specification MUST are no longer FAILs, and the
texts kept for them are in [`suggestions/`](suggestions), clearly labelled as hardening suggestions or questions.

Checked against `ghcr.io/eudiplo/eudiplo:main` (`sha256:1a1f53b77b69cfeaf573f6950de6a70947b909181654a6de252f8207e1b138a7`,
version `9.1.0-main.ae0792a`, revision `ae0792a98991c28607879c2291d26b26b9ee9817`). Source links point to that
revision. The evidence is shortened; the certificates and credentials are test data of the suite's test PKI.

All findings are fixed on `ghcr.io/eudiplo/eudiplo:main` and removed from the findings list, which is empty since the
re-run of 2026-11-24 (`10.1.0-main.1c527a3`: 541 PASS, 23 NOT APPLICABLE, no FAIL):

| Issue | Basis | Test cases | Fixed by | Removed |
| --- | --- | --- | --- | --- |
| [EUDIPLO/eudiplo#1615](https://github.com/EUDIPLO/eudiplo/issues/1615) | confirmed | `RP_WS_SM_IssuerIntegrity_013_UF`, `_025_UF` | EUDIPLO main `7586139` | 2026-11-22 |
| [EUDIPLO/eudiplo#1616](https://github.com/EUDIPLO/eudiplo/issues/1616) | confirmed | `RP_WS_SM_IssuerIntegrity_034a_UF`, `_034b_UF`, `_037a_UF`, `_037b_UF` | EUDIPLO main `7586139` | 2026-11-22 |
| [EUDIPLO/eudiplo#1617](https://github.com/EUDIPLO/eudiplo/issues/1617) | confirmed | `RP_WS_DM_IdentifyingData_001b` | EUDIPLO main `7586139` | 2026-11-22 |
| [EUDIPLO/eudiplo#1649](https://github.com/EUDIPLO/eudiplo/issues/1649) | confirmed (RFC 9052 section 3) | `RP_WS_SH_Encoding_003_UF` step 5 (`mdoc.issuer-auth-duplicate-label`, found 2026-11-22) | [EUDIPLO/eudiplo#1660](https://github.com/EUDIPLO/eudiplo/pull/1660): an mDOC whose CBOR repeats a map key is refused | 2026-11-24 |
| no issue needed | profile (Token Status List section 8.3, draft-19 and later; HAIP 1.0 pins draft-14), low severity | `RP_WS_SM_Validity_005b_UF` (an expired mdoc's status list was fetched before the validity check, in `@owf/mdoc`) | [openwallet-foundation-labs/identity-common-ts#478](https://github.com/openwallet-foundation-labs/identity-common-ts/pull/478), released in `@owf/mdoc` 0.11.0, which EUDIPLO takes since [EUDIPLO/eudiplo#1663](https://github.com/EUDIPLO/eudiplo/pull/1663) | 2026-11-24 |

Drafted, not reported yet (no entry in `known-findings.yaml` until the issue exists):

| Text | Basis | Test cases |
| --- | --- | --- |
| [status-list-token-invalid-ttl-used.md](status-list-token-invalid-ttl-used.md) | confirmed, minor (Token Status List draft-20 sections 5.1 and 8.3 step 4; no security relevance). Observed against `ghcr.io/eudiplo/eudiplo:main` (`387d4bd`) on 2026-12-18: a Status List Token in JWT format whose `ttl` is a JSON string or a negative number is used, while one whose `exp` or `iat` is a string is refused | `RP_PP_SM_Revocation_036a_UF` steps 3 and 4 (and its `RP_AP` forms in `Q`, `PB`, `E`) |
| [vp-token-entry-string-accepted.md](vp-token-entry-string-accepted.md) | confirmed, strictness only (OpenID4VP 1.0 sections 8.1 and 8.6; no security relevance, the presentation is verified in full). Observed against `ghcr.io/eudiplo/eudiplo:main` (`387d4bd`) on 2026-12-18: a `vp_token` entry that is the presentation string instead of an array is accepted, a deliberate tolerance taken from `@openid4vc/openid4vp` 0.11.0, for SD-JWT VC and mdoc alike (the shape is parsed before the format matters) | `RP_WS_SH_Encoding_010a_UF` step 1, `RP_WS_SH_Encoding_010b_UF` step 1 (both flows) |
| [mdoc-device-response-not-base64url-accepted.md](mdoc-device-response-not-base64url-accepted.md) | confirmed, strictness only (RFC 4648 section 3.3 through OpenID4VP 1.0 section 2 and Appendix B.2.5; no security relevance, the DeviceResponse is verified in full). Observed against `ghcr.io/eudiplo/eudiplo:main` (`387d4bd`) on 2026-12-18: an mdoc `vp_token` entry with `*!` in the middle of the base64url text is accepted, because `Buffer.from(vp, "base64url")` skips characters outside the alphabet | `RP_WS_SH_Encoding_011_UF` step 1 (both flows) |
| [sd-jwt-claim-name-with-dot-refused.md](sd-jwt-claim-name-with-dot-refused.md) | confirmed, a false rejection (OpenID4VP 1.0 sections 6.3, 7.1.1 and 8.6; no security relevance). Observed against `ghcr.io/eudiplo/eudiplo:main` (`387d4bd`) on 2026-12-18: a presentation that discloses the one requested claim is refused with "Missing required claim keys" when the name of the claim contains a `.`, because the required keys are joined with `.` and `@sd-jwt/core` 0.25.1 escapes the `.` of a key | `RP_WS_DM_IdentifyingData_010a` step 1 (both flows) |
| [status-list-cwt-duplicate-header-label-used.md](status-list-cwt-duplicate-header-label-used.md) | confirmed (RFC 9052 section 3, the requirement of EUDIPLO/eudiplo#1649; no security relevance in the tested form, both entries hold the same value). Observed against `ghcr.io/eudiplo/eudiplo:main` (`387d4bd`) on 2026-12-18: a Status List Token in CWT format whose protected header carries the label 1 (`alg`) twice is used; the repeated-key check of EUDIPLO/eudiplo#1660 covers the DeviceResponse only | `RP_PP_SM_Revocation_023b_UF` (and its `RP_AP` forms in `Q`, `PB`, `E`; both flows) |

Suggestions and questions (not conformance findings, no FAIL in the suite):

| File | Test cases (informational or `POLICY`) |
| --- | --- |
| [suggestions/trust-list-invalid-seal-discards-last-valid.md](suggestions/trust-list-invalid-seal-discards-last-valid.md) | `RP_Inf_SM_TrustMechanisms_002_UF`, `_003_UF` (`POLICY` RP.T.4) |
| [suggestions/lote-type-not-checked.md](suggestions/lote-type-not-checked.md) | `RP_Inf_SM_TrustMechanisms_006_UF` (INFO) |
| [suggestions/claims-path-null-not-configurable.md](suggestions/claims-path-null-not-configurable.md) | `RP_WS_DM_IdentifyingData_015a`, `_017a_UF` (NOT APPLICABLE, ICS RP.P.22 No) |

Removed after the review: the DC API `response_uri` text (`RP_WS_MS_ProtocolMessages_005`; OpenID4VP 1.0 Appendix A.2
allows additional parameters), and the document signer EKU part of the certificate path text
(`RP_WS_SM_IssuerIntegrity_027_UF`, now INFO: ETSI TS 119 412-6 clause 4 does not require the EKU, and the ISO/IEC
18013-5 profile could not be verified).

To reproduce any of them from a checkout of this repository:

```bash
pnpm install
```

```bash
EUDIPLO_IMAGE=ghcr.io/eudiplo/eudiplo:main docker compose -f adapters/eudiplo/docker-compose.yml up -d --wait
```

```bash
pnpm eudi-pcaf run --adapter eudiplo --only '<test case ID>'
```

The run writes `reports/<run>/report.json` and, per test case, flow and step, the request object, the credential, the
presentation and EUDIPLO's session (`rp-result.json`) under `reports/<run>/artifacts/`.
