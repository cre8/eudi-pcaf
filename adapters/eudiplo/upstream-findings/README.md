# Prepared upstream issues for EUDIPLO

Issue texts for the known findings in [`../known-findings.yaml`](../known-findings.yaml) that are not reported upstream
yet. Each file is one issue for `EUDIPLO/eudiplo`: the first heading is the title, the rest is the body. The confirmed
findings were filed on 2026-11-21 and the table links their issues; the others are opened by hand once the maintainer agrees, the issue reference then goes into the `reference` of the
entries and the file is removed. The five findings of the run of 2026-12-18 were filed that day as EUDIPLO/eudiplo#1952
to #1956; their texts are removed. All five were fixed on EUDIPLO's main the same day, and the second table links the
issues and their fixes.

All findings were reviewed against the primary specifications and EUDIPLO's source on 2026-11-20 (spec review of the
EUDIPLO findings). Each text names the specification version it quotes and says whether the requirement is one of the
base specification (`basis: confirmed` in the findings list) or of the EUDI profile only (`basis: profile`). Findings
whose test was wrong were removed with their texts; findings without a specification MUST are no longer FAILs, and the
texts kept for them are in [`suggestions/`](suggestions), clearly labelled as hardening suggestions or questions.

Checked against `ghcr.io/eudiplo/eudiplo:main` (`sha256:1a1f53b77b69cfeaf573f6950de6a70947b909181654a6de252f8207e1b138a7`,
version `9.1.0-main.ae0792a`, revision `ae0792a98991c28607879c2291d26b26b9ee9817`). Source links point to that
revision. The evidence is shortened; the certificates and credentials are test data of the suite's test PKI.

The findings of the spec review are fixed on `ghcr.io/eudiplo/eudiplo:main` and removed from the findings list, which
was empty from the re-run of 2026-11-24 (`10.1.0-main.1c527a3`: 541 PASS, 23 NOT APPLICABLE, no FAIL) to 2026-12-18,
and is empty again since the re-run of 2026-12-18 (below):

| Issue | Basis | Test cases | Fixed by | Removed |
| --- | --- | --- | --- | --- |
| [EUDIPLO/eudiplo#1615](https://github.com/EUDIPLO/eudiplo/issues/1615) | confirmed | `RP_WS_SM_IssuerIntegrity_013_UF`, `_025_UF` | EUDIPLO main `7586139` | 2026-11-22 |
| [EUDIPLO/eudiplo#1616](https://github.com/EUDIPLO/eudiplo/issues/1616) | confirmed | `RP_WS_SM_IssuerIntegrity_034a_UF`, `_034b_UF`, `_037a_UF`, `_037b_UF` | EUDIPLO main `7586139` | 2026-11-22 |
| [EUDIPLO/eudiplo#1617](https://github.com/EUDIPLO/eudiplo/issues/1617) | confirmed | `RP_WS_DM_IdentifyingData_001b` | EUDIPLO main `7586139` | 2026-11-22 |
| [EUDIPLO/eudiplo#1649](https://github.com/EUDIPLO/eudiplo/issues/1649) | confirmed (RFC 9052 section 3) | `RP_WS_SH_Encoding_003_UF` step 5 (`mdoc.issuer-auth-duplicate-label`, found 2026-11-22) | [EUDIPLO/eudiplo#1660](https://github.com/EUDIPLO/eudiplo/pull/1660): an mDOC whose CBOR repeats a map key is refused | 2026-11-24 |
| no issue needed | profile (Token Status List section 8.3, draft-19 and later; HAIP 1.0 pins draft-14), low severity | `RP_WS_SM_Validity_005b_UF` (an expired mdoc's status list was fetched before the validity check, in `@owf/mdoc`) | [openwallet-foundation-labs/identity-common-ts#478](https://github.com/openwallet-foundation-labs/identity-common-ts/pull/478), released in `@owf/mdoc` 0.11.0, which EUDIPLO takes since [EUDIPLO/eudiplo#1663](https://github.com/EUDIPLO/eudiplo/pull/1663) | 2026-11-24 |

Found by the run of 2026-12-18 against `ghcr.io/eudiplo/eudiplo:main` (`11.2.0-main.387d4bd`, revision
`387d4bdf20a0646c3d3dc4f9d2c10c2e927f3e11`) with the test cases of the coverage audit of that day, and filed on
2026-12-18; every one showed in both flows. All five are fixed and removed from the findings list: the re-run of
2026-12-18 against `ghcr.io/eudiplo/eudiplo:main` (`11.2.0-main.aee9340`, revision
`aee934071cce537249de9ac03853f8606eb1b549`, `sha256:cf1fd4262d2fcd032d2e7b864e05bdcb7bf937ed22637bca53ac6b58ee6f5f4c`)
passed every test case below in both flows (1751 PASS, 89 NOT APPLICABLE, no FAIL):

| Issue | Basis | Test cases | Fixed by | Removed |
| --- | --- | --- | --- | --- |
| [EUDIPLO/eudiplo#1952](https://github.com/EUDIPLO/eudiplo/issues/1952) | confirmed, minor (Token Status List draft-20 sections 5.1 and 8.3 step 4; no security relevance). A Status List Token in JWT format whose `ttl` is a JSON string or a negative number was used, while one whose `exp` or `iat` is a string was refused | `RP_PP_SM_Revocation_036a_UF` steps 3 and 4, `RP_AP_SM_Revocation_036aQ_UF`, `_036aPB_UF`, `_036aE_UF` | [EUDIPLO/eudiplo#1957](https://github.com/EUDIPLO/eudiplo/pull/1957) (`c16c661`); [#1966](https://github.com/EUDIPLO/eudiplo/pull/1966) does the same for identifier lists | 2026-12-18 |
| [EUDIPLO/eudiplo#1953](https://github.com/EUDIPLO/eudiplo/issues/1953) | confirmed (RFC 9052 section 3, the requirement of EUDIPLO/eudiplo#1649; no security relevance in the tested form, both entries hold the same value). A Status List Token in CWT format whose protected header carries the label 1 (`alg`) twice was used; the repeated-key check of EUDIPLO/eudiplo#1660 covered the DeviceResponse only | `RP_PP_SM_Revocation_023b_UF`, `RP_AP_SM_Revocation_023bQ_UF`, `_023bPB_UF`, `_023bE_UF` | [EUDIPLO/eudiplo#1963](https://github.com/EUDIPLO/eudiplo/pull/1963) (`f694ff9`): status and identifier list CWTs whose CBOR repeats a map key are refused | 2026-12-18 |
| [EUDIPLO/eudiplo#1954](https://github.com/EUDIPLO/eudiplo/issues/1954) | confirmed, strictness only (OpenID4VP 1.0 sections 8.1 and 8.6; no security relevance, the presentation is verified in full). A `vp_token` entry that is the presentation string instead of an array was accepted, a deliberate tolerance taken from `@openid4vc/openid4vp` 0.11.0 | `RP_WS_SH_Encoding_010a_UF` step 1, `RP_WS_SH_Encoding_010b_UF` step 1 | [EUDIPLO/eudiplo#1960](https://github.com/EUDIPLO/eudiplo/pull/1960) (`69983b7`) | 2026-12-18 |
| [EUDIPLO/eudiplo#1955](https://github.com/EUDIPLO/eudiplo/issues/1955) | confirmed, strictness only (RFC 4648 section 3.3 through OpenID4VP 1.0 section 2 and Appendix B.2.5; no security relevance, the DeviceResponse is verified in full). An mdoc `vp_token` entry with `*!` in the middle of the base64url text was accepted, because `Buffer.from(vp, "base64url")` skips characters outside the alphabet | `RP_WS_SH_Encoding_011_UF` step 1 | [EUDIPLO/eudiplo#1961](https://github.com/EUDIPLO/eudiplo/pull/1961) (`faf4bd0`) | 2026-12-18 |
| [EUDIPLO/eudiplo#1956](https://github.com/EUDIPLO/eudiplo/issues/1956) | confirmed, a false rejection (OpenID4VP 1.0 sections 6.3, 7.1.1 and 8.6; no security relevance). A presentation that discloses the one requested claim was refused with "Missing required claim keys" when the name of the claim contains a `.` | `RP_WS_DM_IdentifyingData_010a` step 1 | [EUDIPLO/eudiplo#1964](https://github.com/EUDIPLO/eudiplo/pull/1964) (`cb72fe3`): claim names with `.` or `~` are matched | 2026-12-18 |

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
