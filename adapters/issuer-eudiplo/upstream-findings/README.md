# Prepared upstream issues for EUDIPLO as PID Provider

Issue texts for the known findings in [`../known-findings.yaml`](../known-findings.yaml). Each file is one issue for
`EUDIPLO/eudiplo`: the first heading is the title, the rest is the body. The findings of the spec review were filed on
2026-11-21 and 2026-11-22, and all were fixed on EUDIPLO's main by 2026-11-22: the table links the issues, and the texts
are removed. A new finding gets its text here first and is filed once the maintainer agrees; the text of an open issue
stays, as it was filed, and names the issue in its first line. The findings of the run of 2026-12-18 were filed that day
as EUDIPLO/eudiplo#1948 to #1951, and EUDIPLO closed all four the same day. Three are fixed on EUDIPLO's main, as is
EUDIPLO/eudiplo#1847: their texts are removed. EUDIPLO/eudiplo#1950 was closed by a change of EUDIPLO's documentation
only; it was resolved on 2026-12-19 by following the latest draft of Attestation-Based Client Authentication (see its
row), and its text is removed too.

All findings were reviewed against the primary specifications and EUDIPLO's source at `ae0792a` on 2026-11-20 (spec
review of the EUDIPLO findings). Each text names the specification version it quotes and says whether the requirement
is one of the base specification (`basis: confirmed` in the findings list) or of the EUDI profile only (`basis:
profile`: ARF, TS3, PID Rulebook), in which case EUDIPLO conforms to the base specification. Findings whose test was
wrong were removed with their texts; findings without a specification MUST are no longer FAILs, and the texts kept for
them are in [`suggestions/`](suggestions), labelled as hardening suggestions or questions.

The findings of the spec review were found against `ghcr.io/eudiplo/eudiplo@sha256:1a1f53b77b69cfeaf573f6950de6a70947b909181654a6de252f8207e1b138a7`
(`9.1.0-main.ae0792a`, the reference image until 2026-11-23), and their source links point to revision
`ae0792a98991c28607879c2291d26b26b9ee9817`. On 2026-11-23 the reference image moved to
`ghcr.io/eudiplo/eudiplo@sha256:ab07b8101f19debaa1382a75202101cdd82d1698947c04efd4e8d9ccb862ee02`
(`10.0.0-main.7586139`): the full issuer suite against it passed every test case of EUDIPLO/eudiplo#1618 to #1626
below, and their entries were removed from the findings list. The `E` variant of `AP_WS_SM_ClientAttestation_016_UF`
still failed (see the last column); it went with the test case, which is PID only since 2026-11-23. The issues from
EUDIPLO/eudiplo#1847 on were found against `7586139` or EUDIPLO's main, and had their entries in the findings list
while the reference image failed them.

On 2026-12-19 the reference image moved to
`ghcr.io/eudiplo/eudiplo@sha256:cf1fd4262d2fcd032d2e7b864e05bdcb7bf937ed22637bca53ac6b58ee6f5f4c`
(`11.2.0-main.aee9340`, revision `aee934071cce537249de9ac03853f8606eb1b549`, [`../reference.env`](../reference.env)),
which has the fixes of EUDIPLO/eudiplo#1650, #1759, #1847, #1948, #1949 and #1951. The full issuer suite against it
(1261 PASS, 49 NOT APPLICABLE, 8 FAIL) passed the test cases of these issues in every variant, and their entries are
removed. The 8 FAILs are the new step 6 of `PP_WS_SM_ClientAttestation_024_UF` (a WIA without `iat`, REQUIRED since
draft 12 of Attestation-Based Client Authentication) and its `AP_*` form in both grants. They were reported the same day
as EUDIPLO/eudiplo#1973 ([`wallet-attestation-without-iat-accepted.md`](wallet-attestation-without-iat-accepted.md)),
whose entries are now the only ones in the findings list ([`../README.md`](../README.md), "Reference image"). The table names, for each issue, the fix
and since when it is in the reference image.

| Issue | Basis | Test cases | Fixed by (EUDIPLO main) |
| --- | --- | --- | --- |
| [EUDIPLO/eudiplo#1618](https://github.com/EUDIPLO/eudiplo/issues/1618) | confirmed (OpenID4VCI 1.0 §9.3) | `PP_WS_IA_Deferred_002_UF` | [#1630](https://github.com/EUDIPLO/eudiplo/pull/1630) |
| [EUDIPLO/eudiplo#1619](https://github.com/EUDIPLO/eudiplo/issues/1619) | confirmed, minor (OpenID4VCI 1.0 §8.3.1.2) | `PP_WS_SM_ProofOfPossession_002_UF` | [#1631](https://github.com/EUDIPLO/eudiplo/pull/1631) |
| [EUDIPLO/eudiplo#1620](https://github.com/EUDIPLO/eudiplo/issues/1620) | profile (TS3 ≥ 1.5) | `PP_WS_SM_ClientAttestation_012_UF`, `_013_UF`, `PP_WS_SM_KeyAttestation_008_UF`, `_009_UF`, `PP_WS_SM_Revocation_007`, `PP_WS_IA_Reissuance_005_UF`, `PP_WS_SH_Encoding_004_UF` (and `_005_UF`, which it keeps from showing anything) | [#1632](https://github.com/EUDIPLO/eudiplo/pull/1632) |
| [EUDIPLO/eudiplo#1621](https://github.com/EUDIPLO/eudiplo/issues/1621) | profile (TS3 1.5 §2.4.3, WURevocation_18) | `PP_WS_SM_Revocation_006` | [#1633](https://github.com/EUDIPLO/eudiplo/pull/1633) |
| [EUDIPLO/eudiplo#1622](https://github.com/EUDIPLO/eudiplo/issues/1622) | profile (TS3 1.5 §2.4.3, ISSU_12c) | `PP_WS_SM_ClientAttestation_016_UF` | [#1634](https://github.com/EUDIPLO/eudiplo/pull/1634), for configurations with `revokeWithWalletUnit` only, so the `E` variant of `AP_WS_SM_ClientAttestation_016_UF` (no chaining, ICS-07 No) failed; the test case is PID only since 2026-11-23 (TS3 1.5 §2.4.3 bounds the PID; ISSU_12d is tested by `AP_WS_SM_Revocation_101`) |
| [EUDIPLO/eudiplo#1623](https://github.com/EUDIPLO/eudiplo/issues/1623) | profile (PID Rulebook v1.7 §3.1.2, PID_09) | `PP_WS_DM_PidMdoc_002` | [#1635](https://github.com/EUDIPLO/eudiplo/pull/1635) |
| [EUDIPLO/eudiplo#1624](https://github.com/EUDIPLO/eudiplo/issues/1624) | profile (PID_21) | `PP_WS_SM_IssuerIntegrity_005` | [#1636](https://github.com/EUDIPLO/eudiplo/pull/1636) |
| [EUDIPLO/eudiplo#1625](https://github.com/EUDIPLO/eudiplo/issues/1625) | profile (ARF WUA_10a; issue 27, not part of the review) | `AP_WS_MS_Metadata_008`, `_100`, `_101`, `AP_WS_SM_KeyAttestation_102`, `_103` | [#1637](https://github.com/EUDIPLO/eudiplo/pull/1637) |
| [EUDIPLO/eudiplo#1626](https://github.com/EUDIPLO/eudiplo/issues/1626) | profile (ARF EDP_11; issue 27, not part of the review) | `AP_WS_SM_Revocation_102` | [#1642](https://github.com/EUDIPLO/eudiplo/pull/1642) |
| [EUDIPLO/eudiplo#1650](https://github.com/EUDIPLO/eudiplo/issues/1650) | confirmed (OpenID4VCI 1.0 Appendix C.2), regression on `main` since `641b548` (#1636); worked around in the adapter (`mdocField` in `src/subjects.ts`) until 2026-12-19, so no test case showed it | every `MD` variant on `main` before the workaround (`unknown_credential_configuration`) | [#1664](https://github.com/EUDIPLO/eudiplo/pull/1664) (`cdfd658`), on `main` since 2026-11-25; issue closed 2026-12-07. In the reference image since 2026-12-19 (`aee9340`); the adapter's workaround is removed since then, and every `MD` variant passes without it |
| [EUDIPLO/eudiplo#1759](https://github.com/EUDIPLO/eudiplo/pull/1759) | confirmed (OpenID4VCI 1.0 §9.2). The reference image `7586139` answered a pending deferred transaction with the pre-1.0 HTTP 400 `issuance_pending` instead of HTTP 202; the change was on EUDIPLO's main already | `PP_WS_IA_Deferred_001` (and its `AP_*` form) | [#1759](https://github.com/EUDIPLO/eudiplo/pull/1759) (`46f6729`); in the reference image since 2026-12-19 |
| [EUDIPLO/eudiplo#1847](https://github.com/EUDIPLO/eudiplo/issues/1847) | confirmed (RFC 9396 §5, OpenID4VCI 1.0 §5.1.1), regression on `main` since `5e3d99d` (#1783). The reference image of the time (`7586139`) issued the access token too and refused only the credential request, which the suite counted as the rejection until the audit corrections of 2026-12-17 (issuer catalogue section 8.4); it failed the step since | `PP_WS_IA_AuthorizationCode_006_UF` step 1 (and its `AP_*` form) | [#1850](https://github.com/EUDIPLO/eudiplo/pull/1850) (`19dc34d`, PAR refuses it with `invalid_authorization_details`), with [#1851](https://github.com/EUDIPLO/eudiplo/pull/1851) and [#1853](https://github.com/EUDIPLO/eudiplo/pull/1853); in the reference image since 2026-12-19 |
| [EUDIPLO/eudiplo#1948](https://github.com/EUDIPLO/eudiplo/issues/1948) | confirmed (RFC 7515 §4.1.6, RFC 5280 §4.2.1.9, §6.1.4 (k), (l), (n); TS3 §2.2.1.2, §2.2.2.2). Observed against the reference image of the time (`10.0.0-main.7586139`) on 2026-12-18: a wallet attestation or a key attestation whose signing certificate stands under an intermediate certificate with `cA` false, without `keyCertSign`, or below a `pathLenConstraint` of 0 is accepted and the credential issued. `assertCertificatePathConstraints` exists and is called for the verifier's credential paths only | `PP_WS_SM_ClientAttestation_020_UF` steps 6 to 8, `PP_WS_SM_KeyAttestation_017_UF` steps 6 to 8 (and their `AP_*` forms in `Q`, `PB`, `E`) | [#1962](https://github.com/EUDIPLO/eudiplo/pull/1962) (`3b832ce`); in the reference image since 2026-12-19 |
| [EUDIPLO/eudiplo#1949](https://github.com/EUDIPLO/eudiplo/issues/1949) | profile (TS3 1.5 §2.3.2, §2.4.1, §2.4.3; ARF ISSU_21, WUA_25). Observed against the reference image of the time (`10.0.0-main.7586139`) on 2026-12-18: in `strict` mode a wallet attestation without `client_status`, or a key attestation without `key_storage_status`, gets the PID. OpenID4VCI 1.0 Appendix D.1 and E leave the status optional | `PP_WS_SM_ClientAttestation_027_UF` step 1, `PP_WS_SM_KeyAttestation_020_UF` step 1 (and their `AP_*` forms in `Q`, `PB`, `E`, which declare ICS-18 `reject`) | [#1965](https://github.com/EUDIPLO/eudiplo/pull/1965) (`596d3c2`); in the reference image since 2026-12-19 |
| [EUDIPLO/eudiplo#1950](https://github.com/EUDIPLO/eudiplo/issues/1950) | confirmed against Attestation-Based Client Auth draft 07 (§5.2, §9 items 3 and 13), no requirement of the latest draft. Observed against the reference image of the time (`10.0.0-main.7586139`) on 2026-12-18: a PoP without `iss` is accepted; the check is left to `@openid4vc/oauth2` 0.10.0, where the claim is optional | `PP_WS_SM_ClientAttestation_025_UF` step 4 (and its `AP_*` form) | resolved by following the latest draft: closed by [#1959](https://github.com/EUDIPLO/eudiplo/pull/1959) (`a4714f4`), a documentation change that names draft 08; main (`aee9340`, the reference image since 2026-12-19) still accepts the PoP. Since 2026-12-19 the suite follows draft-ietf-oauth-attestation-based-client-auth-12 (issuer catalogue section 8.12), which defines no `iss` of the PoP (section 5.1) and compares the `client_id` with the `sub` of the Client Attestation JWT only (section 7.1, item 7): step 4 is `INFO`, the entry in the findings list and the issue text are removed |
| [EUDIPLO/eudiplo#1951](https://github.com/EUDIPLO/eudiplo/issues/1951) | confirmed, minor (OpenID4VCI 1.0 §8.3.1.2). Observed against the reference image of the time (`10.0.0-main.7586139`) on 2026-12-18: a credential request with truncated JSON is refused with HTTP 400 and the framework body `"error":"Bad Request"` instead of `invalid_credential_request` | `PP_WS_SH_Encoding_001_UF` step 1, `PP_WS_SH_Encoding_006_UF` step 3 (and their `AP_*` forms) | [#1958](https://github.com/EUDIPLO/eudiplo/pull/1958) (`e618e52`); in the reference image since 2026-12-19 |
| [EUDIPLO/eudiplo#1973](https://github.com/EUDIPLO/eudiplo/issues/1973) | confirmed against Attestation-Based Client Auth draft 12 (§4, §7.1 item 2); draft 08, which EUDIPLO documents, has `iat` OPTIONAL. Observed against the reference image (`11.2.0-main.aee9340`) on 2026-12-19: a wallet attestation without `iat` gets an access token and the credential; the check is left to `@openid4vc/oauth2` 0.11.0, where the claim is optional | `PP_WS_SM_ClientAttestation_024_UF` step 6 (and its `AP_*` form in `Q`, `PB`, `E`), in both grants | open |

The `AP_*` variants of the `PP_*` test cases above (issue 27) share their text and basis.

Suggestions and questions (not conformance findings, no FAIL in the suite):

| File | Test cases (informational or `POLICY`) |
| --- | --- |
| [suggestions/client-attestation-pop-jti-replay.md](suggestions/client-attestation-pop-jti-replay.md) | `PP_WS_SM_ClientAttestation_009_UF` step 4 (INFO) |
| [suggestions/dpop-unsecured-proof-error-code.md](suggestions/dpop-unsecured-proof-error-code.md) (not sent; found against `10.0.0-main.7586139` on 2026-12-18) | `PP_WS_SM_TokenBinding_014_UF` step 2, `PP_WS_IA_Reissuance_010_UF` step 3 (`invalid_dpop_proof` or `invalid_request`) |
| [suggestions/sd-jwt-salt-length.md](suggestions/sd-jwt-salt-length.md) | `PP_WS_SM_IssuerIntegrity_006` (SD; salt length recorded) |
| [suggestions/wallet-attestation-rs256-accepted.md](suggestions/wallet-attestation-rs256-accepted.md) (not sent; found against `10.0.0-main.7586139` on 2026-12-18) | `PP_WS_SM_ClientAttestation_021_UF` step 2 (INFO) |
| [suggestions/key-attestation-rs256-accepted.md](suggestions/key-attestation-rs256-accepted.md) (not sent; found against `10.0.0-main.7586139` on 2026-12-18) | `PP_WS_SM_KeyAttestation_018_UF` step 3 (INFO) |
| [suggestions/trust-list-last-known-good.md](suggestions/trust-list-last-known-good.md) | `PP_Inf_SM_TrustMechanisms_004_UF` (`POLICY` ICS-15.invalid_version) |

Removed after the review, because the test was wrong: the WIA/KA service anchor text (`PP_WS_SM_ClientAttestation_006_UF`,
`PP_WS_SM_KeyAttestation_004_UF`), the KA nonce text (`PP_WS_SM_KeyAttestation_007_UF`) and the status list cache
header text (`PP_RP_IA_Supportive_002`). The other findings the review classed as wrong tests or without a MUST
(`PP_WS_IA_AuthorizationCode_006_UF`, `_Reissuance_002_UF`, `_004_UF`, `_Notification_001`, `_002_UF`, `_Batch_003_UF`,
`PP_WS_SH_Encoding_002_UF`, `_003_UF`, `PP_WS_SM_ProofOfPossession_007_UF`) had no text here.

To reproduce one of them:

```bash
EUDIPLO_PORT=3228 docker compose --env-file adapters/issuer-eudiplo/reference.env -p eudi-pcaf-fix -f adapters/eudiplo/docker-compose.yml up -d --wait
```

```bash
EUDIPLO_PORT=3228 pnpm eudi-pcaf issuer run --adapter eudiplo --only '<test case ID>'
```
