# EUDIPLO issuer adapter

`IssuerAdapter` for EUDIPLO as the reference PID Provider of the issuer suite (issuer harness design sections 5.4 and
5.5, decision 2). Its ICS is [`ics.yaml`](ics.yaml), its known findings [`known-findings.yaml`](known-findings.yaml).

## Reference image

The suite is validated against a digest of EUDIPLO's main image, pinned in [`reference.env`](reference.env) (read by
`docker compose --env-file` and by `REFERENCE_EUDIPLO` in [`src/reference.ts`](src/reference.ts); change it there only):

`EUDIPLO_IMAGE` (the digest), `EUDIPLO_EXPECT_VERSION` (what `GET /api/version` reports: `11.2.0-main.aee9340`
since 2026-12-19, `10.0.0-main.7586139` from 2026-11-23, `9.1.0-main.ae0792a` before) and `EUDIPLO_REVISION` (the
source revision, which the CI job `eudiplo` compares with the image's `org.opencontainers.image.revision` label).

The pin moved to `aee9340` (`sha256:cf1fd4262d2fcd032d2e7b864e05bdcb7bf937ed22637bca53ac6b58ee6f5f4c`, built
2026-12-18) on 2026-12-19, by decision of the maintainer: it has the fixes of every issuer finding reported upstream
(EUDIPLO/eudiplo#1759, #1847, #1948, #1949, #1951) and of EUDIPLO/eudiplo#1650, so
[`known-findings.yaml`](known-findings.yaml) lists only EUDIPLO/eudiplo#1973 (below) and the adapter's workaround for #1650 is gone. Every source
value of [`ics.yaml`](ics.yaml) and every configuration call of the adapter was checked against EUDIPLO's source at
`aee9340`, after the breaking changes of 11.0 (secrets, KMS providers, the configuration envelope, roles, the credential
lifetime per offer); none of the ICS values changed, and the adapter already gave the tenants `keys:manage` (#1700).
The reference run of 2026-12-19 against it gave 1261 PASS, 49 NOT APPLICABLE and 8 FAIL. The 8 FAILs are
`PP_WS_SM_ClientAttestation_024_UF` step 6 and its `AP_*` form in `Q`, `PB` and `E`, in both grants: a WIA without
`iat`, which draft 12 of Attestation-Based Client Authentication makes REQUIRED (section 4), gets a token and the
credential (see "Attestation-Based Client Authentication draft-12" below). They are reported as
[EUDIPLO/eudiplo#1973](https://github.com/EUDIPLO/eudiplo/issues/1973) (2026-12-19) and are the known findings in
[`known-findings.yaml`](known-findings.yaml), so the reference run reports them as known findings. The steps that wait longer than the default (`PP_WS_IA_AuthorizationCode_004_UF` step 3,
`_008_UF` step 2, `PP_WS_SM_ProofOfPossession_015_UF`, each with its `AP_*` form) passed with `--max-wait PT3M` and
`ISSUER_MAX_WAIT_SECONDS=700` (28 PASS with their positive controls), and the integration test passed (15 tests).

It stays a digest of the main image until a release of EUDIPLO has the features below (decision of 2026-11-20). The
release 9.1.0 lacks too much of what the catalogue tests:

> **Why not 9.1.0.** EUDIPLO 9.1.0 (2026-10-10) cannot create a CSR for its keys (`GET /api/key-chain/{id}/csr` answers
> `404 Cannot GET`), so the Test Registrar had to generate them. It accepts a wallet attestation whose status list cannot
> be fetched and has no setting to reject it (`walletAttestationStatusCheckMode` came with EUDIPLO/eudiplo#1340). It
> checks no key attestation status at all and cannot revoke a PID with its wallet unit (`revokeWithWalletUnit` came with
> EUDIPLO/eudiplo#1468). It keeps using a trust list after its `NextUpdate` (EUDIPLO/eudiplo#1441). Against 9.1.0, a
> PID Provider would fail `ClientAttestation_013_UF`, `KeyAttestation_008_UF` and `_009_UF`, and could not run
> `SM_Revocation_006`, `_007` or `PP_TB_007` at all. The adapter still configures 9.1.0 (it leaves out what the instance
> does not know), so it can be run against later releases to decide when one can replace the digest.

## What the adapter configures

One tenant per namespace, as the RP adapter does (`adapters/eudiplo`):

| Hook | EUDIPLO calls |
| --- | --- |
| `enrol(namespace)` | Creates the tenant and four standalone key chains (`attestation` for SD-JWT VC, `attestation` for the mdoc document signer, `statusList`, `access`) and returns their CSRs (`GET /api/key-chain/{id}/csr`) with the profile of each credential signing key (`credentialSigningProfiles`). On an instance without the CSR route (9.1.0) it returns `undefined` and the Test Registrar generates the keys. |
| `setUp(env, namespace)` | Tenant with the roles `issuance:manage` and `issuance:offer` (one left from an earlier run is replaced). Key chains: the Registrar's certificates for the CSR key chains (`PUT /api/key-chain/{id}` `activeCertificate`), or else the Registrar's keys imported with their chains (`POST /api/key-chain/import`): credential signer under `PP-T`, status list signer under the revocation anchor of `PP-T`, access certificate from `AC-A`. Status list settings (`PUT /api/status-list-config`): 2 bits, 10 000 entries, `ttl` 60 s, `immediateUpdate`. The PID configuration `pid-sd-jwt-vc` (`dc+sd-jwt`, `vct` `urn:eudi:pid:1`, `keyBinding`, `statusManagement`, `keyAttestationsRequired` with the ICS levels, `revokeWithWalletUnit`, 30 days, and on every configuration the ARF Annex II reuse policy `credentialReusePolicy`: method A `once_only` with the batch size, then method B `limited_time`); with `P-MD` the PID in mdoc `pid-mso-mdoc` (`mso_mdoc`, docType and namespace `eu.europa.ec.eudi.pid.1`, signed by the document signer the Registrar issued); with `P-SHORT` the short-lived `pid-sd-jwt-vc-short` and `pid-mso-mdoc-short` (12 hours, no status reference). A second, identical configuration `pid-sd-jwt-vc-2` that no PID offer names, so `PP_WS_MS_CredentialEndpoint_004_UF` can request a configuration the access token was not issued for; `PP_WS_IA_PreAuthorized_004_UF` offers it on its own (`ICS-02.second`). The issuance configuration: built-in authorization server, `walletAttestationRequired`, `walletProviderTrustLists` = the harness's `TL-WP` pinned to its scheme operator certificate, `walletAttestationStatusCheckMode` `strict` (wallet attestations at the authorization server, key attestations at the credential endpoint), `batchSize` from the ICS, DPoP, notification endpoint, and the Registrar's registration certificate in `issuer_info`. |
| `createOffer` | `POST /api/issuer/offer` at the built-in authorization server, pre-authorized code or authorization code with `issuer_state` (issue 20), the subject's claims inline (`credentialClaims`) in the names of each configuration's format, with the age attributes and the issuance and expiry dates derived at issuance (`pidClaimsFor`), optionally a 6-digit `tx_code` (`txCode: true`). EUDIPLO offers by reference only; for `byReference: false` the adapter resolves the reference (once, it is single-use) and hands out `credential_offer` by value. |
| `authenticateSubject` | Opens the authorization request (`GET {authorization_endpoint}?client_id&request_uri`, no redirect following) and returns EUDIPLO's redirect to the wallet: `code`, `state`, `iss`, or `error`. Any other answer (EUDIPLO answers a request without a pushed `request_uri` with HTTP 409) is thrown as `AuthorizationEndpointError`. See below. |
| `createOffer` with `deferred: true` | Instead of inline claims, `credentialClaims` names a claims webhook the adapter serves on the host (`http://{harnessHost}:{port}/claims`, started on first use, stopped in `tearDown`). It answers every request with `{ "deferred": true, "interval": 1 }`, so EUDIPLO answers the credential request with HTTP 202, `transaction_id` and `interval` (inline claims never defer). |
| `completeDeferred` | `POST /api/issuer/deferred/{transactionId}/complete` with the subject's claims; the next poll of the deferred credential endpoint returns the PID. |
| `setStatus` | `POST /api/session/revoke` (`0` valid, `1` revoked, `2` suspended), then `GET /api/session/{id}/credential-status` must show the new status for every credential of the session. |
| `refreshTrust` | `DELETE /api/cache/trust-list` |
| `describe` | URL, version and revision (`GET /api/version`), tenant, enrolment method, the status check mode and revocation chaining as configured |
| `tearDown` | `DELETE /api/tenant/{id}` |

Revocation chaining is a poll: every `WALLET_UNIT_STATUS_CHECK_INTERVAL` seconds EUDIPLO reads the key attestation
status of every PID it follows and revokes the PIDs of a revoked wallet unit. The Compose file sets it to 30 s (default
3600 s), so `T_chain` is 30 s plus up to 300 s of reuse of `SL-WP-A` (its `ttl`) plus `T_rev`: PT7M in the ICS.

The values the adapter seeds for `SUBJ-1` and `SUBJ-2` are the suite's (`PID_TEST_SUBJECTS` of `@eudi-pcaf/core`),
in [`src/subjects.ts`](src/subjects.ts) (`PID_SUBJECTS`, `pidClaimsFor`): the Conformance Wallet compares the issued
claims with them (`pid-values`).

With CSR enrolment the adapter creates two attestation key chains, one for SD-JWT VC and one for the mdoc document
signer, and names their profiles in the enrolment request (`credentialSigningProfiles`); the Registrar certifies the
second in the document signer profile of ISO/IEC 18013-5 Annex B.

The mdoc fields `birth_date`, `issuance_date` and `expiry_date` of the PID (and `attribute_C` of `default_credential_A`)
declare `format` `date`, so EUDIPLO issues them as `full-date` (tag 1004) as the PID Rulebook v1.7 section 3.1.2
requires ([EUDIPLO/eudiplo#1635](https://github.com/EUDIPLO/eudiplo/pull/1635)), so `PP_WS_DM_PidMdoc_002` passes
against the reference image since 2026-11-23 ([EUDIPLO/eudiplo#1623](https://github.com/EUDIPLO/eudiplo/issues/1623)). A
release before it, such as the earlier reference image `ae0792a`, does not know the key: the adapter leaves it out and
the dates are text strings. The
portrait opt-out (`DM_Portrait_001`) is not offered: the PID configurations have no portrait, and inline JSON claims
cannot carry the empty byte string an mdoc needs (`ICS-17.portrait_opt_out` No).

The values the adapter seeds for `SUBJ-1` and `SUBJ-2` are in [`src/subjects.ts`](src/subjects.ts) (`PID_SUBJECTS`):
the Conformance Wallet compares the issued claims with them. `loadIssuerIcs` rejects an ICS whose declared durations
exceed the catalogue's caps (`T_rev`, `T_chain` 24 h; `T_proof`, `T_skew` 5 minutes) or with fewer than 10 000 status
list entries.

## Integration test

Not part of `pnpm test`, since it needs a running EUDIPLO:

```bash
EUDIPLO_PORT=3216 docker compose --env-file adapters/issuer-eudiplo/reference.env -p eudi-pcaf-i16 -f adapters/eudiplo/docker-compose.yml up -d --wait
```

```bash
EUDIPLO_PORT=3216 pnpm test:issuer-eudiplo
```

```bash
docker compose -p eudi-pcaf-i16 -f adapters/eudiplo/docker-compose.yml down -v
```

It enrols the SUT by CSR with the Test Registrar, publishes `TL-WP` (as the Test Wallet Provider builds it,
`publishTlWp`) and `TL-PID` on the Test Trust Infrastructure, and runs `setUp`. It then checks:

- that EUDIPLO stored the strict status check and `revokeWithWalletUnit`;
- the Credential Issuer metadata: the PID configuration, the key attestation levels, the batch size, the nonce and notification endpoints, and encryption;
- the authorization server metadata: `attest_jwt_client_auth` and DPoP;
- the signed metadata (`Accept: application/jwt`), whose `x5c` must be the Registrar's access certificate chain;
- offers by value and by reference, with and without `tx_code`, which it resolves;
- the status list settings, `setStatus` and `refreshTrust`;
- that `tearDown` removes the tenant.

`EUDIPLO_EXPECT_VERSION` (default: the version in `reference.env`) is the version the instance must report; the checks
of the reference's own features run only when it is the reference version.

`setStatus` cannot be shown without an issued credential: for a session that has issued none, EUDIPLO answers
`409 No status mapping found for session ... and credential configuration undefined`, and
`GET /api/session/{id}/credential-status` answers `[]`. The test asserts exactly that. Revocation of an issued PID is
exercised by the revocation test cases (issue 22): `PP_WS_SM_Revocation_003` and `PP_RP_SM_Revocation_008` revoke
through `setStatus` and see the published list change within `T_rev`.

## Status lists (issue 22)

The status list test cases (`PP_WS_SM_Revocation_001` to `_003`, `PP_RP_IA_Supportive_*`, `PP_RP_SM_Revocation_*`)
fetch the lists EUDIPLO publishes under `/issuers/{tenant}/status-management/status-list/{id}` anonymously, as a
Relying Party does. EUDIPLO answers `Accept: application/statuslist+cwt` with a CWT and anything else with a JWT
(`ICS-05.token_formats`). It re-signs a list on every change (`immediateUpdate`) and when a fetch finds it expired, so
every fetch returns a token that has not expired (`PP_RP_SM_Revocation_005`). It sets no cache headers on the status
list response, which Token Status List does not require of a Status Provider (`PP_RP_IA_Supportive_002` passes since the
spec review of 2026-11-20). It publishes no
identifier lists, so the `MD` variant of `PP_RP_SM_Revocation_007` (and of its `AP_*` variants) is NOT APPLICABLE.

## Revocation chaining, trust lists, issuer integrity and unlinkability (issue 26)

- **Chaining** (`PP_WS_SM_Revocation_006`, `_007`): `revokeWithWalletUnit` is on for both PID configurations, and the
  Compose file polls wallet units every 30 s (`WALLET_UNIT_STATUS_CHECK_INTERVAL`). The test case serves `SL-WP-A`
  under a URL of its own, the WIA or KA of the issuance points there, and the Test Wallet Provider then revokes the
  entry in place. Both pass against the reference image since 2026-11-23; against `ae0792a` they failed (TS3 1.5,
  EUDI profile): EUDIPLO did not read the TS3 1.5 status claims, and `revokeWithWalletUnit` followed the KA only.
- **Suspension** (`_005`): status lists have 2 bits per entry; suspend, reinstate and revoke show within a second.
- **Change of subject data** (`_008`): EUDIPLO keeps no subject record, so `changeSubject` plays the back office. It
  revokes every session issued for the subject, and later offers carry the new data. The test case runs alone, last.
- **`TL-WP` versions** (`PP_Inf_SM_TrustMechanisms_*`): `refreshTrust` clears EUDIPLO's trust list cache (EUDIPLO has
  no refresh that keeps the cached list; after a version with a bad seal it uses no list, declared as
  `ICS-15.invalid_version: discard`, so `_004_UF` passes as `POLICY`). EUDIPLO keeps
  the highest accepted `LoTESequenceNumber` in its database, so the harness publishes the default list again under a
  higher number after each test case. A withdrawn Wallet Provider has no issuance service on the list, which EUDIPLO
  treats as untrusted.
- **Signed metadata** carries the access certificate (`PP_Inf_SM_TrustMechanisms_007`, `anchor-access`).

Findings against `ae0792a`, fixed in the reference image since 2026-11-23: a TS3 1.5 WIA or KA status was never read
([EUDIPLO/eudiplo#1620](https://github.com/EUDIPLO/eudiplo/issues/1620)) and `revokeWithWalletUnit` followed the KA only
([EUDIPLO/eudiplo#1621](https://github.com/EUDIPLO/eudiplo/issues/1621)), `PP_WS_SM_Revocation_006`, `_007`; array
elements of an SD-JWT VC were not disclosable one by one, PID_21
([EUDIPLO/eudiplo#1624](https://github.com/EUDIPLO/eudiplo/issues/1624)), `PP_WS_SM_IssuerIntegrity_005`.

SD-JWT VC salts have 64 bits, below the 128 bits RFC 9901 section 9.3 RECOMMENDS; `PP_WS_SM_IssuerIntegrity_006` records
it (suggestion in [`upstream-findings/suggestions/sd-jwt-salt-length.md`](upstream-findings/suggestions/sd-jwt-salt-length.md)).
A `TL-WP` with a bad seal leaves EUDIPLO without a list, which conforms (question in
[`upstream-findings/suggestions/trust-list-last-known-good.md`](upstream-findings/suggestions/trust-list-last-known-good.md)).

Concurrent credential requests of a fresh tenant sometimes fail with `credential_request_denied` "Could not allocate
status entry after maximum retries". The runner therefore issues one credential at a time, also for test cases that
wait in parallel.
## The authorization code flow (`P-AC`, issue 20)

EUDIPLO's built-in authorization server (PAR with PKCE `S256` required, `request_uri` single-use for 60 s, codes bound
to `client_id`, `redirect_uri` and the DPoP key, `iss` in the authorization response) issues authorization codes without
any login or consent step (docs `issuance/authorization-servers.md`). The adapter uses it rather than a `chained`
authorization server in front of a scripted test OpenID provider: the subject is the one whose claims the offer carries,
bound to the authorization request by `issuer_state`, so `authenticateSubject` only opens the authorization request
and returns the redirect. The ICS records the choice (`ICS-03.subject_authentication: none`). The authentication of the
User is outside the catalogue's scope (section 1); what the `AC` test cases test is the protocol: PAR, PKCE, the
`request_uri`, the code and its bindings, and the authorization response. A `chained` server with a scripted login
would test the same against EUDIPLO plus a test IdP, at the cost of a second service in the Compose setup.

## What the pinned image still lacks, and the test cases it leaves not validated

Checked against the running image and EUDIPLO's source at `ae0792a`, and again at `aee9340` (2026-12-19). The full
reference runs against `7586139` (2026-11-23) and `aee9340` (2026-12-19) give the same NOT APPLICABLE test cases for
these gaps. The 49 NOT APPLICABLE results of the run of 2026-12-19, each with its `AP_*` form where it has one:
`PP_WS_SM_TokenBinding_006_UF` (DPoP server nonce), `PP_RP_SM_Revocation_007` [`MD`] (identifier lists),
`PP_WS_IA_PreAuthorized_003_UF` (a wait of a day), `PP_WS_SM_ProofOfPossession_015_UF` (665 s, above the default
`ISSUER_MAX_WAIT_SECONDS`), `PP_WS_MS_CredentialEndpoint_006_UF` (below), `PP_WS_DM_Portrait_001` (ICS-17),
`PP_WS_DM_PidSdJwt_007` to `_010` and `AP_WS_DM_Rulebook_104` to `_107` (no Type Metadata declared),
`AP_WS_MS_Metadata_102` and `AP_WS_SM_Revocation_102` in `PB` and `E` (ICS-19), `AP_WS_SM_Revocation_101` in `E` (no
chaining).

| Gap | Effect | Test cases not validated against EUDIPLO |
| --- | --- | --- |
| No login at the built-in authorization server: it issues authorization codes without a login or consent step | `authenticateSubject` only follows the redirect (`ICS-03.subject_authentication: none`); the `AC` test cases test the protocol, not a login | none; a login would need the chained server below |
| No DPoP server nonce (no `DPoP-Nonce` or `use_dpop_nonce` in the source) | NOT APPLICABLE (`ICS-13.dpop_nonce` No; `P-DPN` stands for the nonce endpoint only) | `PP_WS_SM_TokenBinding_006_UF` |
| Identifier lists are read as verifier but never published by the issuer | `P-IL` No | `PP_RP_SM_Revocation_007` and the identifier list variants of `SCN-P` |
| A proof's `iat` is checked only against the future in the source; its age is bounded only by the `c_nonce`, which lives 10 minutes | `ICS-14.T_proof` "not bounded"; the test cases take the 5 minute cap | none: `PP_WS_SM_ProofOfPossession_006_UF` passes, the pinned image refuses `iat` − 1 h with `invalid_proof` (issue 19 run) |
| No subject record to change: the claims travel with each offer | The adapter plays the back office (issue 26): `changeSubject` revokes every session of the subject, and later offers for it carry the new data | none: `PP_WS_SM_Revocation_008` runs, alone, after every other test case |
| With `walletAttestationRequired`, the authorization server metadata still lists `none` next to `attest_jwt_client_auth` in `token_endpoint_auth_methods_supported` | A token request without WIA, or without PoP, is still refused with `invalid_client` | none: `PP_WS_SM_ClientAttestation_002_UF` passes |
| Shortest status list lifetime 60 s (`ttl` minimum, live) | `T_rev` PT1M with `immediateUpdate` | none: `REVOKED(T_rev)` test cases (`PP_WS_SM_Revocation_003`, `PP_RP_SM_Revocation_008`) poll for a minute, `PP_RP_SM_Revocation_005` across one `exp` |
| Revocation chaining is a poll, and a suspended wallet unit changes nothing | `T_chain` PT7M; a suspended WIA or KA is still rejected at issuance (strict), but suspension does not chain | none (the catalogue chains revocation only) |
| Pre-authorized codes live as long as the session (`SESSION_TTL` 24 h) | The expiry step waits the lifetime, `T_skew` and one minute (issuer catalogue section 8.6; one hour beyond the lifetime until 2026-12-18): a day, above any reference run's `--max-wait`, so NOT APPLICABLE there | `PP_WS_IA_PreAuthorized_003_UF` |
| PAR `request_uri` lives 60 s | Its expiry half waits 125 s since 2026-12-18 (`expires_in` 60, `T_skew` 5 s, one minute; issuer catalogue section 8.6), 61 minutes before; NOT APPLICABLE in a run with the default `--max-wait` 0, it runs with `--max-wait PT3M`. Validated with `--max-wait PT3M` against `aee9340` on 2026-12-19 (`invalid_request_uri`, with its `AP_*` form) | `PP_WS_IA_AuthorizationCode_004_UF` step 3 |

Known findings of the security mechanism test cases (issue 19) against `ae0792a`, all fixed in the reference image
since 2026-11-23 (the issues and their fixes are listed in [`upstream-findings/`](upstream-findings)): the status of a
TS3 1.5 WIA or KA (`client_status.status`, `key_storage_status.status`) was never read
(`PP_WS_SM_ClientAttestation_012_UF`, `_013_UF`, `PP_WS_SM_KeyAttestation_008_UF`, `_009_UF`), the PID's expiry was not
bounded by the WIA's revocation maintenance period (`PP_WS_SM_ClientAttestation_016_UF`), and a key proof with `alg`
`none` was rejected with `invalid_credential_request` instead of `invalid_proof` (`PP_WS_SM_ProofOfPossession_002_UF`).

Known finding of the reference image of the time (`10.0.0-main.7586139`): a pending deferred transaction was answered
with the pre-1.0 HTTP 400 `issuance_pending` instead of HTTP 202 (OpenID4VCI 1.0 section 9.2), so `PP_WS_IA_Deferred_001`
and its `AP_*` form failed their check `deferred-pending`; the wallet follows the old answer, so `_002_UF` and `_003_UF`
passed. EUDIPLO answers HTTP 202 since `46f6729` (#1759), in the reference image since 2026-12-19.

On EUDIPLO's main of 2026-12-18 (`11.2.0-main.aee9340`, revision `aee9340`) the full issuer suite gave 1261 PASS, 49 NOT
APPLICABLE and 8 FAIL, all eight `PP_WS_SM_ClientAttestation_025_UF` step 4 and its `AP_*` form in both grants
(EUDIPLO/eudiplo#1950, closed by a change of EUDIPLO's documentation only; since 2026-12-19 the step is `INFO` and no
finding, see below). Every other known finding of the time passed there in every variant: `PP_WS_IA_Deferred_001`
(#1759), `PP_WS_IA_AuthorizationCode_006_UF` (EUDIPLO/eudiplo#1847, fixed by #1850: PAR refuses the request with
`invalid_authorization_details`), `PP_WS_SM_ClientAttestation_020_UF` and `PP_WS_SM_KeyAttestation_017_UF` (#1948, fixed
by #1962), `PP_WS_SM_ClientAttestation_027_UF` and `PP_WS_SM_KeyAttestation_020_UF` (#1949, fixed by #1965),
`PP_WS_SH_Encoding_001_UF` and `_006_UF` (#1951, fixed by #1958), each with its `AP_*` form. Compared per test case and
variant with the full run of the same day against the reference image of the time (1221 PASS, 49 NOT APPLICABLE, 48
FAIL), the 40 results of these fixes changed from FAIL to PASS and no other verdict changed. The run against main ran
beside the Relying Party suite on the same instance and had no INCONCLUSIVE result.

That image is the reference image since 2026-12-19 ("Reference image" above), and the entries are removed. The
reference run of 2026-12-19 against it, with the suite of commit `6e83455` (draft 12 of Attestation-Based Client
Authentication) and without the #1650 workaround, gave 1261 PASS, 49 NOT APPLICABLE and 8 FAIL again, a different eight:
`PP_WS_SM_ClientAttestation_025_UF` step 4 is `INFO` now and passes, and the new `PP_WS_SM_ClientAttestation_024_UF`
step 6 fails (see "Attestation-Based Client Authentication draft-12" below). Every known finding of the time passed in
every variant (the run named each as a known finding that no longer fails), every `MD` variant passed without the
workaround, and no result was INCONCLUSIVE.

### After the audit corrections of 2026-12-17

The corrections of the coverage audit (issuer catalogue section 8.4) change how a rejection is judged. Their effect on
EUDIPLO was read from the evidence of the full run against the reference image of 2026-11-23
(`reports/i20261123T192116-0a0c85`, 907 results), re-evaluated with the corrected evaluator; no run against EUDIPLO
was made with them yet. Of the 629 steps that expect a rejection, two steps change, each in the PID Provider and the
three Attestation Provider variants:

| Test case | Stored answer of the reference image | Verdict | What is needed |
| --- | --- | --- | --- |
| `PP_WS_SH_Encoding_001_UF` step 1 (and `AP_*` in `Q`, `PB`, `E`): credential request with truncated JSON | HTTP 400 with the body of the framework's body parser, `{"statusCode":400,"message":"Unterminated string in JSON …","error":"Bad Request"}` | PASS before, FAIL now: `Bad Request` is the HTTP reason phrase, not an error code, so the answer carries no OpenID4VCI error object | A known finding since 2026-12-18: the run of that day confirmed it, and it is reported as [EUDIPLO/eudiplo#1951](https://github.com/EUDIPLO/eudiplo/issues/1951), which the entries in `known-findings.yaml` name (OpenID4VCI 1.0 section 8.3.1.2 makes `error` REQUIRED in the error response and defines `invalid_credential_request` for a malformed request; `PP_WS_SH_Encoding_002_UF` step 1 accepts a 413 without one, for a body the server refuses before it reads it) |
| `PP_WS_IA_AuthorizationCode_006_UF` step 1 (and `AP_*`): PAR whose `authorization_details` name only an unknown `credential_configuration_id` | PAR 201, authorization 302 with a code, token 200 with an access token; only the credential request is refused (`invalid_credential_request`) | PASS before, FAIL now: an access token was issued for the request | Covered by the known finding of EUDIPLO/eudiplo#1847, whose text says that "The PAR and authorization endpoints do not check them" and suggests the check there; on main the same gap also issues the credential. The entry's text names both behaviours since 2026-12-17 |

Results that do not change, read from the same evidence: `PP_WS_IA_AuthorizationCode_001_UF` still passes (HTTP 409
`Conflict` at the authorization endpoint is an error page, where no error object is required); every other rejection
of the run came at the request that carried the fault, with an error code. `PP_WS_SH_Encryption_001` passes its new
check `response-encrypted` (the stored response is a compact JWE, `application/jwt`, with `alg` `ECDH-ES`, the requested
`enc` `A128GCM` and the `kid` of the requested key, no `zip`), so `_002_UF` and `_003_UF`, now gated on it, run. The
other new gates passed in that run too (`PP_WS_IA_Batch_001`, `PP_WS_SM_KeyAttestation_001`,
`AP_WS_SM_KeyAttestation_100`). No stored credential carries `vct#integrity`, a `vct` that is not a string, or a
selectively disclosable `iat`, so the corrected output checks change nothing.

Not readable from stored evidence, and open until a run: whether EUDIPLO serves a second credential request for the
same configuration on one access token (the new control step of `PP_WS_SM_TokenBinding_005_UF`; where it does not, the
replay step is NOT APPLICABLE instead of PASS), and the new `AP_WS_SM_KeyAttestation_104_UF` (a device-bound
attestation requested without KA; the PID form `PP_WS_SM_KeyAttestation_002_UF` passes with `invalid_proof`) and
`AP_WS_DM_Rulebook_103`.

### After the attestation and proof negatives of 2026-12-18

Issuer catalogue section 8.5 adds 30 objectives (`PP_WS_SM_ClientAttestation_017_UF` to `_029_UF`,
`PP_WS_SM_KeyAttestation_014_UF` to `_025_UF`, `PP_WS_SM_ProofOfPossession_011_UF` to `_014_UF`,
`AP_WS_SM_KeyAttestation_105_UF`, and the `AP_*` forms of the others) and runs the client attestation test cases in the
authorization code flow (`SD+AC`), where the pushed authorization request must refuse a faulty WIA or PoP. None of this
has run against EUDIPLO: the stored run of 2026-11-23 holds no request of these kinds, so nothing can be read from it.
`TL-WP` now also lists `WP-I`, a granted Wallet Provider whose signers are issued by an intermediate CA; the adapter
passes the list by URL and needs no change. What the next run has to show, and what follows from it:

| Question | Test cases | If EUDIPLO differs |
| --- | --- | --- |
| Does the PAR endpoint authenticate the client, or only the token endpoint? | every `PP_WS_SM_ClientAttestation_*_UF` in `SD+AC` | FAIL with "refused only a later request": RFC 9126 section 2.1 requires the checks at PAR ("Authenticate the client in the same way as at the token endpoint"), with draft-ietf-oauth-attestation-based-client-auth-12 sections 7.1 and 7.2 (draft 07 section 6.4 said it itself). In the stored run `PP_Inf_SM_TrustMechanisms_002_UF` [`SD+AC`] was "rejected at par: HTTP 400, error invalid_client", so the PAR endpoint does validate the WIA of an unlisted Wallet Provider; the other checks at PAR are open |
| Does it accept a WIA and KA chain through an intermediate CA in `x5c`? | `PP_WS_SM_ClientAttestation_019`, `PP_WS_SM_KeyAttestation_016` | FAIL; the negatives `_020_UF` and `_017_UF` are then INCONCLUSIVE |
| Does it validate the certification path of the signer (validity, certificate signature), and the signature against the `x5c` key? | `PP_WS_SM_ClientAttestation_017_UF`, `_018_UF`; `PP_WS_SM_KeyAttestation_014_UF`, `_015_UF` | FAIL (security relevant: report to the security contact first) |
| `alg` `none`, `HS256`, `RS256`, `ES256K` on WIA, PoP and KA; changed payloads; two and four parts; missing or mistyped claims | `PP_WS_SM_ClientAttestation_021_UF` to `_026_UF`; `PP_WS_SM_KeyAttestation_018_UF`, `_019_UF`; `PP_WS_SM_ProofOfPossession_013_UF`, `_014_UF` | FAIL per step; the error code must be `invalid_client` or `invalid_proof` (`_023_UF` takes any code) |
| The KA faults as the `attestation` proof type | `PP_WS_SM_KeyAttestation_022_UF` to `_024_UF`, `AP_WS_SM_KeyAttestation_105_UF` | FAIL per step, except the last two steps of `_022_UF` (a `c_nonce` of another session, a used one), which are recorded; the stored run shows only that the missing nonce is refused in that proof type |
| No `proofs`, a malformed `proofs` member | `PP_WS_SM_ProofOfPossession_011_UF`, `_012_UF` | FAIL; EUDIPLO lists `jwt` and `attestation`, not `di_vp`, so that step applies |
| No status reference, an index beyond the list | `PP_WS_SM_ClientAttestation_027_UF`, `PP_WS_SM_KeyAttestation_020_UF` | FAIL for the PID Provider; the Attestation Provider tenants declare `ICS-18: reject`, so `POLICY` expects the rejection there too |

Recorded only (`INFO`), so no finding whatever EUDIPLO does: the trust anchor in `x5c`, a signer without
`digitalSignature`, a KA `iat` in the future in a `jwt` proof, a KA sent as the `attestation` proof type whose `nonce`
is a `c_nonce` EUDIPLO issued to another session or has already answered (OpenID4VCI section 13.8 leaves the reuse of
a `c_nonce` to the issuer), a suspended Wallet Instance or WSCD
(`PP_WS_SM_ClientAttestation_028_UF`, `PP_WS_SM_KeyAttestation_021_UF`; the table above says EUDIPLO refuses it), and the
values inside the declared clock tolerance. `ICS-14.T_skew` is PT5S, so the boundary test cases
(`PP_WS_SM_ClientAttestation_029_UF`, `PP_WS_SM_KeyAttestation_025_UF`, `PP_WS_SM_ProofOfPossession_014_UF`) send a value
2 s inside the tolerance (recorded) and one 65 s outside it (to be rejected). A proof `iat` 65 s ahead must be refused
for that to pass; the source checks `iat` against the future with the 5 s tolerance.

Not findings since the spec review of 2026-11-20: WIA and KA under each other's anchor of the same Wallet Provider
(`PP_WS_SM_ClientAttestation_006_UF`, `PP_WS_SM_KeyAttestation_004_UF`: TS3 binds anchors per Wallet Provider, INFO),
the KA `nonce` in a `jwt` proof (`PP_WS_SM_KeyAttestation_007_UF`: F.4 checks the proof's nonce, INFO), and a replayed
PoP `jti` (`PP_WS_SM_ClientAttestation_009_UF`: replay detection is a SHOULD, INFO; a suggestion in
[`upstream-findings/suggestions/`](upstream-findings/suggestions)). With the maintenance period at the 31 days TS3
guarantees, `PP_WS_SM_ClientAttestation_015` and `PP_WS_SM_KeyAttestation_011` pass.

`PP_WS_SM_ProofOfPossession_009_UF`: EUDIPLO advertises `ES512` for `jwt` proofs, so its P-521 step is NOT APPLICABLE
and the test case is judged on the off-curve step. `PP_WS_SM_ProofOfPossession_007_UF` (`AC` only) runs since `P-AC`
(issue 20): EUDIPLO accepts a key proof whose `iss` is not the `client_id`, which Appendix F.4 does not require it to
check (INFO since the spec review).
`PP_WS_MS_CredentialEndpoint_006_UF` (`AC` only) is NOT APPLICABLE: EUDIPLO issues the configuration ID itself
(`pid-sd-jwt-vc`) as `credential_identifier` in every token response, so no identifier of another session exists.

Not configured by the adapter although EUDIPLO supports it; each can be added when the test cases need it:

| Feature | ICS | Test cases not validated until then |
| --- | --- | --- |
| Embedded disclosure policy on the `PB` and `E` tenants (the `Q` tenant has it, ICS-19 `P-EDP`) | `P-EDP` only for `Q` | `AP_WS_MS_Metadata_102`, `AP_WS_SM_Revocation_102` in `PB` and `E` |
| Portrait and its opt-out | `ICS-17.portrait_opt_out` No | `PP_WS_DM_Portrait_001` |

The PID in mdoc (`P-MD`, `pid-mso-mdoc`, issue 21) and the short-lived configurations without status (`P-SHORT`,
`ICS-05.short.*`) are configured, and their test cases pass against the reference image.

### After the token, DPoP and grant negatives of 2026-12-18

Issuer catalogue section 8.6 adds 21 objectives (`PP_WS_SM_TokenBinding_008_UF` to `_012_UF`,
`PP_WS_IA_Deferred_004_UF`, `_005_UF`, `PP_WS_IA_Notification_004_UF`, `_005_UF`, `PP_WS_IA_Reissuance_006_UF` to
`_009_UF`, `PP_WS_IA_AuthorizationCode_008_UF` to `_010`, `PP_WS_IA_PreAuthorized_005_UF`,
`PP_WS_SM_ProofOfPossession_015_UF`, `PP_WS_SH_Encryption_004_UF`, `PP_WS_MS_Metadata_014`, `PP_WS_MS_Offer_005`, each
with its `AP_*` form) and a third step to `PP_WS_IA_AuthorizationCode_002_UF`. None of this has run against EUDIPLO. One
result can be read from the stored run of 2026-11-23:

- **`PP_WS_MS_Metadata_014` and its `AP_*` form failed as the adapter configured EUDIPLO, and pass since 2026-12-18.**
  The run of 2026-12-18 against the reference image showed none of the credential configurations with a `scope`; HAIP
  1.0 section 4.1 requires one for each. The cause was the adapter's, not EUDIPLO's: EUDIPLO publishes the optional
  `config.scope` of a configuration as its `scope` (`credentials.service.ts`, `credential-config-types.ts` at
  `7586139`), and the adapter set none. It now gives every configuration its identifier as `scope`. With that
  `PP_WS_IA_AuthorizationCode_010` (a request by `scope` alone) applies and passes: the built-in authorization server
  serves a pushed authorization request with the `scope` and the `issuer_state` of the offer, and the access token
  names the configurations of the offer (`ICS-03.scope: "Yes"`). EUDIPLO does not compare the `scope` value with the
  offer; a request with an unknown `scope` is not a test case of the suite.

What the next run has to show:

| Question | Test cases | If EUDIPLO differs |
| --- | --- | --- |
| Does the credential endpoint refuse a request without, with an unknown or with a changed access token, and the token of another Wallet Unit? | `PP_WS_SM_TokenBinding_008_UF` | FAIL (security relevant: report to the security contact first). The stored run shows `invalid_token` for the DPoP faults of `_002_UF` to `_004_UF` |
| Does it validate the DPoP proof itself: signature, `alg`, `typ`, `jwk`, `iat`, `jti`? | `PP_WS_SM_TokenBinding_009_UF`, `_010_UF` | FAIL per step (security relevant for the signature, `alg` `none` and `HS256`). The source bounds a proof's age only against the future, so the missing `iat` and `jti` are open |
| Does the token endpoint refuse a request without a DPoP proof, and one whose proof has another `htm` or `htu`, with `invalid_dpop_proof`? | `PP_WS_SM_TokenBinding_011_UF`, `PP_WS_IA_Reissuance_009_UF` | FAIL; a refusal with another code than `invalid_dpop_proof` fails steps 2 and 3 (RFC 9449 section 5 names the code; issuer catalogue section 8.2 keeps the question open). `ICS-13.dpop_required` is Yes (`dPopRequired`) |
| Does the PAR endpoint check a DPoP proof, and is the code bound to its key? | `PP_WS_SM_TokenBinding_012_UF` [`SD+AC`] | FAIL: RFC 9449 section 10.1 |
| Do the deferred credential and notification endpoints require the access token and check its DPoP proof? | `PP_WS_IA_Deferred_004_UF`, `_005_UF`, `PP_WS_IA_Notification_004_UF`, `_005_UF` | FAIL per step; the `notification_id` of another session and the replayed proof are recorded |
| Refresh: an unknown refresh token, no client authentication | `PP_WS_IA_Reissuance_006_UF` step 2, `_008_UF` | FAIL; `invalid_grant` and `invalid_client` are required |
| An unknown or expired authorization code, an unknown pre-authorized code | `PP_WS_IA_AuthorizationCode_008_UF`, `PP_WS_IA_PreAuthorized_005_UF` | FAIL; `invalid_grant` is required |
| A forged `request_uri`, one used with another `client_id`, no `client_id` | `PP_WS_IA_AuthorizationCode_009_UF` | FAIL. The stored run shows HTTP 409 for a reused `request_uri`, an error page, which passes |
| `code_challenge` without `code_challenge_method` | `PP_WS_IA_AuthorizationCode_002_UF` step 3 | FAIL |
| A request JWE that does not decrypt | `PP_WS_SH_Encryption_004_UF` step 1 | FAIL if EUDIPLO answers HTTP 5xx or issues |

The steps that wait out a lifetime, with the values of the ICS (`T_skew` PT5S): 125 s for the access token at the
deferred credential and notification endpoints (`PP_WS_IA_Deferred_004_UF` step 5, `PP_WS_IA_Notification_004_UF` step
8; within the default `ISSUER_MAX_WAIT_SECONDS` of 600) and for the authorization code
(`PP_WS_IA_AuthorizationCode_008_UF` step 2, `ICS-03.authorization_code_lifetime` PT60S; needs `--max-wait PT3M`);
665 s for the `c_nonce` (`PP_WS_SM_ProofOfPossession_015_UF`, `ICS-14.c_nonce` PT10M: above the default, so NOT
APPLICABLE unless `ISSUER_MAX_WAIT_SECONDS` is raised to 700). With `--max-wait PT3M` and `ISSUER_MAX_WAIT_SECONDS=700`
against `aee9340` (2026-12-19) the expired authorization code was refused with `invalid_grant`
(`PP_WS_IA_AuthorizationCode_008_UF` step 2) and the expired `c_nonce` with `invalid_nonce` (recorded), each with its
`AP_*` form. The ICS declares no `ICS-14.refresh_token`, so the
expired refresh token (`PP_WS_IA_Reissuance_006_UF` step 5) is NOT APPLICABLE; EUDIPLO's refresh token lifetime was
not looked up.

Recorded only (`INFO`), so no finding whatever EUDIPLO does: a DPoP proof sent twice to the token endpoint, the refresh
request and the notification endpoint; a refresh token EUDIPLO replaced, if it rotates (`PP_WS_IA_Reissuance_007_UF`);
the `notification_id` of another session; a credential request in the clear that asks for an encrypted response; a
`c_nonce` past its 10 minutes. `PP_WS_SH_Encryption_004_UF` step 3 is NOT APPLICABLE: `encryption_required` is false.
`PP_WS_MS_Offer_005` records the scheme of the offer link EUDIPLO returns (`POST /api/issuer/offer`, `response_type`
`uri`); the offer by value is built by the adapter with the same scheme.

### After the output checks of 2026-12-18

The 13 objectives of issuer catalogue section 8.7 (`PP_WS_SM_TokenBinding_013`, `PP_WS_SH_Encoding_006_UF`,
`PP_WS_SM_Validity_005`, `PP_WS_SM_IssuerIntegrity_008`, `PP_WS_DM_PidSdJwt_007` to `_010`, `PP_WS_DM_Portrait_002`,
`AP_WS_DM_Rulebook_104` to `_107`), and the changed `PP_WS_MS_Metadata_010` and `PP_WS_IA_AuthorizationCode_007`, have
not run against EUDIPLO. Their checks were applied to the exchanges and the PID of the stored run of 2026-11-23 (PID
Provider, `SD+PA` and `SD+AC`), which shows:

| Question | Test case | Read from the stored run |
| --- | --- | --- |
| Is the token response `application/json` with `Cache-Control: no-store`, and are the tokens long enough? | `PP_WS_SM_TokenBinding_013` [`SD+PA`, `SD+AC`] | PASS: `application/json; charset=utf-8`, `cache-control: no-store`, `expires_in` 60, an access token of 853 characters (a JWT) and a refresh token of 43. No `Pragma` header: recorded |
| What does a credential request with truncated JSON get? | `PP_WS_SH_Encoding_006_UF` step 3 | FAIL: the framework body `"error":"Bad Request"`, as `PP_WS_SH_Encoding_001_UF` step 1 (above). A known finding, reported with it as [EUDIPLO/eudiplo#1951](https://github.com/EUDIPLO/eudiplo/issues/1951), fixed on EUDIPLO's main by [#1958](https://github.com/EUDIPLO/eudiplo/pull/1958) |
| Is an HTTP 401 of the credential endpoint answered with `WWW-Authenticate`? | `PP_WS_SH_Encoding_006_UF` step 2 | Probably PASS: the run has no credential request without access token, but every refused DPoP presentation (`PP_WS_SM_TokenBinding_002_UF` to `_004_UF`) got HTTP 401 with `WWW-Authenticate: DPoP` |
| What does a token request with a wrong `htm` get? | `PP_WS_SH_Encoding_006_UF` step 1 | Not in the run. The token endpoint's other refusals are HTTP 400 with `application/json` and an error code. Two things to watch: its HTTP 401 for a failed client authentication carries no `WWW-Authenticate` (RFC 9110 section 15.5.2), and some `error_description` values at the credential endpoint contain a character outside the allowed set (a quotation mark), which fails where the step meets one |
| Does the nonce endpoint return values in an order? | `PP_WS_MS_Metadata_010` | PASS: the `c_nonce` values of the run are UUIDs, all distinct, in no order. Ten requests since this change, two before |
| Does the redirect of the authorization response carry a token? | `PP_WS_IA_AuthorizationCode_007` [`SD+AC`] | PASS: `code`, `state` and `iss` only |
| Type Metadata | `PP_WS_DM_PidSdJwt_007` to `_010`, `AP_WS_DM_Rulebook_104` to `_107` | NOT APPLICABLE: the types are the URNs `urn:eudi:pid:1` and `urn:rp-conformance:credential_a:1`, the PID carries no `vct#integrity`, and [`ics.yaml`](ics.yaml) declares no `ICS-02.type_metadata.SD`. If EUDIPLO serves a Type Metadata document for a configuration, declaring its URL there makes the eight test cases run |
| `iss` | `PP_WS_SM_IssuerIntegrity_008` | PASS: `iss` is the Credential Issuer identifier, a URI. The signing certificate names `https://pp-t.rp-test`, not that identifier: recorded |
| The validity against the signer certificate | `PP_WS_SM_Validity_005` [`SD`] | PASS in that run: `iat` and `exp` within the two years of the certificate. `iat` is rounded down to the hour (`ICS-16.timestamp_precision`), so in a run that starts shortly after a full hour it lies before the `notBefore` of the certificate the Test Registrar issued: recorded, not failed |
| The portrait | `PP_WS_DM_Portrait_002` | PASS: the PID of the run carries no `picture`, which is recorded |

The Attestation Provider tenants and the mdoc variants were not read.

### After the open items of the coverage audit (2026-12-18)

Issuer catalogue section 8.8 adds 7 objectives (`PP_WS_SM_TokenBinding_014_UF`, `_015_UF`,
`PP_WS_IA_Reissuance_010_UF`, `PP_WS_IA_Deferred_006_UF`, `PP_WS_IA_Notification_006_UF`,
`PP_WS_IA_AuthorizationCode_011`, `_012_UF`, each with its `AP_*` form) and a sixth step to
`PP_WS_SM_TokenBinding_008_UF`. None of this has run against EUDIPLO; the adapter needs no change for it. One result
can be read from the stored run of 2026-11-23, the others are questions for the next run:

| Question | Test cases | Read from the stored run, or what follows if EUDIPLO differs |
| --- | --- | --- |
| Is a pushed authorization request answered with HTTP 201, `application/json`, `request_uri` and `expires_in`? | `PP_WS_IA_AuthorizationCode_011` | PASS on the stored exchange of `PP_WS_IA_AuthorizationCode_007` [`SD+AC`]: HTTP 201, `application/json; charset=utf-8`, `expires_in` 60, `cache-control: no-store` (recorded) |
| Does the Authorization Server validate the DPoP proof itself at the token endpoint, the refresh request and the pushed authorization request (signature, `alg`, `typ`, `jwk`, `iat`, `jti`), and with which error code? | `PP_WS_SM_TokenBinding_014_UF`, `PP_WS_IA_Reissuance_010_UF`, `PP_WS_SM_TokenBinding_015_UF` steps 1 to 10 | A proof that is accepted: FAIL (security relevant: report to the security contact first). A refusal with another code than `invalid_dpop_proof` at the token endpoint fails the first two test cases; the code rests on RFC 9449 section 5 and is an open decision of catalogue section 8.2. Run of 2026-12-18: every proof is refused, with `invalid_dpop_proof`, except the unsecured one (`alg` `none`, empty signature part), which EUDIPLO answers with `invalid_request` at the token and the refresh request; that step accepts both codes since catalogue section 8.10 ([suggestion](upstream-findings/suggestions/dpop-unsecured-proof-error-code.md)) |
| Do the deferred credential and notification endpoints validate the DPoP proof itself? | `PP_WS_IA_Deferred_006_UF`, `PP_WS_IA_Notification_006_UF` | A proof that is accepted: FAIL, as above |
| Does a pushed authorization request with `dpop_jkt` of the proof's key work, and is one with another thumbprint refused? | `PP_WS_SM_TokenBinding_015_UF` steps 11 and 12 | Step 11 refused: FAIL (RFC 9449 section 10.1 requires both mechanisms). Step 12 accepted: FAIL |
| Is an access token in the query of the credential request ignored? | `PP_WS_SM_TokenBinding_008_UF` step 6 | A credential issued: FAIL (FAPI 2.0 Security Profile section 5.3.4) |
| Is a pushed authorization request for `response_type` `token` refused? | `PP_WS_IA_AuthorizationCode_012_UF` | An access token: FAIL |

EUDIPLO declares no DPoP server nonce (`ICS-13.dpop_nonce: "No"`), so the two steps of each DPoP test case that move
`iat` out of the acceptance window apply. No known finding is added before the run and the upstream report
([CONTRIBUTING.md](../../CONTRIBUTING.md), "Findings against a product").

### After the review of the security negatives (2026-12-18)

The corrections and stimuli of issuer catalogue section 8.9 have not run against EUDIPLO. What the run of catalogue
section 9, step 4, has to answer:

| Question | Test case | What to expect |
| --- | --- | --- |
| Does the deferred credential endpoint check that the access token is the one the `transaction_id` was issued to, and that it has not expired? | `PP_WS_IA_Deferred_003_UF` step 2, `PP_WS_IA_Deferred_004_UF` step 5 | PASS in the reference run of 2026-12-19 against `aee9340`, after completion: `invalid_transaction_id` (HTTP 400) for the access token of another Wallet Unit's session, `invalid_token` (HTTP 401) for the expired one. Before: the reference image of the time answered a pending transaction with HTTP 400 `issuance_pending` (`PP_WS_IA_Deferred_001`, known finding), and both steps sent their one faulty request while the transaction was pending, so a PASS of an earlier run showed nothing. The adapter now completes the issuance first (`POST /api/issuer/deferred/{transactionId}/complete`): EUDIPLO answers with HTTP 4xx, or with the credential, which fails the step |
| Does EUDIPLO refuse a forged Status List Token of the Wallet Provider? | `PP_WS_SM_ClientAttestation_013_UF`, `PP_WS_SM_KeyAttestation_009_UF`: the last eight `REJ` pairs of steps (a key the chain does not certify, no signature, a signer certificate the anchor did not sign, `exp` or `iat` as a string, `exp` before `iat`) | FAIL per step; the last pair (`iat` in the future) is recorded |
| Does it validate the whole certification path of a WIA and a KA? | `PP_WS_SM_ClientAttestation_017_UF` step 4, `_020_UF` steps 3 to 8; `PP_WS_SM_KeyAttestation_014_UF` step 4, `_017_UF` steps 3 to 8 | FAIL per step |
| Does it refuse a forged `TL-WP` that adds a Wallet Provider? | `PP_Inf_SM_TrustMechanisms_009_UF` (and its `AP_*` forms) | FAIL per issuance step. The adapter's `refreshTrust` empties the trust list cache, so after a forged version EUDIPLO has no list and refuses `CW-C` for that reason too; a FAIL here is a version it loaded |

No known finding is added for these: none of them has been observed. Known findings from 2026-12-18 to 2026-12-19
(entries removed when the reference image moved to `aee9340`) were `PP_WS_SH_Encoding_001_UF` step 1 and `PP_WS_SH_Encoding_006_UF` step
3 (the framework body `"error":"Bad Request"`), each with its `AP_*` form in `Q`, `PB` and `E`. The run of 2026-12-18
against the reference image confirmed both: a credential request whose JSON is truncated, and nothing else wrong, gets
HTTP 400 with `{"statusCode":400,…,"message":"Unterminated string in JSON at position 1473 …","error":"Bad Request"}`.
The JSON body parser refuses the body before the controller that maps errors to `invalid_credential_request`
(OpenID4VCI 1.0 section 8.3.1.2) sees it. Reported as
[EUDIPLO/eudiplo#1951](https://github.com/EUDIPLO/eudiplo/issues/1951) (basis: confirmed, minor), fixed on EUDIPLO's main
by [EUDIPLO/eudiplo#1958](https://github.com/EUDIPLO/eudiplo/pull/1958): main answers both steps with HTTP 400 and
`invalid_credential_request` (run of 2026-12-18 against `aee9340`, and the reference run of 2026-12-19).
`PP_WS_MS_Metadata_014` (no `scope` per configuration) was the adapter's and is corrected (above).

The run of 2026-12-18 against the reference image of the time (`7586139`) answered the questions of `PP_WS_SM_ClientAttestation_020_UF` to
`_027_UF` (each also for the `AP_*` forms in `Q`, `PB` and `E`, in both grants unless noted):

| Test case | Result against `10.0.0-main.7586139` | Issue or text |
| --- | --- | --- |
| `PP_WS_SM_ClientAttestation_020_UF` | Steps 1 to 5 pass. Steps 6 to 8 FAIL: an intermediate certificate with `cA` false, without `keyCertSign`, or below a `pathLenConstraint` of 0 is accepted and the credential issued (RFC 7515 section 4.1.6, RFC 5280 section 6.1.4 (k), (l), (n)); basis: confirmed | [EUDIPLO/eudiplo#1948](https://github.com/EUDIPLO/eudiplo/issues/1948), fixed on main by [#1962](https://github.com/EUDIPLO/eudiplo/pull/1962) |
| `PP_WS_SM_ClientAttestation_021_UF` | PASS since the corrections of issuer catalogue section 8.10: `alg` `none` on the WIA or PoP is refused at the token endpoint with `invalid_request` (at the pushed authorization request with `invalid_client`), which the steps accept; the WIA signed with `RS256` is accepted, which step 2 records | [`upstream-findings/suggestions/wallet-attestation-rs256-accepted.md`](upstream-findings/suggestions/wallet-attestation-rs256-accepted.md) |
| `PP_WS_SM_ClientAttestation_023_UF` | PASS since the same corrections: the definition named `invalid_client` by mistake; a WIA or PoP of two or four parts is refused at the token endpoint with `invalid_request` | none |
| `PP_WS_SM_ClientAttestation_025_UF` | Step 4 failed: a PoP without `iss` is accepted (Attestation-Based Client Auth draft 07 sections 5.2 and 9). Since 2026-12-19 the step records the outcome (`INFO`, issuer catalogue section 8.12): the latest draft defines no `iss` of the PoP. The other steps pass | [EUDIPLO/eudiplo#1950](https://github.com/EUDIPLO/eudiplo/issues/1950), closed by [#1959](https://github.com/EUDIPLO/eudiplo/pull/1959) (documentation only); resolved by following the latest draft |
| `PP_WS_SM_ClientAttestation_027_UF` | Step 1 FAILs: a WIA without `client_status` gets a token and the credential in `strict` mode (ISSU_21, WUA_25, TS3 1.5 section 2.4.3); basis: profile. Step 2 passes | [EUDIPLO/eudiplo#1949](https://github.com/EUDIPLO/eudiplo/issues/1949), fixed on main by [#1965](https://github.com/EUDIPLO/eudiplo/pull/1965) |
| `PP_WS_SM_KeyAttestation_017_UF` (`PA`) | Steps 1 to 5 pass with `invalid_proof`. Steps 6 to 8 FAIL: a KA whose signing certificate stands under an intermediate certificate with `cA` false, without `keyCertSign`, or below a `pathLenConstraint` of 0 gets the credential (RFC 7515 section 4.1.6, RFC 5280 sections 4.2.1.9 and 6.1.4 (k), (l), (n)); basis: confirmed. The same cause as `PP_WS_SM_ClientAttestation_020_UF` | [EUDIPLO/eudiplo#1948](https://github.com/EUDIPLO/eudiplo/issues/1948), fixed on main by [#1962](https://github.com/EUDIPLO/eudiplo/pull/1962) |
| `PP_WS_SM_KeyAttestation_018_UF` (`PA`) | PASS since the corrections of issuer catalogue section 8.10: the KA signed with `RS256` gets the credential, which step 3 records; the six other steps are refused with `invalid_proof` | [`upstream-findings/suggestions/key-attestation-rs256-accepted.md`](upstream-findings/suggestions/key-attestation-rs256-accepted.md) |
| `PP_WS_SM_KeyAttestation_020_UF` (`PA`) | Step 1 FAILs: a KA without `key_storage_status` gets the credential in `strict` mode (TS3 1.5 sections 2.3.2, 2.4.1 and 2.4.3, ISSU_21); basis: profile. Step 2 passes (`invalid_proof`, "Status list index 10000 is outside the list"). The same cause as `PP_WS_SM_ClientAttestation_027_UF` | [EUDIPLO/eudiplo#1949](https://github.com/EUDIPLO/eudiplo/issues/1949), fixed on main by [#1965](https://github.com/EUDIPLO/eudiplo/pull/1965) |

The five FAILs of the table were known findings from 2026-12-18 until the reference image moved to `aee9340` on
2026-12-19 (each with its `AP_*` form; the entries are removed): they were reported that day as three issues, because a key attestation finding shares its cause
with the wallet attestation finding beside it. EUDIPLO/eudiplo#1948 has `PP_WS_SM_ClientAttestation_020_UF` and
`PP_WS_SM_KeyAttestation_017_UF` (steps 6 to 8 of each), EUDIPLO/eudiplo#1949 has `PP_WS_SM_ClientAttestation_027_UF` and
`PP_WS_SM_KeyAttestation_020_UF` (step 1 of each), and EUDIPLO/eudiplo#1950 has `PP_WS_SM_ClientAttestation_025_UF` step
4. A rerun of the three key attestation test cases on 2026-12-18 gave the same answers. EUDIPLO fixed #1948 and #1949 on
its main the same day (#1962, #1965); the run against main (`aee9340`) refuses every step of the four test cases with
`invalid_client` or `invalid_proof`, in every variant. #1950 was closed by #1959, which changes the documentation only:
EUDIPLO follows draft 08 of Attestation-Based Client Authentication and lists the PoP without `iss` as a known deviation
from draft 07, and main issues the credential at step 4 as `7586139` did. The reference run of 2026-12-19 against
`aee9340` passes the four test cases of #1948 and #1949 in every variant.

### Attestation-Based Client Authentication draft-12 (2026-12-19)

The maintainer decided that the suite follows the latest draft of OAuth 2.0 Attestation-Based Client Authentication,
draft-ietf-oauth-attestation-based-client-auth-12 of 13 October 2026, not draft 07, which OpenID4VCI 1.0 names (issuer
catalogue section 8.12). For EUDIPLO this means:

- #1950 is resolved by following the latest draft. Draft 12 defines no `iss` claim of the Client Attestation PoP JWT
  (section 5.1) and compares the `client_id` with the `sub` of the Client Attestation JWT only (section 7.1, item 7).
  `PP_WS_SM_ClientAttestation_025_UF` step 4 (no `iss`) and `_026_UF` step 1 (another `iss`) record the outcome (`INFO`);
  the entries in [`known-findings.yaml`](known-findings.yaml) and the issue text are removed. EUDIPLO, which accepts a
  PoP without `iss` and refuses one with another `iss`, passes both steps against the reference image and main.
- New: `PP_WS_SM_ClientAttestation_024_UF` step 6 sends a WIA without `iat`, which draft 12 makes REQUIRED (section 4;
  OPTIONAL in draft 07), and expects `invalid_client`. The reference run of 2026-12-19 against `aee9340` FAILs it, in the
  PID Provider and the three Attestation Provider forms, in both grants: the WIA (payload `sub`, `wallet_name`,
  `wallet_version`, `wallet_link`, `wallet_solution_certification_information`, `exp`, `client_status`, `cnf`; no `iat`)
  with a valid PoP and DPoP proof got HTTP 200 at the token endpoint (in `AC` HTTP 201 at PAR and the code first), and
  the credential request HTTP 200 with the PID. EUDIPLO leaves the check of the WIA claims to `@openid4vc/openid4vci`
  0.11.0 (`Openid4vciIssuer.verifyWalletAttestation`, called in `apps/backend/src/trust/wallet-attestation.service.ts`
  at `aee9340`), whose `zClientAttestationJwtPayload` (`@openid4vc/oauth2` 0.11.0, as shipped in the image) requires
  `sub`, `exp` and `cnf` and takes `iat` from `zJwtPayload` of `@owf/jose` 0.9.0, where it is optional. The steps before
  it (no `cnf`, `exp`, `sub`, `typ`; `exp` a string) are refused with `invalid_client`. Reported on 2026-12-19 as
  [EUDIPLO/eudiplo#1973](https://github.com/EUDIPLO/eudiplo/issues/1973), with its entries in
  [`known-findings.yaml`](known-findings.yaml) and its text in
  [`upstream-findings/`](upstream-findings/wallet-attestation-without-iat-accepted.md).
- The valid requests are unchanged and accepted by a Provider of either draft, a deliberate choice: the PoP still carries
  `iss` with the `client_id` (draft 07 requires it, draft 12 ignores a claim it does not define), and the WIA carries
  `iat` (draft 12 requires it, draft 07 allows it). The WIA carries no `iss`, as before (TS3 section 2.3.2; no claim of
  draft 12): a Provider that implements draft 07 to the letter refuses the positive controls for that, as since
  2026-11-17 (issuer catalogue section 8.2). A step without PoP but with a DPoP proof (`_002_UF` step 2) is the DPoP
  combined mode of draft 12 section 7; the DPoP key of the Conformance Wallet is not the WIA's `cnf` key, so every
  Provider has to refuse it.

## DPoP, batch, re-issuance, deferred, notification and robustness (issue 25)

The test cases of `PP_WS_SM_TokenBinding`, `PP_WS_IA_Batch`, `_Reissuance`, `_Deferred`, `_Notification`,
`PP_WS_SH_Encoding` and `_Encryption` run against the pinned image and passed in the run of 2026-11-23 (after the audit
corrections of 2026-12-17, `PP_WS_SH_Encoding_001_UF` step 1 failed against `7586139`, EUDIPLO/eudiplo#1951; it passes
against the reference image since 2026-12-19). Against `ae0792a`
four of them failed: HTTP 500 for a malformed `transaction_id` (`PP_WS_IA_Deferred_002_UF`, confirmed), and three on the
missing status check of a TS3 1.5 WIA or KA (EUDI profile). The others pass or record what the specifications leave open (INFO): `batch_size` exceeded with `jwt` proofs, refresh
after revocation, HTTP 201 at the notification endpoint (any 2xx is allowed), the error body for an unknown event, 413
without an OAuth error object, deeply nested JSON, and `jku`/`x5u` headers, which EUDIPLO does not fetch. The refresh
token is bound to the Wallet Unit's client authentication, as RFC 9449 section 5 allows for a confidential client:
`PP_WS_IA_Reissuance_002_UF` presents it as another Wallet Unit.

`PP_WS_IA_Reissuance_005_UF` and `PP_WS_SH_Encoding_005_UF` serve the revoked Wallet Instance and the decompression
bomb through issue 19's `wallet-event` step in a version of `SL-WP-A` under a URL of the test case; against `ae0792a`
they failed on the same missing status check, as EUDIPLO never requested it. `PP_WS_SM_TokenBinding_007_UF` waits out the access token: the adapter sets the built-in authorization
server's `token.lifetimeSeconds` to EUDIPLO's minimum of 60 s (ICS-14.access_token PT1M), and the step waits
`expires_in` plus the declared `T_skew` plus one minute (126 s).

`PP_WS_IA_Batch_006` runs in the authorization code flow (issue 20) and passes: one authorization gives the batch.
Not applicable against EUDIPLO: `PP_WS_SM_TokenBinding_006_UF` (no DPoP server nonce).

## EUDIPLO as Attestation Provider (issue 27)

The `categories` of [`ics.yaml`](ics.yaml) declare three more Provider instances of the same image, one tenant each, which
the runner sets up and tests in parallel with the PID Provider: a QEAA Provider (`Q`, enrolled as `QP-T` with a granted
qualified EAA service on `TL-QEAA`), a PuB-EAA Provider (`PB`, `PB-T` on `TL-PUB`) and a non-qualified EAA Provider
(`E`, `EP-T` under the rulebook anchor `CA-EP-T`). Each issues FCAF `default_credential_A`
(`vct` `urn:rp-conformance:credential_a:1`, doctype `test.rp-conformance.credential_a.1`) in the same configurations as
the PID (`ICS-02.SD`, `.MD`, `.second`, `ICS-05.short.*`), plus one SD-JWT VC configuration that is not device-bound
(`ICS-04.NDB.SD`, `keyBinding: false`). The device-bound ones require `iso_18045_moderate` or `iso_18045_high`
(ICS-04), so `AP_WS_SM_KeyAttestation_101_UF` runs with `basic`. The QEAA and PuB-EAA tenants chain revocation
(`revokeWithWalletUnit`, ICS-07 Yes), the non-qualified EAA tenant does not (ICS-07 No), so `AP_WS_SM_Revocation_100`
sees both answers of its `POLICY`. Every tenant rejects an unobtainable WIA or KA status (`strict`, ICS-18 reject). The
QEAA tenant publishes an embedded disclosure policy (`embeddedDisclosurePolicy`, ICS-19 `P-EDP`) on every
configuration. `AP_WS_SM_Revocation_102` issues from a configuration of its own (`ICS-19.EDP.SD`, `qeaa-sd-jwt-vc-edp`),
whose policy `changeDisclosurePolicy` changes with `PATCH /api/issuer/credentials/{id}?revokeOnDisclosurePolicyChange=true`
([EUDIPLO/eudiplo#1642](https://github.com/EUDIPLO/eudiplo/pull/1642)): EUDIPLO then revokes every attestation issued
under the old policy, which on a shared configuration would revoke those of the test cases running at the same time. A
release before it, such as the earlier reference image `ae0792a`, ignores the parameter.

The `AP_*` variants of `PP_*` test cases fail where the `PP_*` test case fails, for the same reason: EUDIPLO's behaviour
does not depend on the credential type. `AP_WS_SM_Revocation_101` uses the 31-day stimulus of
`PP_WS_SM_ClientAttestation_015`. Against `ae0792a` the `AP_*` variants of the `PP_*` findings failed, and two findings
were new (`basis: profile`): a configuration with `keyBinding: false` was published and handled as device-bound
([EUDIPLO/eudiplo#1625](https://github.com/EUDIPLO/eudiplo/issues/1625); `AP_WS_MS_Metadata_008`, `_100`, `_101`,
`AP_WS_SM_KeyAttestation_102`, `_103`), and changing the embedded disclosure policy left the attestations issued under the
old one valid, EDP_11 ([EUDIPLO/eudiplo#1626](https://github.com/EUDIPLO/eudiplo/issues/1626);
`AP_WS_SM_Revocation_102`). All of them pass against the reference image since 2026-11-23.

`AP_WS_SM_ClientAttestation_016_UF` is gone since 2026-11-23: the test case is PID only, as `_015`. EUDIPLO bounds the
expiry by the maintenance period of the WIA and KA only for configurations with `revokeWithWalletUnit`
([EUDIPLO/eudiplo#1634](https://github.com/EUDIPLO/eudiplo/pull/1634)), so its `E` variant (no chaining, ICS-07 No)
failed; TS3 1.5 section 2.4.3 (ISSU_12c) states the rule for the PID, and for an Attestation Provider that chains
`AP_WS_SM_Revocation_101` (ISSU_12d, `P-CHAIN`) tests it. [`known-findings.yaml`](known-findings.yaml) has no entry
against the reference image.

Not applicable against EUDIPLO, with the reason in the report: `AP_WS_MS_Metadata_102` and `AP_WS_SM_Revocation_102` in
`PB` and `E` (no embedded disclosure policy configured there, ICS-19), `AP_WS_SM_Revocation_101` in `E` (no chaining),
and the `AP_*` variants of the `PP_*` test cases that are not applicable to the PID Provider (`P-IL`, DPoP server nonce).

`POST /api/session/revoke` sometimes answers HTTP 503 "Could not generate current tokens for status list" when several
lifecycle test cases of one tenant change the same status list at once; the adapter's `setStatus` repeats the call, and
accepts a credential that already has the new status.

## Authorization code flow with a scripted login (option, not used)

Issue 20 chose the built-in authorization server (see "The authorization code flow" above). A chained server with a
scripted login remains possible, as follows:

EUDIPLO can run the authorization code flow with a real login through a **chained** authorization server
(docs `issuance/authorization-servers.md`, "Chained"). EUDIPLO is the authorization server towards the wallet: PAR,
PKCE `S256`, DPoP and wallet attestation stay EUDIPLO's. It delegates the login to an upstream OpenID provider:

1. The harness runs a small test OpenID provider on the host: discovery, `jwks_uri`, an authorization endpoint and a
   token endpoint. Its authorization endpoint logs in the test subject without a form: it answers at once with a
   redirect to EUDIPLO's callback carrying a `code`, for the subject the adapter named, and its ID token has
   `sub` = `SUBJ-1`. The Compose file already allows HTTP and private addresses for outbound calls
   (`OUTBOUND_URL_ALLOW_HTTP`, `OUTBOUND_URL_ALLOW_PRIVATE_NETWORK`), so EUDIPLO can reach it at
   `host.docker.internal`. The redirect URI to register is `{PUBLIC_URL}/issuers/{tenant}/chained-as/callback`.
2. `setUp` adds `{ "type": "chained", "id": "subject-login", "upstream": { "issuer": "<provider>", "clientId": "eudiplo" } }`
   to `authorizationServers`, after the built-in server, with `walletAttestationRequired` as for the built-in one. The
   built-in server must stay the first entry, since only it redeems pre-authorized codes.
3. `createOffer` with `grant: 'authorization_code'` posts `flow: authorization_code` and `authorization_server: subject-login`.
   The claims stay inline with the offer, so the subject's values do not depend on the provider.
4. `authenticateSubject(authorizationRequestUrl, subject)` makes the provider log in `subject` next. It then follows
   the redirects: EUDIPLO's `/chained-as/authorize`, the provider, EUDIPLO's `/chained-as/callback`. It returns the
   final redirect to the wallet's `redirect_uri` with `code`.

The `oid4vp` authorization server is the alternative: the "login" is a PID presentation, which the RP harness's
Conformance Wallet could answer. It ties the issuer suite to the RP side, though, so the chained server is the simpler
choice. The built-in server issues codes without any login, so a hook there would only follow the redirect, and would
not test that the User authenticates.
