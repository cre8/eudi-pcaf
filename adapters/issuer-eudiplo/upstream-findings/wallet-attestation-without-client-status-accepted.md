# A PID is issued for a wallet attestation without `client_status`, in the `strict` status check mode

Draft, not reported yet. Found by the issuer suite on 2026-12-18 against
`ghcr.io/eudiplo/eudiplo@sha256:ab07b8101f19debaa1382a75202101cdd82d1698947c04efd4e8d9ccb862ee02`
(`10.0.0-main.7586139`, revision `7586139b2de610464390a8ce2896a097b4810541`). `PP_WS_SM_ClientAttestation_027_UF` step 1
fails in `SD+PA` and `SD+AC`. Its Attestation Provider form `AP_WS_SM_ClientAttestation_027_UF` fails in `SD+PA+Q`,
`SD+PA+PB`, `SD+PA+E`, `SD+AC+Q`, `SD+AC+PB` and `SD+AC+E` because the tenant declares that it rejects when the status of
the attestation cannot be obtained (`walletAttestationStatusCheckMode: strict`, ICS-18 `reject`); a tenant that declares
`accept` has the outcome recorded. Step 2 of the test case passes: a status index beyond the end of the list is refused
with `invalid_client`. `PP_WS_SM_KeyAttestation_020_UF` step 1 is the same for a key attestation without
`key_storage_status`.

Basis: the EUDI profile only (`basis: profile`). EUDIPLO conforms to OpenID4VCI 1.0 Appendix E, where the `status` of a
wallet attestation is optional, and its code says so ("No status claim in JWT - this is allowed per spec").

- ARF Annex 2, ISSU_21: "Before issuing a PID, a PID Provider SHALL verify the Wallet Unit's WIA and KA using a trust
  anchor registered in the Wallet Provider LoTE. Moreover, it SHALL verify that the Wallet Instance referenced in the
  WIA has not been revoked, and that the WSCD referenced in the KA has not been revoked."
- ARF Annex 2, WUA_25: "During issuance of a PID or attestation, the PID Provider or Attestation Provider SHALL verify
  the WIA in accordance with the requirements in [OpenID4VCI] Appendix E. In addition, the PID Provider or Attestation
  Provider SHALL validate that the WIA is not revoked."
- TS3 1.5 section 2.4.1: "The WIA SHALL include a `client_status` object and the KA SHALL include a
  `key_storage_status` object." Section 2.4.3: "The technical validity period of a PID SHALL end before the
  `client_status.exp` of the WIA and the `key_storage_status.exp` of the KA shown to the PID Provider in the issuance
  process", and "A PID Provider SHALL check the revocation status of **both** the WIA and the KA received during
  issuance at least once every 24 hours for the validity period of the PID."

A wallet attestation without `client_status` gives the Provider no status to verify and no maintenance period to bound
the PID with, so it can meet none of these for the PID it issues.

## What happens

The token request (pre-authorized code flow; in the authorization code flow the pushed authorization request and the
token request) carries a wallet attestation of a listed Wallet Provider that is valid and validly signed, with a valid
PoP. It has neither a `client_status` claim nor a top-level `status` claim:

```json
{ "sub": "wallet-unit-cw-1", "wallet_name": "WP-A Wallet", "wallet_version": "1.0.0", "wallet_link": "…",
  "wallet_solution_certification_information": "…", "iat": 1797574627, "exp": 1797578227, "cnf": { "jwk": { … } } }
```

The tenant runs with `walletAttestationRequired: true`, `walletAttestationStatusCheckMode: strict` and, for the PID
configuration, `revokeWithWalletUnit: true`. EUDIPLO issues the access token and the PID. The PID then follows no
Wallet Instance status, and its validity is not bound by a `client_status.exp`.

## Why

`WalletAttestationService.validateAttestationStatus` (`apps/backend/src/trust/wallet-attestation.service.ts`, line 561)
returns without a status reference when the attestation names no status list entry, in every mode: "No status claim in
JWT - this is allowed per spec". `maintenancePeriodEnd`
(`apps/backend/src/issuer/configuration/credentials/domain/maintenance-period.ts`) then finds no `maintainedUntil` for
the wallet attestation and bounds the credential by the key attestation alone.

## Suggested fix

In `strict` mode, or at least for a configuration with `revokeWithWalletUnit`, refuse a wallet attestation without
`client_status.status` (and a key attestation without `key_storage_status.status`): the mode says that issuance
depends on the status, and revocation chaining has nothing to follow without the claim. Whether the pre-TS3-1.5
top-level `status` alone should still be enough is a question of which TS3 version a tenant follows.

## To reproduce

```bash
EUDIPLO_PORT=3228 docker compose --env-file adapters/issuer-eudiplo/reference.env -p eudi-pcaf-fix -f adapters/eudiplo/docker-compose.yml up -d --wait
```

```bash
EUDIPLO_PORT=3228 pnpm eudi-pcaf issuer run --adapter eudiplo --ics adapters/issuer-eudiplo/ics.yaml --only PP_WS_SM_ClientAttestation_027_UF
```

Step 1 fails with the reason `the Provider issued 1 credential(s)`; the requests and answers are in `report.json` under
the step's `exchanges` and in `artifacts/PP_WS_SM_ClientAttestation_027_UF/<variant>/step-1/issuance.json`.
