# A PID is issued for a key attestation without `key_storage_status`, in the `strict` status check mode

Draft, not reported yet. The same cause and the same fix as
[wallet-attestation-without-client-status-accepted.md](wallet-attestation-without-client-status-accepted.md), which has
the wallet attestation without `client_status`: report the two as one issue. This text holds what the key attestation
adds.

Found by the issuer suite on 2026-12-18 against
`ghcr.io/eudiplo/eudiplo@sha256:ab07b8101f19debaa1382a75202101cdd82d1698947c04efd4e8d9ccb862ee02`
(`10.0.0-main.7586139`, revision `7586139b2de610464390a8ce2896a097b4810541`). `PP_WS_SM_KeyAttestation_020_UF` step 1
fails in `SD+PA`, and so does its Attestation Provider form `AP_WS_SM_KeyAttestation_020_UF` in `SD+PA+Q`, `SD+PA+PB`
and `SD+PA+E`, whose tenants declare that they reject when the status of an attestation cannot be obtained
(`walletAttestationStatusCheckMode: strict`, ICS-18 `reject`). Step 2 of the test case passes: a status index beyond the
end of the list is refused with `invalid_proof` ("Key attestation status list rejected: Status list index 10000 is
outside the list"). The code is unchanged on `main` at `7f7e557` (2026-12-17).

Basis: the EUDI profile only (`basis: profile`). EUDIPLO conforms to OpenID4VCI 1.0 Appendix D.1, where the `status`
of a key attestation is optional, and its code says so ("No status claim in JWT - this is allowed per spec").

- TS3 1.5 section 2.3.2: "In addition to the required attributes in Appendix D of OpenID for Verifiable Credential
  Issuance v1.0, the KA SHALL also include: […] The `key_storage_status` claim, introduced by this specification."
  Section 2.4.1: "The WIA SHALL include a `client_status` object and the KA SHALL include a `key_storage_status`
  object."
- TS3 1.5 section 2.4.3, for the PID Provider: "The technical validity period of a PID SHALL end before the
  `client_status.exp` of the WIA and the `key_storage_status.exp` of the KA shown to the PID Provider in the issuance
  process", and "A PID Provider SHALL check the revocation status of **both** the WIA and the KA received during
  issuance at least once every 24 hours for the validity period of the PID."
- TS3 1.5 section 2.4.3, for the Attestation Provider: "Before issuing a device-bound attestation, an Attestation
  Provider SHALL verify the revocation status of the KA received during issuance. If the KA is revoked, the Attestation
  Provider SHALL NOT issue the attestation."
- ARF Annex 2, ISSU_21: "Before issuing a PID, a PID Provider SHALL verify the Wallet Unit's WIA and KA using a trust
  anchor registered in the Wallet Provider LoTE. Moreover, it SHALL verify that the Wallet Instance referenced in the
  WIA has not been revoked, and that the WSCD referenced in the KA has not been revoked."
- ARF Annex 2, ISSU_30: "Before issuing a device-bound attestation, an Attestation Provider SHALL verify the Wallet
  Unit's key attestation using a trust anchor registered in the Wallet Provider LoTE. Moreover, it SHALL verify that
  the WSCD or keystore referenced in the KA has not been revoked."

A key attestation without `key_storage_status` gives the Provider no status to verify before it issues, none to follow
afterwards, and no maintenance period to bound the PID with, so the Provider can meet none of these for the credential
it issues.

## What happens

The token request carries the valid wallet attestation of the Wallet Unit (with `client_status`). The credential
request carries an `openid4vci-proof+jwt` (`ES256`, the `c_nonce` of the request, signed with the attested key) whose
`key_attestation` header holds a key attestation of a listed Wallet Provider, validly signed (`ES256`, `typ`
`key-attestation+jwt`, `x5c` with the signing certificate the listed CA issued). It has neither a `key_storage_status`
claim nor a top-level `status` claim:

```json
{ "iat": 1797573444, "exp": 1800165444, "attested_keys": [{ "kty": "EC", "crv": "P-256", "x": "…", "y": "…" }],
  "key_storage": ["iso_18045_high"], "user_authentication": ["iso_18045_high"],
  "certification": "https://wp-a.rp-test/certification/wscd" }
```

The tenant runs with `walletAttestationRequired: true`, `walletAttestationStatusCheckMode: strict` and, for the PID
configuration, `revokeWithWalletUnit: true`. EUDIPLO answers the credential request with HTTP 200 and the PID, bound to
the attested key. The PID has the expiry of the configuration (`exp` 30 days after `iat`, the same as for a key
attestation with a maintenance period of more than a year), follows no WSCD status, and is not bound by a
`key_storage_status.exp`.

## Why

`WalletAttestationService.checkKeyAttestationStatus` (`apps/backend/src/trust/wallet-attestation.service.ts`, line 359)
calls `validateAttestationStatus`, which returns without a status reference when the attestation names no status list
entry, in every mode (line 561): "No status claim in JWT - this is allowed per spec". `maintenancePeriodEnd`
(`apps/backend/src/issuer/configuration/credentials/domain/maintenance-period.ts`) then finds no `maintainedUntil` for
the key attestation, and the wallet unit reference stored for revocation chaining has no list to follow for it.

## Suggested fix

In `strict` mode, or at least for a configuration with `revokeWithWalletUnit`, refuse a key attestation without
`key_storage_status.status` with `invalid_proof` (and a wallet attestation without `client_status.status` with
`invalid_client`): the mode says that issuance depends on the status, and revocation chaining has nothing to follow
without the claim. Whether the pre-TS3-1.5 top-level `status` alone should still be enough is a question of which TS3
version a tenant follows.

## To reproduce

```bash
EUDIPLO_PORT=3228 docker compose --env-file adapters/issuer-eudiplo/reference.env -p eudi-pcaf-fix -f adapters/eudiplo/docker-compose.yml up -d --wait
```

```bash
EUDIPLO_PORT=3228 pnpm eudi-pcaf issuer run --adapter eudiplo --ics adapters/issuer-eudiplo/ics.yaml --only PP_WS_SM_KeyAttestation_020_UF
```

Step 1 fails with the reason `the Provider issued 1 credential(s)`; the requests and answers are in `report.json` under
the step's `exchanges` and in `artifacts/PP_WS_SM_KeyAttestation_020_UF/<variant>/step-1/issuance.json`, the issued PID
in `credential-1.txt` beside it.
