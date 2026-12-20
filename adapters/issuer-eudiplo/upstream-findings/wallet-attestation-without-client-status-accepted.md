# [BUG] A PID is issued for a wallet attestation without `client_status` or a key attestation without `key_storage_status`, also in the `strict` status check mode

Reported as [EUDIPLO/eudiplo#1949](https://github.com/EUDIPLO/eudiplo/issues/1949) on 2026-12-18.

A wallet attestation (WIA) without `client_status` and a key attestation (KA) without `key_storage_status` are accepted in every status check mode, `strict` included, and also for a credential configuration with `revokeWithWalletUnit: true`. EUDIPLO issues the PID. That PID does not follow the status of the attestation that lacks the object and is not bounded by its status maintenance period, although the tenant is configured for both. The other attestation, if it carries its status object, is still checked and followed.

Found by the issuer suite of [eudi-pcaf](https://github.com/cre8/eudi-pcaf) (test cases `PP_WS_SM_ClientAttestation_027_UF` step 1 and `PP_WS_SM_KeyAttestation_020_UF` step 1, and their Attestation Provider forms `AP_WS_SM_ClientAttestation_027_UF` and `AP_WS_SM_KeyAttestation_020_UF`) against `ghcr.io/eudiplo/eudiplo@sha256:ab07b8101f19debaa1382a75202101cdd82d1698947c04efd4e8d9ccb862ee02` (`10.0.0-main.7586139`, revision `7586139`). The code path is unchanged on `main` at `f57df4f` (by reading the code, not by a run). Step 2 of both test cases passes: a status index beyond the end of the list is refused with `invalid_client` and `invalid_proof`.

**Basis:** the EUDI profile only, not OpenID4VCI. EUDIPLO conforms to OpenID4VCI 1.0, where the `status` claim of a wallet attestation (Appendix E) and of a key attestation (Appendix D.1) is optional, and the behavior is documented ([attestation.md](https://github.com/EUDIPLO/eudiplo/blob/f57df4ff798d67923770cfde241530b32f04df1a/apps/docs/docs/trust/attestation.md?plain=1#L49): "An attestation without a status claim is accepted in every mode"). The EUDI profile requires more:

- TS3 (Wallet Unit Attestations) v1.5.2 section 2.4.1: "The WIA SHALL include a `client_status` object and the KA SHALL include a `key_storage_status` object."
- TS3 v1.5.2 section 2.4.3: "The technical validity period of a PID SHALL end before the `client_status.exp` of the WIA and the `key_storage_status.exp` of the KA shown to the PID Provider in the issuance process." and "A PID Provider SHALL check the revocation status of **both** the WIA and the KA received during issuance at least once every 24 hours for the validity period of the PID."
- TS3 v1.5.2 section 2.4.3, for the Attestation Provider: "Before issuing a device-bound attestation, an Attestation Provider SHALL verify the revocation status of the KA received during issuance. If the KA is revoked, the Attestation Provider SHALL NOT issue the attestation."
- ARF Annex 2, ISSU_21: "Before issuing a PID, a PID Provider SHALL verify the Wallet Unit's WIA and KA using a trust anchor registered in the Wallet Provider LoTE. Moreover, it SHALL verify that the Wallet Instance referenced in the WIA has not been revoked, and that the WSCD referenced in the KA has not been revoked."
- ARF Annex 2, WUA_25: "During issuance of a PID or attestation, the PID Provider or Attestation Provider SHALL verify the WIA in accordance with the requirements in [OpenID4VCI] Appendix E. In addition, the PID Provider or Attestation Provider SHALL validate that the WIA is not revoked."
- ARF Annex 2, ISSU_30: "Before issuing a device-bound attestation, an Attestation Provider SHALL verify the Wallet Unit's key attestation using a trust anchor registered in the Wallet Provider LoTE. Moreover, it SHALL verify that the WSCD or keystore referenced in the KA has not been revoked."

An attestation without the status object gives the Provider no status to verify before it issues, none to follow afterwards and no maintenance period to bound the PID with, so the Provider can meet none of these for the credential it issues.

## What happens

The tenant runs with `walletAttestationRequired: true`, `walletAttestationStatusCheckMode: strict` and, for the PID configuration, `revokeWithWalletUnit: true`.

**Wallet attestation.** The token request (pre-authorized code flow; in the authorization code flow the pushed authorization request and the token request) carries a wallet attestation of a listed Wallet Provider that is valid and validly signed, with a valid PoP. It has neither a `client_status` claim nor a top-level `status` claim:

```json
{ "sub": "wallet-unit-cw-1", "wallet_name": "WP-A Wallet", "wallet_version": "1.0.0", "wallet_link": "…",
  "wallet_solution_certification_information": "…", "iat": 1797574627, "exp": 1797578227, "cnf": { "jwk": { … } } }
```

EUDIPLO issues the access token and then the PID.

**Key attestation.** The token request carries a valid wallet attestation with `client_status`. The credential request carries an `openid4vci-proof+jwt` whose `key_attestation` header holds a key attestation of a listed Wallet Provider, validly signed. It has neither a `key_storage_status` claim nor a top-level `status` claim:

```json
{ "iat": 1797573444, "exp": 1800165444, "attested_keys": [{ "kty": "EC", "crv": "P-256", "x": "…", "y": "…" }],
  "key_storage": ["iso_18045_high"], "user_authentication": ["iso_18045_high"],
  "certification": "https://wp-a.rp-test/certification/wscd" }
```

EUDIPLO answers the credential request with HTTP 200 and the PID, bound to the attested key. The PID has the expiry of the configuration (`exp` 30 days after `iat`).

In both cases the issued PID follows no status of the attestation that lacks the object, and its validity is not bounded by that attestation's maintenance period.

## Why

Both attestations go through [`validateAttestationStatus`](https://github.com/EUDIPLO/eudiplo/blob/7586139b2de610464390a8ce2896a097b4810541/apps/backend/src/trust/wallet-attestation.service.ts#L503-L567): the wallet attestation [directly](https://github.com/EUDIPLO/eudiplo/blob/7586139b2de610464390a8ce2896a097b4810541/apps/backend/src/trust/wallet-attestation.service.ts#L203-L209), the key attestation through [`checkKeyAttestationStatus`](https://github.com/EUDIPLO/eudiplo/blob/7586139b2de610464390a8ce2896a097b4810541/apps/backend/src/trust/wallet-attestation.service.ts#L359-L383). When the attestation names no status entry, the method returns without a status reference, whatever the mode ([lines 561 to 567](https://github.com/EUDIPLO/eudiplo/blob/7586139b2de610464390a8ce2896a097b4810541/apps/backend/src/trust/wallet-attestation.service.ts#L561-L567)): "No status claim in JWT - this is allowed per spec". `strict` only decides what happens when a named list cannot be fetched or read.

Without a status reference there is no `maintainedUntil` either, so [`maintenancePeriodEnd`](https://github.com/EUDIPLO/eudiplo/blob/7586139b2de610464390a8ce2896a097b4810541/apps/backend/src/issuer/configuration/credentials/domain/maintenance-period.ts#L44-L63) bounds the credential by the other attestation alone, or by nothing, and the wallet unit reference stored for revocation chaining has no list to follow for that attestation.

On `main` at `f57df4f` the same branch exists, extended to identifier lists by #1826: the method returns early when the attestation has neither a status list nor an identifier list entry ([lines 694 to 700](https://github.com/EUDIPLO/eudiplo/blob/f57df4ff798d67923770cfde241530b32f04df1a/apps/backend/src/trust/wallet-attestation.service.ts#L694-L700)); `maintenance-period.ts` is unchanged.

This is the remaining gap after #1620 (TS3 1.5 status claims are checked when present), #1621 (revocation chaining follows the WIA) and #1622 (PID expiry bounded by the maintenance period): all three act only on an attestation that carries the object.

## Suggested fix

Refuse an attestation without the status object where the tenant has said that issuance depends on it:

- In `strict` mode, or at least for a credential configuration with `revokeWithWalletUnit`, refuse a wallet attestation without `client_status.status` with `invalid_client` and a key attestation without `key_storage_status.status` with `invalid_proof`.
- Keep accepting them in `best_effort` and `disabled`, so that tenants outside the EUDI profile keep the OpenID4VCI behavior, and update the sentence in `attestation.md`.

Whether a top-level `status` alone (the form before TS3 1.5) should still be enough in `strict` depends on which TS3 version a tenant follows; a separate option may be cleaner than tying it to the mode.

## To reproduce

With [eudi-pcaf](https://github.com/cre8/eudi-pcaf), on the branch `fcaf-2026-12-coverage` until [pull request 89](https://github.com/cre8/eudi-pcaf/pull/89) is merged:

```bash
EUDIPLO_PORT=3228 docker compose --env-file adapters/issuer-eudiplo/reference.env -p eudi-pcaf-fix -f adapters/eudiplo/docker-compose.yml up -d --wait
EUDIPLO_PORT=3228 pnpm eudi-pcaf issuer run --adapter eudiplo --ics adapters/issuer-eudiplo/ics.yaml --only PP_WS_SM_ClientAttestation_027_UF
EUDIPLO_PORT=3228 pnpm eudi-pcaf issuer run --adapter eudiplo --ics adapters/issuer-eudiplo/ics.yaml --only PP_WS_SM_KeyAttestation_020_UF
```

Step 1 of each reports `FAIL: the Provider issued 1 credential(s)`. The requests and answers are in `report.json` under the step's `exchanges`.
