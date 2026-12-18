# Client Attestation PoP JWT without `iss` is accepted

Draft, not reported yet. Found by the issuer suite on 2026-12-18 against
`ghcr.io/eudiplo/eudiplo@sha256:ab07b8101f19debaa1382a75202101cdd82d1698947c04efd4e8d9ccb862ee02`
(`10.0.0-main.7586139`, revision `7586139b2de610464390a8ce2896a097b4810541`). `PP_WS_SM_ClientAttestation_025_UF` step 4
fails in `SD+PA` and `SD+AC`, and so does its Attestation Provider form `AP_WS_SM_ClientAttestation_025_UF` in
`SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`, `SD+AC+Q`, `SD+AC+PB` and `SD+AC+E`. The five other steps of the test case pass: a PoP
without `aud`, `jti`, `iat` or `typ`, or with `iat` as a string, is refused with `invalid_client`. So does
`PP_WS_SM_ClientAttestation_026_UF` step 1: a PoP whose `iss` is another value than the `client_id` is refused.

Basis: draft-ietf-oauth-attestation-based-client-auth-07, which OpenID4VCI 1.0 Appendix E and HAIP 1.0 section 4.4.1
apply. Section 5.2: "`iss`: REQUIRED. The `iss` (issuer) claim MUST specify client_id value of the OAuth Client."
Section 9: "Upon receiving a Client Attestation, the receiving server MUST ensure the following conditions and rules",
item 3: "The Client Attestation PoP JWT contains all claims and header parameters as per Section 5.2", and item 13: "If
a client_id is provided in the request containing the Client Attestation, then this client_id matches the sub claim of
the Client Attestation JWT and the iss claim of the Client Attestation PoP JWT."

Note for the report: the requirement is one of draft 07, the version OpenID4VCI 1.0 names. Draft 08 of the same
document removed the claim ("remove iss from Client Attestation JWT and Client Attestation PoP JWT", document history),
and its section 5.2 requires `aud`, `jti` and `iat` only, which is what the library's schema follows. A Provider that
refuses a PoP without `iss` conforms to draft 07 and refuses wallets that follow draft 08; the report should say so and
ask which draft EUDIPLO targets, and it is no security report: the client is identified by the `sub` of the wallet
attestation and the `cnf` key that signs the PoP.

## What happens

The token request of the pre-authorized code flow (the pushed authorization request and the token request of the
authorization code flow) carries `client_id=wallet-unit-cw-1`, a valid wallet attestation with `sub`
`wallet-unit-cw-1`, and a PoP that is signed with the attestation's `cnf` key and valid in everything but the missing
claim:

```json
{ "alg": "ES256", "typ": "oauth-client-attestation-pop+jwt" }
{ "aud": "http://127.0.0.1:3000/issuers/<tenant>", "jti": "f677160d-cb24-4961-a1eb-3ef9b48e43b8", "iat": 1797574627 }
```

EUDIPLO answers the token request with HTTP 200 and an access token (the pushed authorization request with HTTP 201 and
a `request_uri`) and then issues the credential. With `iss` present and different from `client_id` it answers HTTP 401
`invalid_client`.

## Why

`WalletAttestationService.verifyWalletAttestation` (`apps/backend/src/trust/wallet-attestation.service.ts`, line 178)
leaves the PoP to `Openid4vciIssuer.verifyWalletAttestation` of `@openid4vc/openid4vci` 0.10.0. In `@openid4vc/oauth2`
0.10.0 the payload schema of the PoP (`zClientAttestationPopJwtPayload`) requires `aud`, `iat` and `jti` and takes `iss`
from the general JWT payload schema, where it is optional; `verifyClientAttestationPopJwt` compares it only when it is
there:

```js
if (payload.iss !== void 0 && payload.iss !== options.clientAttestation.payload.sub) throw new Oauth2Error(…)
```

EUDIPLO adds no check of its own, so a PoP that leaves the claim out passes the comparison that a wrong value fails.

## Suggested fix

Refuse a PoP without `iss` before or after the call of the library (`invalid_client`, as for the other missing claims),
and compare `iss` with the `client_id` of the request where the request carries one. The schema of the library is worth
an issue at `openwallet-foundation-labs/oid4vc-ts` as well: the same file creates PoPs without `iss`
(`createClientAttestationPopJwt`).

## To reproduce

```bash
EUDIPLO_PORT=3228 docker compose --env-file adapters/issuer-eudiplo/reference.env -p eudi-pcaf-fix -f adapters/eudiplo/docker-compose.yml up -d --wait
```

```bash
EUDIPLO_PORT=3228 pnpm eudi-pcaf issuer run --adapter eudiplo --ics adapters/issuer-eudiplo/ics.yaml --only PP_WS_SM_ClientAttestation_025_UF
```

Step 4 fails with the reason `the Provider issued 1 credential(s)`; the requests and answers are in `report.json` under
the step's `exchanges` and in `artifacts/PP_WS_SM_ClientAttestation_025_UF/<variant>/step-4/issuance.json`.
