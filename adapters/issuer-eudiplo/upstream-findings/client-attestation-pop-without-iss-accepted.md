# [BUG] A Client Attestation PoP JWT without iss is accepted, though draft 07 of Attestation-Based Client Authentication requires the claim

Reported as [EUDIPLO/eudiplo#1950](https://github.com/EUDIPLO/eudiplo/issues/1950) on 2026-12-18.

A Client Attestation PoP JWT that leaves out the `iss` claim is accepted at the pushed authorization request and token endpoints, and the credential is issued. A PoP whose `iss` is present but differs from the `client_id` is refused, so the claim is checked only when the wallet sends it.

This is a conformance finding against draft 07 only, and we see no security impact in it. Draft 08 of the same document dropped `iss` from the PoP, and EUDIPLO already behaves as draft 08 describes. The client is identified by the `sub` of the wallet attestation, and the signature of the PoP is verified against the `cnf` key of that attestation. The open question is which draft EUDIPLO targets: OpenID4VCI 1.0 names draft 07, [protocols.md](https://github.com/EUDIPLO/eudiplo/blob/f57df4ff798d67923770cfde241530b32f04df1a/apps/docs/docs/reference/protocols.md?plain=1#L23) links the draft without a version.

Found by the issuer suite of [eudi-pcaf](https://github.com/cre8/eudi-pcaf): test case `PP_WS_SM_ClientAttestation_025_UF` step 4 (variants `SD+PA` and `SD+AC`) and its Attestation Provider form `AP_WS_SM_ClientAttestation_025_UF` step 4 (variants `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`, `SD+AC+Q`, `SD+AC+PB`, `SD+AC+E`), against `ghcr.io/eudiplo/eudiplo@sha256:ab07b8101f19debaa1382a75202101cdd82d1698947c04efd4e8d9ccb862ee02` (`10.0.0-main.7586139`, revision `7586139`). The five other steps of the test case pass: a PoP without `aud`, `jti`, `iat` or `typ`, or with `iat` as a string, is refused with `invalid_client`. Step 1 of `PP_WS_SM_ClientAttestation_026_UF` and of its Attestation Provider form passes as well: a PoP whose `iss` differs from the `client_id` is refused. `main` at `f57df4f` has the same code path (read in the source, not run).

**Basis:** [draft-ietf-oauth-attestation-based-client-auth-07](https://www.ietf.org/archive/id/draft-ietf-oauth-attestation-based-client-auth-07.html), the version OpenID4VCI 1.0 references for Appendix E (Wallet Attestations in JWT format), which HAIP 1.0 section 4.4.1 points to.

- Section 5.2: "iss: REQUIRED. The iss (issuer) claim MUST specify client_id value of the OAuth Client."
- Section 9: "Upon receiving a Client Attestation, the receiving server MUST ensure the following conditions and rules", item 3: "The Client Attestation PoP JWT contains all claims and header parameters as per Section 5.2."
- Section 9, item 13: "If a client_id is provided in the request containing the Client Attestation, then this client_id matches the sub claim of the Client Attestation JWT and the iss claim of the Client Attestation PoP JWT."

[Draft 08](https://www.ietf.org/archive/id/draft-ietf-oauth-attestation-based-client-auth-08.html) removed the claim. Its document history says "remove iss from Client Attestation JWT and Client Attestation PoP JWT", its section 5.2 requires `aud`, `jti` and `iat` only, and item 13 ends at "the sub claim of the Client Attestation JWT". An issuer that refuses a PoP without `iss` conforms to draft 07 and refuses wallets that follow draft 08.

## What happens

The token request of the pre-authorized code flow (in the authorization code flow: the pushed authorization request and the token request) carries `client_id=wallet-unit-cw-1`, a valid wallet attestation with `sub` `wallet-unit-cw-1`, and a PoP that is signed with the attestation's `cnf` key and valid in everything but the missing claim:

```json
{ "alg": "ES256", "typ": "oauth-client-attestation-pop+jwt" }
{ "aud": "http://127.0.0.1:3000/issuers/<tenant>", "jti": "a61dbb7e-5450-4845-980c-c47a177e123a", "iat": 1797585146 }
```

EUDIPLO answers the token request with HTTP 200 and an access token (the pushed authorization request with HTTP 201 and a `request_uri`) and then issues the credential. With `iss` present and different from the `client_id` (`other-wallet-unit`) it answers `invalid_client`, with HTTP 401 at the token endpoint and HTTP 400 at the pushed authorization request endpoint.

## Why

[`WalletAttestationService.verifyWalletAttestation`](https://github.com/EUDIPLO/eudiplo/blob/7586139b2de610464390a8ce2896a097b4810541/apps/backend/src/trust/wallet-attestation.service.ts#L178-L185) leaves the PoP to `Openid4vciIssuer.verifyWalletAttestation` of `@openid4vc/openid4vci` (0.10.0 at `7586139`) and adds no check of its own. On `main` the call is unchanged ([lines 214 to 221 at `f57df4f`](https://github.com/EUDIPLO/eudiplo/blob/f57df4ff798d67923770cfde241530b32f04df1a/apps/backend/src/trust/wallet-attestation.service.ts#L214-L221)), now with version 0.11.0 of the library.

In `@openid4vc/oauth2`, 0.10.0 and 0.11.0 alike, the payload schema of the PoP (`zClientAttestationPopJwtPayload`) requires `aud`, `iat` and `jti` and takes `iss` from the general JWT payload schema, where it is optional. `verifyClientAttestationPopJwt` compares the claim only when it is there ([client-attestation-pop.ts](https://github.com/openwallet-foundation-labs/oid4vc-ts/blob/6a6b6b244031fce2b663a51714d45d3b6d70d39e/packages/oauth2/src/client-attestation/client-attestation-pop.ts#L137)):

```ts
if (payload.iss !== undefined && payload.iss !== options.clientAttestation.payload.sub) {
```

So a PoP that leaves the claim out passes the comparison that a wrong value fails. The library follows draft 08 here, as the comment above that line says, and `createClientAttestationPopJwt` in the same file creates PoPs without `iss`. The link shows the current `main` of the library; the published 0.10.0 and 0.11.0 builds contain the same comparison.

## Suggested fix

Decide which draft EUDIPLO follows and say so in the documentation.

- For draft 07, as OpenID4VCI 1.0 names it: refuse a PoP without `iss` next to the call of the library, with `invalid_client` as for the other missing claims, and compare `iss` with the `client_id` of the request where the request carries one. This refuses wallets that follow draft 08, including those built on the same library.
- For draft 08 or later: keep the behaviour and name the draft version in `protocols.md`. The finding is then a known deviation from the draft that OpenID4VCI 1.0 pins, and eudi-pcaf can record it as such.

## To reproduce

With [eudi-pcaf](https://github.com/cre8/eudi-pcaf) on branch `fcaf-2026-12-coverage`, until [pull request 89](https://github.com/cre8/eudi-pcaf/pull/89) is merged:

```bash
EUDIPLO_PORT=3228 docker compose --env-file adapters/issuer-eudiplo/reference.env -p eudi-pcaf-fix -f adapters/eudiplo/docker-compose.yml up -d --wait
EUDIPLO_PORT=3228 pnpm eudi-pcaf issuer run --adapter eudiplo --ics adapters/issuer-eudiplo/ics.yaml --only PP_WS_SM_ClientAttestation_025_UF
```

Step 4 has the verdict FAIL with the reason `the Provider issued 1 credential(s)`. The requests and answers are in `report.json` under the step's `exchanges`.
