# [BUG] A wallet attestation without iat is accepted, though draft 12 of Attestation-Based Client Authentication requires the claim

Reported as [EUDIPLO/eudiplo#1973](https://github.com/EUDIPLO/eudiplo/issues/1973) on 2026-12-19.

A wallet attestation (Client Attestation JWT) without the `iat` claim is accepted at the token endpoint and the pushed authorization request endpoint, and the credential is issued. Draft 12 of Attestation-Based Client Authentication makes `iat` REQUIRED in the Client Attestation JWT; draft 08, which EUDIPLO's [protocols.md](https://github.com/EUDIPLO/eudiplo/blob/5799163/apps/docs/docs/reference/protocols.md?plain=1#L23) names since #1950, still had it OPTIONAL.

So this is a finding against the latest draft only, and a minor one: the attestation's `exp` is checked, so its lifetime stays bounded. Without `iat` a verifier cannot apply a freshness policy based on the issuance time (draft 12, section 7.1, item 6). The question is the same as in #1950: whether EUDIPLO moves to the current draft or keeps draft 08 and lists this as a known deviation.

Found by the issuer suite of [eudi-pcaf](https://github.com/cre8/eudi-pcaf), which follows draft 12 since 2026-12-19: test case `PP_WS_SM_ClientAttestation_024_UF` step 6 (variants `SD+PA` and `SD+AC`) and its Attestation Provider form `AP_WS_SM_ClientAttestation_024_UF` step 6 (variants `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`, `SD+AC+Q`, `SD+AC+PB`, `SD+AC+E`), against `ghcr.io/eudiplo/eudiplo@sha256:cf1fd4262d2fcd032d2e7b864e05bdcb7bf937ed22637bca53ac6b58ee6f5f4c` (`11.2.0-main.aee9340`, revision `aee9340`). The other steps of the test case pass: a wallet attestation without `cnf`, `exp`, `sub` or `typ`, or with `exp` as a string, is refused with `invalid_client`. `main` at `5799163` has the same code path (read in the source, not run).

**Basis:** [draft-ietf-oauth-attestation-based-client-auth-12](https://www.ietf.org/archive/id/draft-ietf-oauth-attestation-based-client-auth-12.html) (13 October 2026), the latest draft.

- Section 4 (Client Attestation JWT): "iat: REQUIRED. The iat (issued at) claim MUST specify the time at which the Client Attestation was issued."
- Section 7.1, item 2: the receiving server MUST ensure that "The Client Attestation JWT contains all required claims and header parameters as per Section 4."
- Appendix A, -12: "make iat claim of Client Attestation JWT REQUIRED".

In [draft 08](https://www.ietf.org/archive/id/draft-ietf-oauth-attestation-based-client-auth-08.html), section 4 says "iat: OPTIONAL", so EUDIPLO conforms to the draft it documents.

## What happens

The token request of the pre-authorized code flow (in the authorization code flow: the pushed authorization request and the token request) carries a wallet attestation from a trusted Wallet Provider that is valid in everything but the missing claim, with a valid PoP and DPoP proof:

```json
{ "alg": "ES256", "typ": "oauth-client-attestation+jwt", "x5c": ["…"] }
{ "sub": "wallet-unit-cw-1", "wallet_name": "WP-A Wallet", "wallet_version": "1.0.0", "wallet_link": "https://wp-a.rp-test/wallet", "wallet_solution_certification_information": "https://wp-a.rp-test/certification/wallet-solution", "exp": 1797641171, "client_status": { "status": { "status_list": { "idx": 1333, "uri": "…" } }, "exp": 1832197098 }, "cnf": { "jwk": { "kty": "EC", "crv": "P-256", "x": "…", "y": "…" } } }
```

EUDIPLO answers the token request with HTTP 200 and an access token (the pushed authorization request with HTTP 201 and a `request_uri`), and the credential request with HTTP 200 and the PID.

## Why

[`WalletAttestationService.verifyWalletAttestation`](https://github.com/EUDIPLO/eudiplo/blob/aee934071cce537249de9ac03853f8606eb1b549/apps/backend/src/trust/wallet-attestation.service.ts#L216-L223) leaves the claims of the attestation to `Openid4vciIssuer.verifyWalletAttestation` of `@openid4vc/openid4vci` 0.11.0 and adds no check of its own. In `@openid4vc/oauth2` 0.11.0 the payload schema of the attestation is

```ts
const zClientAttestationJwtPayload = z.object({
	...zJwtPayload.shape,
	sub: zNonEmptyString,
	exp: zNumericDate,
	cnf: z.object({ jwk: zJwk }).loose(),
	wallet_name: z.string().optional(),
	wallet_link: z.url().optional()
}).loose();
```

and takes `iat` from `zJwtPayload` of `@owf/jose` 0.9.0, where it is `zNumericDate.optional()`. The schema of the PoP (`zClientAttestationPopJwtPayload`) does require `iat`, which is why a PoP without it is refused.

## Suggested fix

- If EUDIPLO follows draft 12: refuse a wallet attestation without `iat` next to the call of the library, with `invalid_client` as for the other missing claims (or upstream in `@openid4vc/oauth2`, by requiring `iat` in `zClientAttestationJwtPayload`). Wallets that follow draft 08 and leave out `iat` would then be refused.
- If EUDIPLO stays on draft 08: add the missing `iat` to the known deviations in `protocols.md`, and eudi-pcaf records it as such.

## To reproduce

With [eudi-pcaf](https://github.com/cre8/eudi-pcaf) on branch `fcaf-2026-12-coverage`, until [pull request 89](https://github.com/cre8/eudi-pcaf/pull/89) is merged:

```bash
EUDIPLO_PORT=3228 docker compose --env-file adapters/issuer-eudiplo/reference.env -p eudi-pcaf-fix -f adapters/eudiplo/docker-compose.yml up -d --wait
EUDIPLO_PORT=3228 pnpm eudi-pcaf issuer run --adapter eudiplo --ics adapters/issuer-eudiplo/ics.yaml --only PP_WS_SM_ClientAttestation_024_UF
```

Step 6 has the verdict FAIL with the reason `the Provider issued 1 credential(s)`. The requests and answers are in `report.json` under the step's `exchanges`.
