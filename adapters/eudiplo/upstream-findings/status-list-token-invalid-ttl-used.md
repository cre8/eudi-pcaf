# Status List Token (JWT) whose `ttl` is a string or negative is used

Draft, not reported yet. Found by the Relying Party suite on 2026-12-18 against `ghcr.io/eudiplo/eudiplo:main`
(revision `387d4bdf20a0646c3d3dc4f9d2c10c2e927f3e11`). `RP_PP_SM_Revocation_036a_UF` steps 3 and 4 fail in both flows
(redirect and DC API), and so do the same steps of its attestation forms `RP_AP_SM_Revocation_036aQ_UF`, `_036aPB_UF`
and `_036aE_UF`. Steps 1 and 2 of the same test case pass: a Status List Token whose `exp` or `iat` is a JSON string is
refused (HTTP 400, `invalid_request`). The CWT form (`RP_PP_SM_Revocation_036b_UF`) was not executed in that run (its
positive control was inconclusive), so this text makes no statement about the time to live (65534) of a CWT.

Basis: confirmed, minor (draft-ietf-oauth-status-list-20, sections 5.1 and 8.3; the same wording in draft-14, which
HAIP 1.0 names). No security report: the token is signed by the Status Issuer, its `exp` is checked, and the value
only drives how long EUDIPLO caches the token.

Section 5.1: "`ttl`: RECOMMENDED. The ttl (time to live) claim, if present, MUST specify the maximum amount of time, in
seconds, that the Status List Token can be cached by a consumer before a fresh copy SHOULD be retrieved. The value of
the claim MUST be a positive number encoded in JSON as a number."

Section 8.3, step 4: "All existing claims in the Status List Token MUST be checked according to the rules in Section
5.1 and Section 5.2", and after step 7: "If any of these checks fails, no statement about the status of the Referenced
Token can be made and the Referenced Token SHOULD be rejected."

Without a statement about the status, a PID is not accepted ([ARF] Annex 2, VCR_14), and EUDIPLO rejects the other
attestations too (it declares `Reject` for ICS item RP.R.2).

Note for the report: step 4 d of section 8.3 names the `ttl` once more, with a SHOULD ("If the Relying Party is using
a system for caching the Status List Token, it SHOULD check the ttl claim of the Status List Token and retrieve a fresh
copy if (time status was resolved + ttl < current time)"). That sentence is about when to fetch again; the finding
rests on the first sentence of step 4, which is what makes EUDIPLO refuse an `exp` of the wrong type as well. A
maintainer who reads the list a to d as the complete content of step 4 will see this as a suggestion only; the report
should say so and ask.

## What happens

The presented PID (SD-JWT VC) is valid and references a status list at the suite's Test Status Provider. The provider
serves a Status List Token that is signed by the listed Status Issuer, holds the value 0x00 at the credential's index
and differs from the valid token in the `ttl` only:

```json
{ "alg": "ES256", "typ": "statuslist+jwt", "x5c": ["…"] }
{ "iss": "https://pp-a.rp-test", "sub": "http://host.docker.internal:54444/<run>/596fd1f9-…", "iat": 1797576174, "exp": 1797662574, "ttl": "300", "status_list": { "bits": 1, "lst": "eNpjYBhYAAAAgAAB" } }
```

and in step 4 `"ttl": -300`. EUDIPLO fetches the token (one request, HTTP 200), answers the Authorization Response with
HTTP 200 and a `redirect_uri` with a `response_code`, and the session is `completed` with the attributes of the PID.
With `"exp": "1797662574"` or `"iat": "1797576174"` instead it answers HTTP 400.

## Why

`StatusListVerifierService.getStatusFromStatusListJwt`
(`apps/backend/src/trust/status-list-verifier.service.ts`, line 362 at `387d4bd`) checks `typ`, `sub`, the type of
`iat`, the type and value of `exp`, and `status_list`. The `ttl` is only read for the cache, and a value of another
type is dropped there (line 424, and line 668 in `getStatusListJwt`):

```ts
typeof payload.ttl === "number" ? payload.ttl : undefined,
```

so a string is treated as a token without `ttl` (cached for the default of five minutes). A negative number passes
`typeof`, and `cacheExpiresAt` (line 512) computes an expiry in the past from it, so the token is used once and not
cached. Neither case raises `InvalidStatusListTokenError`.

## Suggested fix

In `getStatusFromStatusListJwt`, next to the checks of `iat` and `exp`: when `payload.ttl` is present and is not a
number greater than 0, throw `InvalidStatusListTokenError`. `getStatusListJwt` reads the claim before the signature is
verified and can keep ignoring such a value for the cache time. The CWT path reads the claim through
`@owf/token-status-list` and `@owf/mdoc`; whether it refuses a time to live that is no positive integer was not tested.

## To reproduce

```bash
EUDIPLO_IMAGE=ghcr.io/eudiplo/eudiplo:main docker compose -f adapters/eudiplo/docker-compose.yml up -d --wait
```

```bash
pnpm eudi-pcaf run --adapter eudiplo --only RP_PP_SM_Revocation_036a_UF
```

Steps 3 and 4 fail with the reason `PID without reliable status: attributes were released`. The served token
(`status-list.jwt`), the valid one it was derived from (`status-list.valid.jwt`), the presentation and EUDIPLO's session
(`rp-result.json`) are under `artifacts/RP_PP_SM_Revocation_036a_UF/<flow>/step-3/` and `step-4/` of the report.
