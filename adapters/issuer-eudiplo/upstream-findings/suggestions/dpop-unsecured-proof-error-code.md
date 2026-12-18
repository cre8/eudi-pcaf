# Suggestion: answer a `DPoP` header that is no signed JWT with `invalid_dpop_proof`

**Not a conformance finding.** EUDIPLO refuses the request and issues no token, which is what RFC 9449 section 4.3
requires (item 2: the header value "is a single and well-formed JWT"; item 5: `alg` "is not none"). Only the error code
differs from the one RFC 9449 section 5 names: "If the DPoP proof is invalid, the authorization server issues an error
response per Section 5.2 of [RFC6749] with invalid_dpop_proof as the value of the error parameter." The sentence has no
MUST, and RFC 6749 section 5.2 has `invalid_request` for a request that is "otherwise malformed". The suite accepts both
codes for this request (`PP_WS_SM_TokenBinding_014_UF` step 2, `PP_WS_IA_Reissuance_010_UF` step 3, and their `AP_*`
forms; issuer catalogue section 8.10).

EUDIPLO 10.0.0-main.7586139 (`ghcr.io/eudiplo/eudiplo@sha256:ab07b8101f19debaa1382a75202101cdd82d1698947c04efd4e8d9ccb862ee02`).
A token request (pre-authorized code grant with `tx_code`, and the same with `grant_type=refresh_token`) carries a valid
WIA and PoP and a `DPoP` header whose value is an unsecured JWT: header
`{"alg":"none","typ":"dpop+jwt","jwk":{...}}`, the payload of a valid proof (`jti`, `htm` `POST`, `htu` of the token
endpoint, `iat` now), and an empty signature part (`<header>.<payload>.`). EUDIPLO answers:

```
HTTP/1.1 400 Bad Request
{"statusCode":400,"timestamp":"...","path":"/issuers/<tenant>/authorize/token","error":"invalid_request","error_description":"Request contains a 'DPoP' header, but the value is not a valid DPoP jwt"}
```

Every other invalid proof of the same two test cases is answered with `invalid_dpop_proof` (signature bit flip, `HS256`,
`typ` `JWT`, `jwk` with `d`, no `jwk`, `iat` outside the window, no `iat`, no `jti`).

Where the code comes from (revision `7586139b2de610464390a8ce2896a097b4810541`): `parseAccessTokenRequest` of
`@openid4vc/oauth2` 0.10.0 throws an `Oauth2ServerErrorResponseError` with `error: "invalid_dpop_proof"` when the header
value does not match its compact JWT pattern (three non-empty parts). `ExchangeAccessToken.execute`
(`apps/backend/src/issuer/issuance/oid4vci/authorization/application/exchange-access-token.ts`) catches every error of
that call and throws `new OAuthError("invalid_request", describeLibraryError(err) ?? ...)`, so the description of the
library is kept and its code is replaced. `authorize.controller.spec.ts` ("rejects a malformed DPoP header as
invalid_request") pins the result.

Suggestion: pass the library's code through for this call as the later verification does (`oauthErrorFromLibrary` in
`domain/token-errors.ts` already maps `invalid_dpop_proof`), so a wallet sees one code for every invalid proof.

To reproduce:

```bash
EUDIPLO_PORT=3228 pnpm eudi-pcaf issuer run --adapter eudiplo --only PP_WS_SM_TokenBinding_014_UF,PP_WS_IA_Reissuance_010_UF
```

Step 2 of the first and step 3 of the second pass with the reason `rejected at token: HTTP 400, error invalid_request`
(`rejected at refresh: ...`); the requests and answers are in `report.json` under the step's `exchanges`.
