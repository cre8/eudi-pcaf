# [BUG] Credential request with malformed JSON is answered with the framework's error body instead of `invalid_credential_request`

Reported as [EUDIPLO/eudiplo#1951](https://github.com/EUDIPLO/eudiplo/issues/1951) on 2026-12-18.

A credential request whose `application/json` body does not parse is refused with HTTP 400, but the response body is the generic NestJS error body (`"error": "Bad Request"`) and not an OpenID4VCI credential error response. No credential is issued; only the format of the error differs from the one the specification defines, so this is a minor finding.

Found by the issuer suite of [eudi-pcaf](https://github.com/cre8/eudi-pcaf): test cases `PP_WS_SH_Encoding_001_UF` step 1 and `PP_WS_SH_Encoding_006_UF` step 3, and their Attestation Provider forms `AP_WS_SH_Encoding_001_UF` and `AP_WS_SH_Encoding_006_UF`, against `ghcr.io/eudiplo/eudiplo@sha256:ab07b8101f19debaa1382a75202101cdd82d1698947c04efd4e8d9ccb862ee02` (`10.0.0-main.7586139`, revision `7586139`). The code paths named below are unchanged on `main` at `f57df4f`; that is by reading the code, not by a run.

**Basis:** OpenID4VCI 1.0 section 8.3.1: "When the Credential Request is invalid or unauthorized, the Credential Issuer constructs the error response as defined in this section." Section 8.3.1.2: "For errors related to the Credential Request's payload, such as issues with type, format, proofs, encryption parameters, or if the request is denied, the specific error codes from this section MUST be used instead of the generic invalid_request parameter defined in Section 3.1 of [RFC6750]", with `invalid_credential_request` defined as: "The Credential Request is missing a required parameter, includes an unsupported parameter or parameter value, repeats the same parameter, or is otherwise malformed."

## What happens

Pre-authorized code flow for `pid-sd-jwt-vc`. The token request and the nonce request succeed. The credential request carries a valid DPoP-bound access token, a valid DPoP proof and `Content-Type: application/json`. Its body is the JSON of a valid credential request cut off after half of its characters (inside the string of the `jwt` key proof); nothing else about the request is wrong:

```http
POST /issuers/<tenant>/vci/credential
Content-Type: application/json
Authorization: DPoP <access token>
DPoP: <proof>

{"credential_configuration_id":"pid-sd-jwt-vc","proofs":{"jwt":["eyJhbGciOiJFUzI1NiIsInR5cCI6Im9wZW5pZDR2Y2ktcHJvb2Yrand0Iiwi…
```

EUDIPLO answers

```http
HTTP/1.1 400 Bad Request
Content-Type: application/json; charset=utf-8

{"statusCode":400,"timestamp":"2026-12-18T05:56:28.468Z","path":"/issuers/<tenant>/vci/credential","message":"Unterminated string in JSON at position 1473 (line 1 column 1474)","error":"Bad Request"}
```

The `error` member is the reason phrase of the HTTP status, as NestJS writes it into the body of its own `BadRequestException`, not an error code of section 8.3.1.2.

The same endpoint answers a credential request sent as `text/plain` with `{"error":"invalid_credential_request", …}` (`PP_WS_SH_Encoding_001_UF` step 2), so a wallet gets two different error formats for two malformed requests.

The description of the `error` parameter in section 8.3.1.2 is itself only a SHOULD ("The error parameter SHOULD be a single ASCII [USASCII] error code from the following"). The finding is therefore not that a forbidden value is sent, but that a malformed payload is answered with none of the error codes of the section, where the sentences quoted above require one.

## Why

The JSON body parser registered in [`configureBodyParsers`](https://github.com/EUDIPLO/eudiplo/blob/f57df4ff798d67923770cfde241530b32f04df1a/apps/backend/src/main.helpers.ts#L44-L52) ([line 51](https://github.com/EUDIPLO/eudiplo/blob/f57df4ff798d67923770cfde241530b32f04df1a/apps/backend/src/main.helpers.ts#L51), `app.useBodyParser("json", { limit: "10mb" })`) refuses the body before the request reaches the controller. The error arrives at the global [`AllExceptionsFilter`](https://github.com/EUDIPLO/eudiplo/blob/f57df4ff798d67923770cfde241530b32f04df1a/apps/backend/src/all-exceptions.filter.ts#L92-L101) as a `BadRequestException`, and the filter writes the exception's own body (`message`, `error: "Bad Request"`) next to `statusCode`, `timestamp` and `path`.

The mapping the specification asks for exists, but only behind the parser. The error handler of [`Oid4vciController.credential`](https://github.com/EUDIPLO/eudiplo/blob/f57df4ff798d67923770cfde241530b32f04df1a/apps/backend/src/issuer/issuance/oid4vci/oid4vci.controller.ts#L95-L124) wraps the errors of the credential request that are not credential errors already, server errors or access token errors into `new CredentialRequestException("invalid_credential_request", err.message)` ([lines 119 to 123](https://github.com/EUDIPLO/eudiplo/blob/f57df4ff798d67923770cfde241530b32f04df1a/apps/backend/src/issuer/issuance/oid4vci/oid4vci.controller.ts#L119-L123), with the comment "Wrap other errors according to OID4VCI spec Section 8.3.1.2"). A body that does not parse never gets there.

The deferred credential and notification endpoints of the same controller sit behind the same parser, so a malformed JSON body there should get the same generic answer. That is from reading the code; the suite has only exercised the credential endpoint.

At the observed revision `7586139` the code is the same, at other line numbers ([main.helpers.ts line 27](https://github.com/EUDIPLO/eudiplo/blob/7586139b2de610464390a8ce2896a097b4810541/apps/backend/src/main.helpers.ts#L27), [all-exceptions.filter.ts lines 44 to 50](https://github.com/EUDIPLO/eudiplo/blob/7586139b2de610464390a8ce2896a097b4810541/apps/backend/src/all-exceptions.filter.ts#L44-L50), [oid4vci.controller.ts lines 111 to 115](https://github.com/EUDIPLO/eudiplo/blob/7586139b2de610464390a8ce2896a097b4810541/apps/backend/src/issuer/issuance/oid4vci/oid4vci.controller.ts#L111-L115)).

## Suggested fix

Answer a body-parser failure on the wallet-facing OpenID4VCI routes (`issuers/:tenantId/vci/*`) in the format of the endpoint: `invalid_credential_request` at the credential and deferred credential endpoints, `invalid_notification_request` at the notification endpoint. Two ways would do:

- an exception filter for these routes in front of `AllExceptionsFilter` that turns the parser's 400 into the endpoint's error response, or
- reading these bodies as text and parsing them in the controller, as the encrypted requests already are, so that the existing wrapping applies.

The parser's message ("Unterminated string in JSON at position …") can go into `error_description`.

## To reproduce

With [eudi-pcaf](https://github.com/cre8/eudi-pcaf), on branch `fcaf-2026-12-coverage` until [pull request 89](https://github.com/cre8/eudi-pcaf/pull/89) is merged:

```bash
EUDIPLO_PORT=3228 docker compose --env-file adapters/issuer-eudiplo/reference.env -p eudi-pcaf-fix -f adapters/eudiplo/docker-compose.yml up -d --wait
EUDIPLO_PORT=3228 pnpm eudi-pcaf issuer run --adapter eudiplo --ics adapters/issuer-eudiplo/ics.yaml --only PP_WS_SH_Encoding_001_UF,PP_WS_SH_Encoding_006_UF
```

Step 1 of `PP_WS_SH_Encoding_001_UF` and step 3 of `PP_WS_SH_Encoding_006_UF` fail. The exchange is in `artifacts/PP_WS_SH_Encoding_001_UF/SD+PA/step-1/` of the report. To run against the current `main` image instead of the reference image, replace `--env-file adapters/issuer-eudiplo/reference.env` with `EUDIPLO_IMAGE=ghcr.io/eudiplo/eudiplo:main` in front of the first command.

Without the suite: send a credential request with a valid access token and DPoP proof, `Content-Type: application/json` and a body that is not valid JSON (for example a valid request body cut off in the middle) to `/issuers/<tenant>/vci/credential`.
