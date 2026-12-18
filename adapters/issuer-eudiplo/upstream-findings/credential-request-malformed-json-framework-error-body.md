# Credential request with malformed JSON is answered with the framework's error body instead of `invalid_credential_request`

Draft, not reported yet. Found by the issuer suite on 2026-12-18 against
`ghcr.io/eudiplo/eudiplo@sha256:ab07b8101f19debaa1382a75202101cdd82d1698947c04efd4e8d9ccb862ee02`
(`10.0.0-main.7586139`, revision `7586139b2de610464390a8ce2896a097b4810541`). `PP_WS_SH_Encoding_001_UF` step 1 and
`PP_WS_SH_Encoding_006_UF` step 3 fail in `SD+PA`, and so do their Attestation Provider forms
`AP_WS_SH_Encoding_001_UF` and `AP_WS_SH_Encoding_006_UF` in `SD+PA+Q`, `SD+PA+PB` and `SD+PA+E`. The code paths named
below read the same on `main` at `7f7e557` (read, not run).

Basis: OpenID4VCI 1.0 section 8.3.1.2 (minor). The request is refused with HTTP 400 and no credential is issued; only
the error response differs from the one the section defines.

## What happens

Pre-authorized code flow for `pid-sd-jwt-vc`. The token request and the nonce request succeed. The credential request
carries a valid DPoP-bound access token, a valid DPoP proof and `Content-Type: application/json`; its body is the JSON
of a valid credential request cut off after half of its characters (inside the string of the `jwt` key proof), and
nothing else about the request is wrong:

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

The `error` member is the reason phrase of the HTTP status, as NestJS writes it into the body of its own
`BadRequestException`, not an error code. The same endpoint answers a credential request sent as `text/plain` with
`{"error":"invalid_credential_request", …}` (`PP_WS_SH_Encoding_001_UF` step 2), so a wallet gets two different error
formats for two malformed requests.

## What the specification says

OpenID4VCI 1.0 section 8.3.1: "When the Credential Request is invalid or unauthorized, the Credential Issuer constructs
the error response as defined in this section." Section 8.3.1.2: "For errors related to the Credential Request's
payload, such as issues with type, format, proofs, encryption parameters, or if the request is denied, the specific
error codes from this section MUST be used instead of the generic invalid_request parameter defined in Section 3.1 of
[RFC6750]", with `invalid_credential_request` for a request that "is missing a required parameter, includes an
unsupported parameter or parameter value, repeats the same parameter, or is otherwise malformed".

The description of the `error` parameter in the same section is weaker ("REQUIRED. The error parameter SHOULD be a
single ASCII [USASCII] error code from the following"), and the characters of `Bad Request` are within the set RFC 6749
section 5.2 allows. So the finding is not that a forbidden value is sent: it is that a malformed payload is answered
with no error code of section 8.3.1.2 at all, where the section's first sentence requires one.

## Why

The JSON body parser registered in `configureBodyParsers` (`apps/backend/src/main.helpers.ts`, line 27,
`app.useBodyParser("json", { limit: "10mb" })`) refuses the body before the request reaches the controller. Its error
becomes a NestJS `BadRequestException`, which `AllExceptionsFilter` (`apps/backend/src/all-exceptions.filter.ts`,
line 44) writes with the exception's own body (`message`, `error: "Bad Request"`).

The mapping the specification asks for exists, but only behind the parser: `Oid4vciController.credential`
(`apps/backend/src/issuer/issuance/oid4vci/oid4vci.controller.ts`, lines 93 to 116) wraps every error of the credential
request that is not one already into `new CredentialRequestException("invalid_credential_request", err.message)`,
with the comment "Wrap other errors according to OID4VCI spec Section 8.3.1.2". A body that does not parse never gets
there. The deferred credential and notification endpoints of the same controller share the parser.

## Suggested fix

Answer a body-parser failure (`entity.parse.failed`, and the other 4xx errors of the parser) on the wallet-facing
OpenID4VCI routes (`issuers/:tenantId/vci/*`) in the format of the endpoint: `invalid_credential_request` at the
credential and deferred credential endpoints, the endpoint's own code at the notification endpoint. A filter for these routes in front of `AllExceptionsFilter`, or reading these bodies as
text and parsing them in the controller as the encrypted requests are, would both do. The parser's message
("Unterminated string in JSON at position …") may go into `error_description`; it stays within the characters section
8.3.1.2 allows.

## To reproduce

```bash
EUDIPLO_PORT=3228 docker compose --env-file adapters/issuer-eudiplo/reference.env -p eudi-pcaf-fix -f adapters/eudiplo/docker-compose.yml up -d --wait
```

```bash
EUDIPLO_PORT=3228 pnpm eudi-pcaf issuer run --adapter eudiplo --ics adapters/issuer-eudiplo/ics.yaml --only PP_WS_SH_Encoding_001_UF,PP_WS_SH_Encoding_006_UF
```

Step 1 of `PP_WS_SH_Encoding_001_UF` and step 3 of `PP_WS_SH_Encoding_006_UF` fail; the exchange is in
`artifacts/PP_WS_SH_Encoding_001_UF/SD+PA/step-1/` of the report.
