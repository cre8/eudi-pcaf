# An mdoc `vp_token` entry with characters outside the base64url alphabet is accepted

Draft, not reported yet. Found by the RP suite on 2026-12-18 against `ghcr.io/eudiplo/eudiplo:main`
(`11.2.0-main.387d4bd`, revision `387d4bdf20a0646c3d3dc4f9d2c10c2e927f3e11`). `RP_WS_SH_Encoding_011_UF` step 1 fails
in both flows (redirects with `direct_post.jwt`, W3C Digital Credentials API with `dc_api.jwt`).

Basis: RFC 4648, through OpenID4VP 1.0. OpenID4VP Appendix B.2.5: "The VP Token contains the base64url-encoded
`DeviceResponse` CBOR structure". OpenID4VP section 2 defines base64url as the URL-safe base64 encoding without padding
of RFC 7515 section 2, which is the encoding of RFC 4648 section 5. RFC 4648 section 3.3: "Implementations MUST reject
the encoded data if it contains characters outside the base alphabet when interpreting base-encoded data, unless the
specification referring to this document explicitly states otherwise." Neither OpenID4VP nor RFC 7515 states
otherwise. OpenID4VP section 8.6: "If any of the checks pertaining to the VP Token or the overall response fails, the
VP Token MUST be rejected."

Note for the report: this is a strictness finding, not a security report. The characters are skipped, the bytes that
remain are the valid DeviceResponse, and EUDIPLO verifies it in full (issuer signature, device signature over the
session transcript, validity, status, trust). The MUST is the one of RFC 4648; OpenID4VP has no sentence of its own
on characters outside the alphabet, so a maintainer may rate it low.

## What happens

The request is the one of `default_query_pid` in mdoc format (a DCQL query with the credential query `pid`, format
`mso_mdoc`, doctype `eu.europa.ec.eudi.pid.1`). The decrypted payload of the Authorization Response is valid except
that the base64url text of the DeviceResponse has the two characters `*!` inserted in its middle (2722 characters, at
offsets 1360 and 1361, in the run of the redirect flow):

```json
{ "vp_token": { "pid": ["o2ZzdGF0dXMAZ3ZlcnNpb25jMS4waWRvY3VtZW50c4GjZ2RvY1R5cGV3ZXUu…*!…"] } }
```

Without the two characters the text decodes to the valid DeviceResponse (2040 bytes, the file
`presentation.device-response.cbor` of the run). EUDIPLO answers the POST to `/presentations/<id>/oid4vp` with HTTP
200 and a `redirect_uri`, the session is `completed` with `outcome.result: "success"`, and it releases the attributes
of the presentation (`family_name`, `given_name`, `birth_date`).

## Why

`MdocverifierService.verify` (`apps/backend/src/verifier/presentations/credential/mdocverifier/mdocverifier.service.ts`,
line 161) decodes the entry with Node's `Buffer`:

```ts
const uint8Array = Buffer.from(vp, "base64url");
const deviceResponse = DeviceResponse.decode(uint8Array);
```

`Buffer.from` with a base64 encoding never throws; it skips every character that is not in the alphabet:

```js
Buffer.from("AQ*!ID", "base64url"); // <Buffer 01 02 03>, the same as for "AQID"
```

Nothing before this call tests the alphabet (`ParseAuthorizationResponse.execute` only requires every presentation to
be a string). The same call is in two more places of the file (lines 612 and 767), on error paths only.

## Suggested fix

Test the entry before it is decoded and refuse it like any other malformed presentation, for example

```ts
if (!/^[A-Za-z0-9_-]+$/.test(vp)) throw new Error("mDOC presentation is not base64url");
```

or decode it with a strict decoder (`base64url.decode` of `jose`, which `oid4vp.service.ts` already imports, throws on
such input).

## To reproduce

```bash
EUDIPLO_IMAGE=ghcr.io/eudiplo/eudiplo:main docker compose -f adapters/eudiplo/docker-compose.yml up -d --wait
```

```bash
pnpm eudi-pcaf run --adapter eudiplo --only RP_WS_SH_Encoding_011_UF
```

Step 1 fails with the reason `attributes were released`. The decrypted `vp_token` is in
`artifacts/RP_WS_SH_Encoding_011_UF/<flow>/step-1/wallet-evidence.json` (`vpToken`), the encrypted response next to it
(`response.form.json`, `response.data.json`), and EUDIPLO's session in `rp-result.json`.
