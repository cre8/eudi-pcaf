# A `vp_token` entry that is a string instead of an array is accepted

Draft, not reported yet. Found by the RP suite on 2026-12-18 against
`ghcr.io/eudiplo/eudiplo@sha256:2d3c0c2c15ce0618fddec30f2a1c70a401968ab2b87443e0a36b0556312f94f5`
(`11.2.0-main.387d4bd`, revision `387d4bdf20a0646c3d3dc4f9d2c10c2e927f3e11`). `RP_WS_SH_Encoding_010a_UF` step 1 fails
in both flows (redirects with `direct_post.jwt`, W3C Digital Credentials API with `dc_api.jwt`). The two other steps of
the test case pass: an entry that is an empty array, and an array that holds a JSON object instead of the SD-JWT VC
string, are refused with HTTP 400. `RP_WS_SH_Encoding_010b_UF`, the same test case for a credential in mdoc format,
fails in the same step in both flows and passes the other two: it is the same defect, because the shape of the entry
is parsed before the credential format matters.

Basis: OpenID4VP 1.0. Section 8.1: "`vp_token`: REQUIRED. This is a JSON-encoded object containing entries where the
key is the `id` value used for a Credential Query in the DCQL query and the value is an array of one or more
Presentations that match the respective Credential Query." Section 8.6: "Verifiers MUST validate the VP Token in the
following manner:", first item "Validate the format of the VP Token as defined in Section 8.1.", and "If any of the
checks pertaining to the VP Token or the overall response fails, the VP Token MUST be rejected."

Note for the report: this is a strictness finding, not a security report. The presentation in the entry is the valid
one and EUDIPLO verifies it in full (signature, key binding, `nonce`, audience, status, trust); only the JSON shape of
the entry differs from section 8.1. The tolerance is deliberate (the doc comment of the use case says so and a unit
test pins it), so the report should ask whether it is still wanted: a single presentation per entry is the shape of
OpenID4VP drafts from before the entries became arrays, and OpenID4VP 1.0 defines the array only.

## What happens

The request is the one of `default_query_pid` (a DCQL query with the credential query `pid`, format `dc+sd-jwt`, no
`multiple`). The decrypted payload of the Authorization Response is valid except for the shape of the entry:

```json
{ "vp_token": { "pid": "eyJhbGciOiJFUzI1NiIsInR5cCI6ImRjK3NkLWp3dCIsIng1YyI6WyJNSUlC…" } }
```

instead of `{ "vp_token": { "pid": ["eyJhbGci…"] } }`. EUDIPLO answers the POST to
`/presentations/<id>/oid4vp` with HTTP 200 and a `redirect_uri`, the session is `completed`, and it releases the
attributes of the presentation (`given_name`, `family_name`, `birthdate`).

The mdoc form is the request `default_query_pid` with the format `mso_mdoc` and the doctype
`eu.europa.ec.eudi.pid.1`; the entry is the base64url-encoded DeviceResponse as a JSON string,

```json
{ "vp_token": { "pid": "o2ZzdGF0dXMAZ3ZlcnNpb25jMS4waWRvY3VtZW50c4GjZ2RvY1R5cGV3ZXUu…" } }
```

and the result is the same: HTTP 200, session `completed`, `family_name`, `given_name` and `birth_date` released.

## Why

`ParseAuthorizationResponse.execute` (`apps/backend/src/verifier/oid4vp/application/parse-authorization-response.ts`,
line 37) leaves the shape to `parseDcqlVpToken` of `@openid4vc/openid4vp` 0.11.0, whose schema takes a non-empty array
or a single presentation for every entry and wraps the single one:

```js
const zVpTokenDcql = z.record(z.string(), z.union([z.tuple([zVpTokenPresentationEntry], zVpTokenPresentationEntry), zVpTokenPresentationEntry]), …);
// parseDcqlVpToken
Array.isArray(presentations) ? presentations : [presentations]
```

EUDIPLO adds a check that every presentation is a string, which is what refuses the object of step 3, but none that the
entry was an array. This code runs for every credential format, before the presentations go to the SD-JWT VC or the
mdoc verifier, so one fix covers both test cases. The doc comment of the method states the behaviour ("Like the library, it accepts a `vp_token`
encoded as a JSON string and a single presentation instead of an array"), and
`parse-authorization-response.spec.ts` has the test "wraps a single presentation in an array".

## Suggested fix

Before the call of the library, refuse a `vp_token` object with an entry that is not an array (HTTP 400, as for the
empty array), and drop the unit test that pins the wrapping. The schema of the library is worth an issue at
`openwallet-foundation-labs/oid4vc-ts` as well: `zVpTokenDcql` is the DCQL schema, for which OpenID4VP 1.0 knows the
array only.

## To reproduce

```bash
EUDIPLO_IMAGE=ghcr.io/eudiplo/eudiplo:main docker compose -f adapters/eudiplo/docker-compose.yml up -d --wait
```

```bash
pnpm eudi-pcaf run --adapter eudiplo --only RP_WS_SH_Encoding_010a_UF,RP_WS_SH_Encoding_010b_UF
```

Step 1 of both fails with the reason `attributes were released`. The decrypted `vp_token` is in
`artifacts/<test case>/<flow>/step-1/wallet-evidence.json` (`vpToken`), the encrypted response next to it
(`response.form.json`, `response.data.json`), and EUDIPLO's session in `rp-result.json`.
