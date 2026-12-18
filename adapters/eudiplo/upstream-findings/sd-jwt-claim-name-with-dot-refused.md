# SD-JWT VC presentation is refused when a requested claim name contains a `.` (for example a URI)

Draft, not reported yet. Found by the Relying Party suite on 2026-12-18 against `ghcr.io/eudiplo/eudiplo:main`
(`11.2.0-main.387d4bd`, revision `387d4bdf20a0646c3d3dc4f9d2c10c2e927f3e11`). `RP_WS_DM_IdentifyingData_010a` step 1
fails in both flows (redirects and the DC API). The neighbouring test cases pass on the same instance: a claim with a
plain name (`RP_WS_DM_IdentifyingData_009a`), a nested claim (`_005a`, `["age_equal_or_over", "18"]`) and an array element
(`_014a`, `["nationalities", 0]`).

Basis: OpenID4VP 1.0. Section 6.3 on the `path` of a claims query: "The value MUST be a non-empty array representing a
claims path pointer that specifies the path to a claim within the Credential", as section 7 defines it. Section 7.1.1
(processing a claims path pointer for a JSON-based credential): "If the component is a string, select the element in
the respective key in the currently selected element(s)." Section 8.6: "Verifiers MUST validate the VP Token in the
following manner", of which one step is to "Check that the set of Presentations returned satisfies all requirements
defined in the Verifier's request". A claims path element is one key, whatever characters it holds, and RFC 7519
section 4.2 recommends exactly such names for claims that are not registered ("a Public Name or … a
Collision-Resistant Name", in practice a URI).

Note for the report: this is a false rejection, not a security finding. No clause is broken by accepting too much:
EUDIPLO sends a request with this claims path and then refuses the presentation that satisfies it. The base
specification states the semantics of the path as a definition (section 7.1.1 has no MUST of its own); the MUSTs are
those of sections 6.3 and 8.6 that refer to it.

## What happens

The presentation configuration requests one claim, by a claims path with one element:

```json
{
  "credentials": [
    {
      "id": "pid",
      "format": "dc+sd-jwt",
      "meta": { "vct_values": ["urn:eudi:pid:1"] },
      "claims": [{ "path": ["https://rp-conformance.example/claims/membership_number"] }]
    }
  ]
}
```

EUDIPLO takes the configuration (`POST /api/verifier/config`) and signs the query into its request object
unchanged. The wallet presents a valid SD-JWT VC with exactly one disclosure, that of the requested claim:

```json
["PY_NIGo2HTikgvW7N3KeOQ", "https://rp-conformance.example/claims/membership_number", "M-4711"]
```

Its digest is in the `_sd` array of the Issuer-signed JWT, and the KB-JWT carries the `nonce`, `aud` and `sd_hash` of
the transaction. EUDIPLO answers the Authorization Response with HTTP 400, and the session ends `failed`:

```text
error=invalid_request
error_description=Presentation validation failed: Missing required claim keys: https://rp-conformance.example/claims/membership_number
```

## Why

`SdJwtCredentialVerifierFormat.verify`
(`apps/backend/src/verifier/presentations/adapters/sd-jwt-credential-verifier-format.ts`, line 54) passes the requested
claims to the SD-JWT library as `requiredClaimKeys`, which `sdJwtRequiredClaimKeys`
(`apps/backend/src/verifier/presentations/domain/dcql-claim-policy.ts`, line 141) builds by joining the path elements:

```ts
return (claims ?? []).map((claim) => claim.path.join("."));
```

`@sd-jwt/core` 0.25.1 compares these keys with the keys of the disclosed payload (`SdJwtInstance.verify`:
`options.requiredClaimKeys.filter((k) => !keys.includes(k))`), and `listKeys` escapes each key before it joins them
with `.`:

```js
const encodePathSegment = (segment) => segment.replace(/~/g, "~0").replace(/\./g, "~1");
```

The disclosed claim is therefore listed as `https://rp-conformance~1example/claims/membership_number`, the required key
is the unescaped name, and the two never match. Any claim name that contains `.` or `~` is affected, at any depth of
the path. EUDIPLO's own evaluation of the query, `selectClaimValues` in the same file, selects by key
(`Object.hasOwn(current, segment)`) and would find the claim; the request does not get that far. A credential query
with `claim_sets` is not affected, since it passes no `requiredClaimKeys`.

## Suggested fix

Build the required keys with the library's own encoding (`encodePath` of `@sd-jwt/core`, which escapes each element and
joins them), or pass no `requiredClaimKeys` and let `evaluateClaimSelection` decide alone, as it already does for
`claim_sets`: it reports a claim that is not disclosed as missing.

## To reproduce

```bash
EUDIPLO_IMAGE=ghcr.io/eudiplo/eudiplo:main docker compose -f adapters/eudiplo/docker-compose.yml up -d --wait
```

```bash
pnpm eudi-pcaf run --adapter eudiplo --only RP_WS_DM_IdentifyingData_010a
```

Step 1 fails with the reason `the Relying Party answered the Authorization Response with HTTP 400`; the request object,
the credential, the presentation and the session are in
`artifacts/RP_WS_DM_IdentifyingData_010a/<flow>/step-1/` (`request.jwt`, `credential.sd-jwt`, `presentation.sd-jwt`,
`rp-result.json`).
