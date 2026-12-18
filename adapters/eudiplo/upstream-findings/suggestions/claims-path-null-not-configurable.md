# Suggestion: take `null` as an element of a claims path in a presentation configuration

**Not a conformance finding.** Which claims paths a Relying Party sends is its choice; no clause of OpenID4VP 1.0
requires a verifier product to be configurable with every path the syntax allows. The suite does not run the two test
cases that need such a path against EUDIPLO (`RP_WS_DM_IdentifyingData_015a`, `_017a_UF`: NOT APPLICABLE, ICS RP.P.22
No). Observed against `ghcr.io/eudiplo/eudiplo:main` (`11.2.0-main.387d4bd`, revision
`387d4bdf20a0646c3d3dc4f9d2c10c2e927f3e11`) on 2026-12-18.

## What EUDIPLO does

`POST /api/verifier/config` with the claims path `["nationalities", null]` is answered with HTTP 400:

```json
{ "message": "Validation failed", "errors": [{ "path": ["dcql_query", "credentials", 0, "claims", 0, "path", 1], "message": "Invalid input", "code": "invalid_union" }] }
```

The path `["nationalities", 0]` is taken, and a presentation for it is evaluated correctly (`RP_WS_DM_IdentifyingData_014a`
and `_016a_UF` pass).

## Why it is only a suggestion

OpenID4VP 1.0 section 7: "A claims path pointer MUST be a non-empty array of strings, nulls and non-negative integers."
That defines what a path may hold, and binds a wallet that receives one; it does not oblige a verifier to offer every
form to its operators.

## Suggestion

`ClaimsQuerySchema` (`apps/backend/src/verifier/presentations/schemas/presentation-config.schema.ts`, line 119) types the
path as `z.array(z.union([z.string(), z.number()]))`. The evaluation already handles `null`: `selectClaimValues`
(`apps/backend/src/verifier/presentations/domain/dcql-claim-policy.ts`, line 360) selects every element of an array for
it, and the claim schema of the issuer side takes `z.null()` in a path. Adding `z.null()` to the union (and to the
`path: string[]` type of `DcqlClaimQuery`) would let an operator request all elements of an array, for example every
nationality. `sdJwtRequiredClaimKeys` would then have to leave such a path to `evaluateClaimSelection`, since a `null`
has no key in the list the SD-JWT library compares with.
