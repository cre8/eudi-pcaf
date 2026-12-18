# Status List Token (CWT) whose protected header repeats a label is used

Draft, not reported yet. Found by the Relying Party suite on 2026-12-18 against `ghcr.io/eudiplo/eudiplo:main`
(revision `387d4bdf20a0646c3d3dc4f9d2c10c2e927f3e11`, `@owf/mdoc` 0.11.0, `@owf/cose` 0.9.0,
`@owf/token-status-list` 0.9.0). `RP_PP_SM_Revocation_023b_UF` fails in both flows (redirect and DC API), and so do its
attestation forms `RP_AP_SM_Revocation_023bQ_UF`, `_023bPB_UF` and `_023bE_UF`. The JWT form
(`RP_PP_SM_Revocation_023a_UF`: a header with `alg` twice, a payload with `sub` twice) passes.

Basis: confirmed (RFC 9052 section 3), the requirement of EUDIPLO/eudiplo#1649, which
[EUDIPLO/eudiplo#1660](https://github.com/EUDIPLO/eudiplo/pull/1660) fixed for the presented mDOC. No security report:
in the token of the test case both entries of the repeated label hold the same value, the signature covers the bytes
as served and verifies, and the status it reports is the right one. What a token with two different values for a label
leads to was not tested, so this text makes no statement about it.

RFC 9052 section 3: "Labels in each of the maps MUST be unique. When processing messages, if a label appears multiple
times, the message MUST be rejected as malformed."

A Status List Token in CWT format is a COSE message (Token Status List, draft-ietf-oauth-status-list-20, section 5.2;
RFC 8392 section 7), so the sentence applies to its headers. Token Status List section 8.3 after step 7: "If any of
these checks fails, no statement about the status of the Referenced Token can be made and the Referenced Token SHOULD
be rejected." Without a statement about the status, a PID is not accepted ([ARF] Annex 2, VCR_14), and EUDIPLO rejects
the other attestations too (it declares `Reject` for ICS item RP.R.2).

## What happens

The presented PID (mdoc) is valid and its MSO references a status list at the suite's Test Status Provider. The
provider serves, as `application/statuslist+cwt`, a COSE_Sign1 that is signed by the listed Status Issuer, holds the
value 0x00 at the credential's index and differs from the valid token in the protected header only, which is a map of
four entries with the label 1 (`alg`) at the start and at the end:

```text
d2 84                                  # tag 18, array(4)
   59 022a                             # protected, bstr(554)
      a4                               #   map(4)
         01 26                         #     1 (alg): -7 (ES256)
         10 78 1a 6170706c…2b637774    #     16 (typ): "application/statuslist+cwt"
         18 21 59 0203 308201ff…       #     33 (x5chain): signer certificate
         01 26                         #     1 (alg): -7 (ES256), again
   a0                                  # unprotected, map(0)
   58 a5 a6 01 74 …                    # payload (claims of the valid token)
   58 40 …                             # signature over these bytes
```

The valid token has the same header as `a3` without the last two bytes. EUDIPLO fetches the token (one request, HTTP
200), answers the Authorization Response with HTTP 200, and the session is `completed` with the attributes of the PID.

## Why

The decoder keeps the last entry of a map that repeats a key, which is why #1660 added
`assertUniqueDeviceResponseMapKeys` (`apps/backend/src/verifier/presentations/credential/mdocverifier/cbor-map-keys.ts`)
and calls it on the bytes of the presentation in `MdocverifierService` (`mdocverifier.service.ts`, line 165 at
`387d4bd`). The check walks the DeviceResponse only. The status list of the MSO is fetched afterwards:
`StatusListVerifierService.getStatusListCwt` (`apps/backend/src/trust/status-list-verifier.service.ts`, line 694)
decodes the bytes with `StatusListCwt.fromToken` to limit the size of the list and hands them to `@owf/mdoc`
(`verifyStatusListToken`), which decodes them again with the same decoder and verifies the signature over the
protected header as served. Neither place looks for a repeated key, so the token is used.

## Suggested fix

In `getStatusListCwt`, next to `StatusListCwt.fromToken(token)`: run the exported `assertUniqueCborMapKeys` of
`cbor-map-keys.ts` over the token, over its protected header and over its payload (the last two are plain byte strings
that hold encoded CBOR, which the walk enters only under tag 24; `assertUniqueCoseMapKeys` in that file does this for
the COSE messages of a DeviceResponse) and throw `InvalidStatusListTokenError` for a `MalformedCborError`, which
rejects the credential in every revocation mode. The identifier list path (`getIdentifierList`, `IdentifierListCwt.fromToken`) decodes a
COSE_Sign1 the same way; the suite has no test case for a repeated label there, so it was not observed. The lasting
place for the check is the decoder of `@owf/cose`, which would cover every COSE message.

## To reproduce

```bash
EUDIPLO_IMAGE=ghcr.io/eudiplo/eudiplo:main docker compose -f adapters/eudiplo/docker-compose.yml up -d --wait
```

```bash
pnpm eudi-pcaf run --adapter eudiplo --only RP_PP_SM_Revocation_023b_UF
```

The step fails with the reason `PID without reliable status: attributes were released`. The served token
(`status-list.cwt`), the valid one it was derived from (`status-list.valid.cwt`), the presentation and EUDIPLO's session
(`rp-result.json`) are under `artifacts/RP_PP_SM_Revocation_023b_UF/<flow>/step-1/` of the report.
