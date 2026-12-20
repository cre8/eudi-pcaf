# Authorization request naming only an unknown credential configuration gets a token for the whole offer

Reported as [EUDIPLO/eudiplo#1847](https://github.com/EUDIPLO/eudiplo/issues/1847) on 2026-12-09. Found by the nightly issuer suite (run
[48213582104](https://github.com/cre8/eudi-pcaf/actions/runs/48213582104)) against `ghcr.io/eudiplo/eudiplo:main` at
`600f2328f9fe287939f86b0615ccc62750afbd7d` (built 2026-12-08). `PP_WS_IA_AuthorizationCode_006_UF` step 1 fails in
`SD+AC`, and so does its Attestation Provider form `AP_WS_IA_AuthorizationCode_006_UF` in `SD+AC+Q`, `SD+AC+PB` and
`SD+AC+E`. It passed on 2026-11-27 (run 46063408773), when the request was rejected at the credential endpoint with
`invalid_credential_request`. The code is unchanged on `main` at `5352953`.

Basis: RFC 9396 section 5 ("The AS MUST refuse to process any unknown authorization details type or authorization
details not conforming to the respective type definition", error `invalid_authorization_details`) and OpenID4VCI 1.0
section 5.1.1 (`credential_configuration_id` identifies an entry of `credential_configurations_supported`). A
regression since #1783 (`5e3d99d`).

## What happens

Authorization code flow with an offer for `pid-sd-jwt`. The wallet's pushed authorization request carries

```json
"authorization_details": [{ "type": "openid_credential", "credential_configuration_id": "does-not-exist" }]
```

and nothing else names a configuration. PAR, the authorization and the token request succeed. The access token carries
`authorization_details` for every configuration of the offer, and the token response returns them to the wallet too,
because the request carried `authorization_details`:

```json
"authorization_details": [{ "type": "openid_credential", "credential_configuration_id": "pid-sd-jwt", "credential_identifiers": ["pid-sd-jwt"] }]
```

The wallet then gets a PID it never asked for. The Credential Issuer silently replaced the configuration the wallet
asked for with a different one.

## Why

`authorizationDetailsForToken` (`apps/backend/src/issuer/issuance/oid4vci/authorization/domain/token-grant-rules.ts`,
line 295) keeps only the requested configurations that the offer contains. When none remain, it returns the offer's
`credentialConfigurationIds` (line 319): "A request that names no offered configuration gets the offer's". Before
#1783 the unknown entry passed through to the token, so the credential endpoint found no configuration and refused the
request. #1783 replaced that with the fallback to the offer, so that a request without a usable entry would not get an
empty list, which had disabled the check.

The interactive authorization endpoint already does what RFC 9396 asks. Since #1784 (`fcb48a4`), it refuses
`authorization_details` that name a configuration outside the offer or an unknown one with
`invalid_authorization_details`
(`apps/backend/src/issuer/issuance/oid4vci/authorization/authorize/interactive-authorization.service.ts`, lines 375 and
392). The PAR and authorization endpoints do not check them, and the token endpoint substitutes the offer.

## Suggested fix

Validate `authorization_details` where the request arrives (PAR and the authorization endpoint), as the interactive
authorization endpoint does. Refuse an `openid_credential` entry whose `credential_configuration_id` is unknown or
outside the offer with `invalid_authorization_details`. The token endpoint then never sees such an entry. Keep the
fallback to the offer only for a request that carries no `authorization_details` at all (a `scope` request).

## To reproduce

```bash
EUDIPLO_IMAGE=ghcr.io/eudiplo/eudiplo:main EUDIPLO_PORT=3228 docker compose -p eudi-pcaf-fix -f adapters/eudiplo/docker-compose.yml up -d --wait
```

```bash
EUDIPLO_PORT=3228 pnpm eudi-pcaf issuer run --adapter eudiplo --ics adapters/issuer-eudiplo/ics.yaml --only PP_WS_IA_AuthorizationCode_006_UF
```
