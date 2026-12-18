# AP_WS_MS_Metadata_010

## Objective

Verify that `nonce_endpoint` is advertised and returns a `c_nonce` with `Cache-Control: no-store`, and that the new `c_nonce` values it returns show no order by which they could be predicted.

## References

- [OpenID4VCI] section 7.2
- [HAIP] section 4.1
- [CIR 2024/2982 amended] Article 4(1), Annex I clause 4.1 GEN-REQ-4.1-02, GEN-REQ-4.1-04

## Profile applicability

- Category: PID Provider, QEAA, PuB-EAA, non-qualified EAA Provider (which rulebooks)

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Technology

- OpenID4VCI
- HAIP

## Preconditions

1. The Provider is enrolled by the Test Registrar (issuer catalogue section 3.3): its credential signer under the entity of its category (`QP-T` with a granted qualified EAA service on `TL-QEAA`, `PB-T` on `TL-PUB`, or `EP-T` under the rulebook anchor `CA-EP-T`), its status list signer under the revocation anchor of the entity of its category, its access and registration certificates.
2. The Provider is configured as `default_configuration_PP_1` (section 3.5) and trusts `TL-WP` for Wallet Providers.
3. Wallet Unit `CW-1` of `WP-A` (section 3.4): a valid WIA and a valid KA with `iso_18045_high`, neither revoked.
4. The adapter can create an offer for `SUBJ-1` (ICS-17).

## Test Scenario

1. The Conformance Wallet runs `SCN-M`: it takes the Credential Issuer identifier from an offer the adapter creates, fetches the Credential Issuer metadata from `/.well-known/openid-credential-issuer` inserted before the path of that identifier, once as JSON and once with `Accept: application/jwt`, the metadata of every Authorization Server it names, sends ten requests to the nonce endpoint, and fetches `/.well-known/openid-configuration` under the identifier as a probe.

## Expected results

1. The captured artifact passes `metadata-nonce-endpoint` (`nonce_endpoint` is an https URL; each of the ten requests is answered HTTP 200 with the media type `application/json`, `Cache-Control: no-store` and a `c_nonce`; where eight or more of the values are distinct, the parts in which they differ are not all numbers in ascending or descending order within a range of 2^32; a value returned again, values in order over a wider range, and how many bits the differing part of a value can hold, are recorded).

## Comments

OpenID4VCI 1.0 section 7.2: "It is at the discretion of the Credential Issuer when to return a new challenge value as opposed to the one returned in the previous request. New challenge values MUST be unpredictable." A `c_nonce` returned again is therefore no failure and is counted in the check (issuer catalogue section 8.7); until then the test case sent two requests and failed equal values.

Unpredictability cannot be proven from outside. What fails is evidence of the opposite: values that differ only in a number that grows or falls from one answer to the next, as a counter or a clock gives them. The order is judged from eight distinct values on: eight random values are in order with a probability of 2/8!, about 1 in 20 000. It fails only where the whole series lies within a range of 2^32, which ten answers of a counter or of a clock do: a time-ordered value with a random part (a timestamp followed by a MAC, a UUID version 7 written without hyphens) is in order as well, over a wider range, and the order alone does not show that its random part can be predicted, so it is recorded. The specification names no size for a `c_nonce`; a differing part that can hold fewer than 128 bits is noted in the check.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `Q` (`P-Q`), `PB` (`P-PB`), `E` (`P-E`).
