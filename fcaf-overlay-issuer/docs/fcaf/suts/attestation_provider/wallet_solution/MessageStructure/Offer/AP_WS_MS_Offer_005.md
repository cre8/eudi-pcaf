# AP_WS_MS_Offer_005

## Objective

Verify that the link that carries a credential offer has exactly one of `credential_offer` and `credential_offer_uri`, and that a `credential_offer_uri` uses the https scheme; and record the scheme of the link.

## References

- [OpenID4VCI] sections 4.1 and 12.1
- [HAIP] section 4.2
- [CIR 2024/2982 amended] Article 4(1), Annex I clause 4.1 GEN-REQ-4.1-02, GEN-REQ-4.1-06, clause 4.3 ISS-CRED-OFFER-4.3-01

## Profile applicability

- Category: PID Provider, QEAA, PuB-EAA, non-qualified EAA Provider (which rulebooks)
- Formats issued per credential configuration: SD-JWT VC, mdoc. A PID Provider issues both (PID_02).
- Grants: pre-authorized code (with or without `tx_code`), authorization code. How the adapter authenticates the test subject.

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Technology

- OpenID4VCI
- SD-JWT VC

## Preconditions

1. The Provider is enrolled by the Test Registrar (issuer catalogue section 3.3): its credential signer under the entity of its category (`QP-T` with a granted qualified EAA service on `TL-QEAA`, `PB-T` on `TL-PUB`, or `EP-T` under the rulebook anchor `CA-EP-T`), its status list signer under the revocation anchor of the entity of its category, its access and registration certificates.
2. The Provider is configured as `default_configuration_PP_1` (section 3.5) and trusts `TL-WP` for Wallet Providers.
3. Wallet Unit `CW-1` of `WP-A` (section 3.4): a valid WIA and a valid KA with `iso_18045_high`, neither revoked.
4. The adapter can create an offer for `SUBJ-1` (ICS-17).

## Test Scenario

1. Per variant:
    - `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`: The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format, pre-authorized code flow, by value (`credential_offer`). `CW-1` resolves it and fetches the Credential Issuer metadata of its `credential_issuer`, without redeeming the offer.
    - `SD+AC+Q`, `SD+AC+PB`, `SD+AC+E`: The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format, authorization code flow with PAR and PKCE, by value (`credential_offer`). `CW-1` resolves it and fetches the Credential Issuer metadata of its `credential_issuer`, without redeeming the offer.
2. Per variant:
    - `SD+PA+Q`, `SD+PA+PB`, `SD+PA+E`: The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format, pre-authorized code flow, by reference (`credential_offer_uri`). `CW-1` resolves it, fetching `credential_offer_uri`, and fetches the Credential Issuer metadata of its `credential_issuer`, without redeeming the offer.
    - `SD+AC+Q`, `SD+AC+PB`, `SD+AC+E`: The adapter creates a credential offer for `SUBJ-1` and the attestation configuration in SD-JWT VC format, authorization code flow with PAR and PKCE, by reference (`credential_offer_uri`). `CW-1` resolves it, fetching `credential_offer_uri`, and fetches the Credential Issuer metadata of its `credential_issuer`, without redeeming the offer.

## Expected results

1. The captured artifact passes `offer-link` (the offer link carries exactly one of the query parameters `credential_offer` and `credential_offer_uri`; `credential_offer` is a JSON object, `credential_offer_uri` an https URL; the scheme of the link is recorded).
2. The captured artifact passes `offer-link` (the offer link carries exactly one of the query parameters `credential_offer` and `credential_offer_uri`; `credential_offer` is a JSON object, `credential_offer_uri` an https URL; the scheme of the link is recorded).

## Comments

OpenID4VCI 1.0 section 4.1: "The Credential Offer contains a single URI query parameter, either `credential_offer` or `credential_offer_uri`"; `credential_offer` "MUST NOT be present when the `credential_offer_uri` parameter is present", and the reverse; `credential_offer_uri` is "a URL using the https scheme". The link is the offer as the adapter hands it to the Conformance Wallet. Where the adapter hands over the `credential_offer_uri` itself and no link, the check passes on that URL and says so.

The scheme of the link is recorded in the detail of the check and has no verdict: OpenID4VCI 1.0 section 12.1 leaves the Credential Offer Endpoint to the Wallet and registers `openid-credential-offer://` (Appendix G.7.1); HAIP 1.0 section 4.2 says that `haip-vci://` "MAY be supported" and that "Implementations MAY support other ways to invoke Wallets". The FCAF test cases `WS_AP_IA_Engagement_007a` and `_007b` invoke a wallet through `haip-vci://` and `eu-eaa-offer://`; no specification has a Provider use one of them.

`AP_WS_MS_Offer_002` checks that the `credential_offer_uri` is fetched over https with HTTP 200 and `application/json`.

Variants (issuer catalogue section 2.3), each executed when the Provider's ICS puts it in the profiles named: `SD+PA+Q` (`P-Q`, `P-SD`, `P-PA`), `SD+AC+Q` (`P-Q`, `P-SD`, `P-AC`), `SD+PA+PB` (`P-PB`, `P-SD`, `P-PA`), `SD+AC+PB` (`P-PB`, `P-SD`, `P-AC`), `SD+PA+E` (`P-E`, `P-SD`, `P-PA`), `SD+AC+E` (`P-E`, `P-SD`, `P-AC`).
