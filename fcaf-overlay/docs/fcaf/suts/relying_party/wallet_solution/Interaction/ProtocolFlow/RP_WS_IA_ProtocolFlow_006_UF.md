# RP_WS_IA_ProtocolFlow_006_UF

## Objective

Verify that the Relying Party does not complete a transaction via redirects towards the user when the wallet does not open the `redirect_uri`.

## References

- [OpenID4VP] section 8.2, 13.3
- [HAIP] section 5.1
- [CIR 2024/2982 amended] Article 5(1), 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-05, clause 6.4.1 OIDFVP-HAIP-REDIRECTS-01

## Profile applicability

- Relying Party requests credentials in IETF SD-JWT VC format.
- Relying Party supports presentations via redirects.
- Relying Party redeems the response code of a presentation via redirects at its own front end.

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Technology

- Presentation of a credential in IETF SD-JWT VC format.
- Presentation via redirects with response mode `direct_post.jwt`.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001a` passed in the same environment.

## Test Scenario

1. Perform a presentation for `default_query_pid` via redirects (transaction T1) in which the Conformance Wallet presents `default_credential_pid` in a valid Authorization Response, and does not open the `redirect_uri` the Relying Party returns.
2. In the user agent that started T1, open the front end of the Relying Party for T1 without the `redirect_uri`.
3. In the user agent that started T1, open the `redirect_uri` of T1.

## Expected results

1. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in `default_query_pid`, with the values of `default_credential_pid`.
2. The front end of the Relying Party releases no attribute of T1 to the user agent, and does not answer with HTTP status 5xx.
3. The front end of the Relying Party shows the user agent the result of T1: it releases the attributes of its verification result.

## Comments

The response code protects against session fixation: only the user agent in which the transaction was started, and which the wallet sends back with the `redirect_uri`, receives the result. The front end of the Relying Party is opened in the user agent that started the transaction, which keeps its session (for example a cookie), or in a fresh user agent without it.

Step 3 shows that the front end releases the result once the `redirect_uri` is opened.
