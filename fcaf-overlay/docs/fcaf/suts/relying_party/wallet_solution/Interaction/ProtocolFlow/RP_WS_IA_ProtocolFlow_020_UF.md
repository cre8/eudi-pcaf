# RP_WS_IA_ProtocolFlow_020_UF

## Objective

Record how the Relying Party handles an Authorization Response that carries the `state` of another of its open transactions.

## References

- [OpenID4VP] section 5.2, 14.3.2
- [CIR 2024/2982 amended] Article 5(1), 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-05, clause 6.4.1 OIDFVP-HAIP-REDIRECTS-01

## Profile applicability

- Relying Party requests credentials in IETF SD-JWT VC format.
- Relying Party supports presentations via redirects.

## EUDI-wallet relevancy

EUDI_generic | EUDI_undefined

## Technology

- Presentation of a credential in IETF SD-JWT VC format.
- Presentation via redirects with response mode `direct_post.jwt`.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001a` passed in the same environment.
4. The requests of the Relying Party via redirects carry a `state`.

## Test Scenario

1. Start a presentation for `default_query_pid` via redirects (transaction T1) and record the `state` of its request. Send no response for T1.
2. Perform a presentation for `default_query_pid` via redirects (transaction T2) in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response, posted to the `response_uri` of T2 and encrypted to the key of T2, that is valid except that its decrypted payload carries the `state` of T1, another transaction of the Relying Party that is still open, instead of the `state` of T2.

## Expected results

1. The request of T1 is retrieved; it carries a `state`, and an encryption key in its `client_metadata`.
2. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.

## Comments

Informational (catalogue section 8.12). `RP_WS_IA_ProtocolFlow_013_UF` sends a random `state`; here the value is one the Relying Party issued itself and still expects, for T1. The presentation is bound to the `nonce` of T2, posted to the `response_uri` of T2 and encrypted to the key of T2.

[OpenID4VP] section 14.3.2 says the Verifier "SHOULD protect its Response URI from inadvertent requests by checking that the value of the received state parameter corresponds to a recent Authorization Request"; the `state` of T1 is the value of a recent Authorization Request, so a Relying Party that identifies the transaction by its `response_uri`, `nonce` and encryption key and accepts follows the sentence. Section 5.3 requires the Verifier to "check that the same state value is returned in the Authorization Response" only when a presentation without holder binding is requested, and `default_query_pid` requires holder binding. No clause read requires the rejection, so the outcome is recorded; a Relying Party that compares the `state` with that of the transaction rejects.

A Relying Party whose requests carry no `state` does not meet the precondition, and the test case does not apply to it.
