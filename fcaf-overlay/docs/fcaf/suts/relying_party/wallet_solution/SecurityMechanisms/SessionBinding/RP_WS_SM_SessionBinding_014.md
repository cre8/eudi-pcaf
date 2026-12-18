# RP_WS_SM_SessionBinding_014

## Objective

Record how the Relying Party handles a presentation in SD-JWT VC format whose KB-JWT was issued within the freshness window `T_kb`, half of `T_kb` before the presentation.

## References

- [RFC9901] section 7.3
- [OpenID4VP] section 14.1.2
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-05

## Profile applicability

- Relying Party requests credentials in IETF SD-JWT VC format.

## EUDI-wallet relevancy

EUDI_generic | EUDI_undefined

## Technology

- Presentation of a credential in IETF SD-JWT VC format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001a` passed in the same environment.

## Test Scenario

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that the `iat` claim of its KB-JWT is set to the current time minus half of `T_kb`.

## Expected results

1. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.

## Comments

Informational (catalogue section 8.7): [RFC9901] section 7.3 step 5e has the Verifier check that the creation time of the KB-JWT "is within an acceptable window" and leaves the window to it; the Relying Party declares its width (`T_kb`, ICS RP.P.6). A KB-JWT half as old as `T_kb` lies inside that width. It is, however, older than the request whose nonce it carries, and for a transaction lifetime shorter than half of `T_kb` older than the transaction itself. A Relying Party that also requires the KB-JWT to be issued after its request refuses it, and no specification forbids that, so the outcome is recorded: an acceptance shows that the window reaches back at least half of `T_kb`. The valid presentations of the other test cases carry a KB-JWT issued at the moment of the presentation, and `RP_WS_SM_SessionBinding_016_UF` presents one beyond the window.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
