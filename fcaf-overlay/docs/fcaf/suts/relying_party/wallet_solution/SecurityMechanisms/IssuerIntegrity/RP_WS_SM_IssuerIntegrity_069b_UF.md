# RP_WS_SM_IssuerIntegrity_069b_UF

## Objective

Verify that the Relying Party rejects a presentation of a credential in SD-JWT VC format that is returned for a credential query asking for mdoc format.

## References

- [OpenID4VP] section 6.1, 8.1, 8.6
- [CIR 2024/2982 amended] Article 5(2), Annex II point (14) OIDFVP-HAIP-GEN-01, OIDFVP-HAIP-GEN-04

## Profile applicability

- Relying Party requests credentials in ISO/IEC 18013-5 mdoc format.

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Technology

- Presentation of a credential in ISO/IEC 18013-5 mdoc format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001b` passed in the same environment.

## Test Scenario

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents `default_credential_pid` in an Authorization Response that is valid except that the entry of its `vp_token` for the credential query `pid`, which asks for a credential in mdoc format, holds a presentation of `default_credential_pid` in SD-JWT VC format, with a valid KB-JWT for the `nonce` and the audience of the request.

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

The presentation is valid in its own format and bound to the request: a Relying Party that requested that format would accept it. Its format is the only thing that does not match the credential query ([OpenID4VP] section 8.6: the Verifier checks each Presentation "according to the specific Credential Format requested").

The Relying Party need not request credentials in SD-JWT VC format for this test case: the Conformance Wallet returns one unasked.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
