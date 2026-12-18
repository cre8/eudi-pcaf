# RP_WS_SM_TrustMechanisms_006a_UF

## Objective

Verify that the Relying Party rejects a PID in SD-JWT VC format from a PID Provider that the PID Provider list names without a PID/Issuance service, under an anchor the list publishes only for its PID/Revocation service.

## References

- [ARF] Annex 2, OIA_12, OIA_15a
- [SD-JWT VC draft-28] section 2.5
- [HAIP] section 6.1.1
- [RFC5280] section 6.1
- [ETSI TS 119 602]

## Profile applicability

- Relying Party requests credentials in IETF SD-JWT VC format.

## EUDI-wallet relevancy

EUDI_specific | EUDI_required

## Technology

- Presentation of a credential in IETF SD-JWT VC format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001a` passed in the same environment.

## Test Scenario

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that it is issued by `PP-W`, for which `TL-PID` lists no PID/Issuance service: its anchor `CA-PP-W` appears only under the PID/Revocation service of `PP-W`.

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

The test case stands for a PID Provider whose PID/Issuance service is withdrawn. [ETSI TS 119 602] Annex D gives PID Providers lists no service status, so `TL-PID` cannot mark a service as withdrawn: it leaves the PID/Issuance service of `PP-W` out and keeps its PID/Revocation service. What the Relying Party evaluates is therefore the absence of the service, not a status value. Unlike `PP-A`, `PP-W` has one anchor for both services, so the PID is signed under an anchor the list does publish, for another service.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
