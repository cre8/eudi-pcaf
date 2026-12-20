# RP_WS_SM_TrustMechanisms_009a_UF

## Objective

Verify that the Relying Party rejects a PID in SD-JWT VC format signed under a trust anchor whose certificate has expired or is not yet valid.

## References

- [ARF] Annex 2, OIA_15a
- [SD-JWT VC draft-28] section 2.5
- [HAIP] section 6.1.1
- [RFC5280] section 6.1
- [ETSI TS 119 602]
- [RFC5280] section 6.1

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

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that it is issued by `PP-E`, whose PID/Issuance anchor certificate has expired.
2. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that it is issued by `PP-F`, whose PID/Issuance anchor certificate becomes valid only one day after the test environment was set up.

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

In both steps the signing certificate of the PID is within its validity period and validly issued under the anchor that `TL-PID` lists for the PID Provider; the validity period of the anchor certificate is the only defect. [RFC5280] section 6.1.3 (a)(2) requires of a certificate of the path that "The certificate validity period includes the current time", and the trust anchor information of section 6.1.1 (d) is taken from a certificate whose validity period the list publishes with it. Step 2 needs a test environment that was set up less than one day before the step runs: the test PKI is made at the start of a run.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
