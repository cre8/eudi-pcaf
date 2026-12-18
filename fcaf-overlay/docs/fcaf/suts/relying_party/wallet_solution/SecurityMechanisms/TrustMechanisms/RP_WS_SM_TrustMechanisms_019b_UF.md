# RP_WS_SM_TrustMechanisms_019b_UF

## Objective

Verify that the Relying Party rejects a PuB-EAA in mdoc format signed under an anchor that is trusted for another category, or for none: that of a QTSP with a granted qualified service, or of a CA on no list.

## References

- [ARF] Annex 2, OIA_14, OIA_15, PuBPNot_06
- [ISO/IEC 18013-5] section 9.3.1
- [RFC5280] section 6.1
- [ETSI TS 119 602]
- [ETSI TS 119 612]

## Profile applicability

- Relying Party requests credentials in ISO/IEC 18013-5 mdoc format.
- Relying Party requests PuB-EAAs.

## EUDI-wallet relevancy

EUDI_specific | EUDI_required

## Technology

- Presentation of a credential in ISO/IEC 18013-5 mdoc format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_003b` passed in the same environment.

## Test Scenario

1. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pubeaa` that differs from it only in that it is issued by the QTSP `QP-A` from `TL-QEAA`.
2. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pubeaa` that differs from it only in that it is issued by `CA-X`, which is on no list.

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

Each issuer signs the credential and its Status List Token with its own valid certificates, so the category of its anchor is the only reason to reject.

`RP_WS_SM_TrustMechanisms_013_UF` presents the PuB-EAA of the PID Provider `PP-A`.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
