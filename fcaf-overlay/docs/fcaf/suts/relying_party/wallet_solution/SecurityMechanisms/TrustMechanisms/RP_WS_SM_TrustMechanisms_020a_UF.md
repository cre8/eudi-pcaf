# RP_WS_SM_TrustMechanisms_020a_UF

## Objective

Verify that the Relying Party rejects a non-qualified EAA in SD-JWT VC format signed under an anchor that its rulebook does not define: that of a QTSP, of a PuB-EAA Provider, or of a CA on no list.

## References

- [ARF] Annex 2, OIA_15
- [SD-JWT VC draft-28] section 2.5
- [HAIP] section 6.1.1
- [RFC5280] section 6.1
- [ETSI TS 119 602]
- [ETSI TS 119 612]

## Profile applicability

- Relying Party requests credentials in IETF SD-JWT VC format.
- Relying Party requests non-qualified EAAs.

## EUDI-wallet relevancy

EUDI_specific | EUDI_required

## Technology

- Presentation of a credential in IETF SD-JWT VC format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_004a` passed in the same environment.

## Test Scenario

1. Perform a presentation for `default_query_eaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_eaa` that differs from it only in that it is issued by the QTSP `QP-A` from `TL-QEAA`.
2. Perform a presentation for `default_query_eaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_eaa` that differs from it only in that it is issued by the PuB-EAA Provider `PB-A` from `TL-PUB`.
3. Perform a presentation for `default_query_eaa` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_eaa` that differs from it only in that it is issued by `CA-X`, which is on no list.

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
3. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

Each issuer signs the credential and its Status List Token with its own valid certificates, so the category of its anchor is the only reason to reject.

`RP_WS_SM_TrustMechanisms_015_UF` presents the non-qualified EAA of the PID Provider `PP-A`.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
