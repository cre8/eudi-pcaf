# RP_WS_SM_Revocation_012b_UF

## Objective

Verify that the Relying Party does not treat a PID in mdoc format as not revoked when its `status` element of the MSO is present and references no status mechanism, or is not of the type that can reference one.

## References

- [Token Status List] section 6.3, 8.3
- [RFC3986] section 2, 3
- [ISO/IEC 18013-5 ed2]
- [HAIP] section 5.3.1
- [ARF] Annex 2, VCR_01b, VCR_13, VCR_14
- [CIR 2024/2979 amended] Article 8, Annex II point (6) EAA-6.2.10.1-01.2, EAA-6.2.10.1-05, EAA-6.2.10.1-13.1

## Profile applicability

- Relying Party requests credentials in ISO/IEC 18013-5 mdoc format.
- Relying Party checks the revocation status of PIDs.

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Technology

- Presentation of a credential in ISO/IEC 18013-5 mdoc format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001b` passed in the same environment.
4. Every credential presented in this test case references a status list URI from which the Relying Party has not retrieved a status list before.

## Test Scenario

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the `status` element of its MSO is an empty map, with neither a `status_list` nor an `identifier_list` entry.
2. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the `status` element of its MSO is the text string `status_list` instead of a map.
3. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the `status_list` entry in the `status` element of its MSO is an array that holds the valid `idx` and `uri` values instead of a map.

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
3. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

In every step the Test Status Provider serves a valid Status List Token at the status list URI of the valid credential, with the value 0x00 at its index: the status reference of the presented credential is the only thing that is wrong.

The PID is valid for longer than 24 hours, so it must carry revocation information ([ARF] Annex 2, VCR_01b): a credential whose status reference names no mechanism is in the position of the credential without a status reference of `RP_WS_SM_Revocation_008_UF`.

A Status List Token that cannot be used leaves no reliable revocation status. For PIDs the Relying Party SUT rejects the presentation in that case; for QEAA, PuB-EAA and non-qualified EAA the policy declared in the ICS applies (see [ARF] Annex 2, VCR_14).

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
