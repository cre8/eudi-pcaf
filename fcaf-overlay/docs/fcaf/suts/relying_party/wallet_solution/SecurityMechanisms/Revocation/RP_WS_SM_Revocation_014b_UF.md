# RP_WS_SM_Revocation_014b_UF

## Objective

Verify that the Relying Party rejects a PID in mdoc format whose status list `uri` is empty, has no scheme, contains a character that is not allowed in a URI or a `%` that is no percent-encoding, or is a byte string instead of a text string.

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

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the `uri` entry of the `status_list` map in its MSO is the empty text string.
2. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the `uri` entry of the `status_list` map in its MSO is the valid status list URI without its scheme and the `://` that follows it, so that it begins with the host name.
3. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the `uri` entry of the `status_list` map in its MSO is the valid status list URI with a space character (U+0020) inserted after its last `/`, which [RFC3986] does not allow in a URI.
4. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the `uri` entry of the `status_list` map in its MSO is the valid status list URI with the three characters `%GG` inserted after its last `/`: a `%` that two hexadecimal digits do not follow, which is no percent-encoding ([RFC3986] section 2.1).
5. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the `uri` entry of the `status_list` map in its MSO is a byte string that holds the UTF-8 encoding of the valid status list URI instead of a text string.

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
3. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
4. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
5. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

In every step the Test Status Provider serves a valid Status List Token at the status list URI of the valid credential, with the value 0x00 at its index: the status reference of the presented credential is the only thing that is wrong.

A Relying Party that repairs the value (it adds a scheme, removes the space, or decodes the byte string) retrieves the valid Status List Token and accepts, although the credential carries no URI: "The value of uri MUST be a URI conforming to [RFC3986]" ([Token Status List] section 6.3).

A Status List Token that cannot be used leaves no reliable revocation status. For PIDs the Relying Party SUT rejects the presentation in that case; for QEAA, PuB-EAA and non-qualified EAA the policy declared in the ICS applies (see [ARF] Annex 2, VCR_14).

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
