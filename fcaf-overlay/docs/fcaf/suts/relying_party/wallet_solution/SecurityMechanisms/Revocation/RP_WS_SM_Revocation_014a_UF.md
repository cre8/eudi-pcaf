# RP_WS_SM_Revocation_014a_UF

## Objective

Verify that the Relying Party rejects a PID in SD-JWT VC format whose status list `uri` is empty, has no scheme, contains a character that is not allowed in a URI or a `%` that is no percent-encoding.

## References

- [Token Status List] section 6.2, 8.3
- [RFC3986] section 2, 3
- [SD-JWT VC draft-28] section 2.4
- [HAIP] section 6.1
- [ARF] Annex 2, VCR_01b, VCR_13, VCR_14
- [CIR 2024/2979 amended] Article 8, Annex II point (2) EAA-4.2.11.1-06, point (5) EAA-5.2.10.1-06

## Profile applicability

- Relying Party requests credentials in IETF SD-JWT VC format.
- Relying Party checks the revocation status of PIDs.

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Technology

- Presentation of a credential in IETF SD-JWT VC format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_WS_IA_MainInteraction_001a` passed in the same environment.
4. Every credential presented in this test case references a status list URI from which the Relying Party has not retrieved a status list before.

## Test Scenario

1. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the `uri` member of its `status.status_list` object is the empty string.
2. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the `uri` member of its `status.status_list` object is the valid status list URI without its scheme and the `://` that follows it, so that it begins with the host name.
3. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the `uri` member of its `status.status_list` object is the valid status list URI with a space character (U+0020) inserted after its last `/`, which [RFC3986] does not allow in a URI.
4. Perform a presentation for `default_query_pid` in which the Conformance Wallet presents, in an otherwise valid Authorization Response, a variant of `default_credential_pid` that differs from it only in that the `uri` member of its `status.status_list` object is the valid status list URI with the three characters `%GG` inserted after its last `/`: a `%` that two hexadecimal digits do not follow, which is no percent-encoding ([RFC3986] section 2.1).

## Expected results

1. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
2. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
3. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.
4. The Relying Party rejects the presentation: its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx.

## Comments

In every step the Test Status Provider serves a valid Status List Token at the status list URI of the valid credential, with the value 0x00 at its index: the status reference of the presented credential is the only thing that is wrong.

A Relying Party that repairs the value (it adds a scheme, removes the space, or decodes the byte string) retrieves the valid Status List Token and accepts, although the credential carries no URI: "The value of uri MUST be a URI conforming to [RFC3986]" ([Token Status List] section 6.2).

A Status List Token that cannot be used leaves no reliable revocation status. For PIDs the Relying Party SUT rejects the presentation in that case; for QEAA, PuB-EAA and non-qualified EAA the policy declared in the ICS applies (see [ARF] Annex 2, VCR_14).

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
