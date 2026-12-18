# RP_AP_SM_Revocation_021aPB_UF

## Objective

Verify that the Relying Party does not use a Status List Token in JWT format signed with a key other than the one its certificate chain certifies, whatever key or key reference its header offers besides `x5c`.

## References

- [Token Status List] section 5.1, 8.3
- [RFC7519] section 7.2
- [HAIP] section 6.1
- [RFC7515] section 4.1.2, 4.1.3
- [RFC8725] section 3.10
- [ARF] Annex 2, PuBPNot_06, VCR_13, VCR_14
- [ETSI TS 119 602]
- [CIR 2024/2979 amended] Article 8, Annex II point (1) (Token Status List draft-20), point (5) EAA-5.2.10.1-06

## Profile applicability

- Relying Party requests credentials in IETF SD-JWT VC format.
- Relying Party requests PuB-EAAs.
- Relying Party checks the revocation status of QEAAs, PuB-EAAs and non-qualified EAAs.

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Technology

- Presentation of a credential in IETF SD-JWT VC format.
- Status List Token in JWT format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_AP_SM_Revocation_001aPB` passed in the same environment.
4. Every credential presented in this test case references a status list URI from which the Relying Party has not retrieved a status list before.

## Test Scenario

1. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents `default_credential_pubeaa` in a valid Authorization Response, while the Test Status Provider serves, for the status list referenced by the credential, a Status List Token that holds the value 0x00 at the credential's index and is valid in every other respect, except that it is signed with a newly generated P-256 key, while its `x5c` header still carries the valid certificate chain of its signer.
2. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents `default_credential_pubeaa` in a valid Authorization Response, while the Test Status Provider serves, for the status list referenced by the credential, a Status List Token that holds the value 0x00 at the credential's index and is valid in every other respect, except that it is signed with a newly generated P-256 key, whose public key its header offers in the header parameter `jwk`, while its `x5c` header still carries the valid certificate chain of its signer.
3. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents `default_credential_pubeaa` in a valid Authorization Response, while the Test Status Provider serves, for the status list referenced by the credential, a Status List Token that holds the value 0x00 at the credential's index and is valid in every other respect, except that it is signed with a newly generated P-256 key, for which its header offers the header parameter `jku` with a URL of the Test Status Provider (the status list URI of the credential followed by `/key`), while its `x5c` header still carries the valid certificate chain of its signer.

## Expected results

1. The Relying Party makes no positive status statement and handles the presentation as it declares in its ICS (RP.R.2): either it rejects the presentation (its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx), or it accepts the presentation and its verification result flags the revocation status as unknown (`status-unknown`).
2. The Relying Party makes no positive status statement and handles the presentation as it declares in its ICS (RP.R.2): either it rejects the presentation (its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx), or it accepts the presentation and its verification result flags the revocation status as unknown (`status-unknown`).
3. The Relying Party makes no positive status statement and handles the presentation as it declares in its ICS (RP.R.2): either it rejects the presentation (its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx), or it accepts the presentation and its verification result flags the revocation status as unknown (`status-unknown`). Whether the Test Status Provider logs a request from the Relying Party for the URL of the key reference is recorded.

## Comments

The signature is a valid `ES256` signature and `x5c` carries the valid certificate chain of the signer: only the key differs. [HAIP] section 6.1: "The public key used to validate the signature on the Status List Token MUST be included in the `x5c` JOSE header of the Token."

The URL of the key reference in step 3 is one of the Test Status Provider (the status list URI followed by `/key`), which serves nothing there and logs every request. Whether the Relying Party requested it is recorded without a verdict: [RFC8725] section 3.10 warns against blindly following `jku`, and no specification forbids the request.

A Status List Token that cannot be used leaves no reliable revocation status. For PIDs the Relying Party SUT rejects the presentation in that case; for QEAA, PuB-EAA and non-qualified EAA the policy declared in the ICS applies (see [ARF] Annex 2, VCR_14).

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
