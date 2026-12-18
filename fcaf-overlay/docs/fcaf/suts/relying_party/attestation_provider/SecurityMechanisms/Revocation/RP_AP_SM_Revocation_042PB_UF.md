# RP_AP_SM_Revocation_042PB_UF

## Objective

Verify that the Relying Party does not use an identifier list in CWT format whose expiration time has passed by just more than the declared clock tolerance or is not a number, and record how it handles an identifier list without expiration time.

## References

- [ISO/IEC 18013-5 ed2]
- [RFC8392] section 7.2
- [ARF] Annex 2, PuBPNot_06, VCR_11, VCR_12, VCR_14
- [ETSI TS 119 602]
- [CIR 2024/2979 amended] Article 8, Annex II point (6) EAA-6.2.10.1-01.1, EAA-6.2.10.1-05, EAA-6.2.10.1-06.2.1, EAA-6.2.10.1-08, EAA-6.2.10.1-09, EAA-6.2.10.1-10.1

## Profile applicability

- Relying Party requests credentials in ISO/IEC 18013-5 mdoc format.
- Relying Party requests PuB-EAAs.
- Relying Party checks the revocation status of QEAAs, PuB-EAAs and non-qualified EAAs.

## EUDI-wallet relevancy

EUDI_specific | EUDI_required

## Technology

- Presentation of a credential in ISO/IEC 18013-5 mdoc format.
- Identifier list in CWT format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_AP_SM_Revocation_032PB` passed in the same environment.
4. Every credential presented in this test case references a status list URI from which the Relying Party has not retrieved a status list before.
5. The `status` element of the MSO of every presented credential carries an `identifier_list` entry (`id`, `uri`) that references an identifier list in CWT format (`application/identifierlist+cwt`) served by the Test Status Provider.
6. The identifier list served for each presented credential does not contain the credential's identifier.

## Test Scenario

1. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents `default_credential_pubeaa` in a valid Authorization Response, while the expiration time (4) of the referenced identifier list lies `T_skew` plus the boundary margin (the greater of `T_skew` and 60 seconds) in the past, and its issued at claim (6) 300 seconds before that expiration time.
2. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents `default_credential_pubeaa` in a valid Authorization Response, while the referenced identifier list has no expiration time (4).
3. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents `default_credential_pubeaa` in a valid Authorization Response, while the expiration time (4) of the referenced identifier list is a text string that holds the digits of the valid value instead of a number.

## Expected results

1. The Relying Party makes no positive status statement and handles the presentation as it declares in its ICS (RP.R.2): either it rejects the presentation (its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx), or it accepts the presentation and its verification result flags the revocation status as unknown (`status-unknown`).
2. Whether the Relying Party accepts or rejects the presentation is recorded; HTTP 5xx fails.
3. The Relying Party makes no positive status statement and handles the presentation as it declares in its ICS (RP.R.2): either it rejects the presentation (its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx), or it accepts the presentation and its verification result flags the revocation status as unknown (`status-unknown`).

## Comments

[RFC8392] section 3.1.4 gives the expiration time of a CWT the meaning and processing of `exp` in a JWT, with a NumericDate as its value: steps 1 and 3 rest on it. `RP_AP_SM_Revocation_030PB_UF` presents an identifier list that expired one hour beyond the tolerance; the one of step 1 was issued 300 seconds before its expiration time. In step 3 the text string holds the digits of the valid value.

Step 2 is informational (catalogue section 8.12): [RFC8392] section 3.1.4 defines how the claim is processed when it is present and does not require it. A draft of [ISO/IEC 18013-5 ed2] section 12.3.6.3 is cited with "The exp claim shall be present", but the text of the second edition was not available to verify the sentence, which is why `RP_AP_SM_Revocation_049PB_UF` records the outcome for an identifier list without `sub` or `iat`. Until the clause is verified the outcome is recorded: a Relying Party that uses the list treats it as one that never expires.

The boundary margin is derived from the clock tolerance `T_skew` that the Relying Party declares (ICS RP.P.4): it is the greater of `T_skew` and 60 seconds, so the time value lies at twice the declared tolerance from the current time and at least one minute beyond the tolerance. That is far enough for a deterministic verdict: the clocks of the test environment and of the Relying Party are synchronised, a time in the past only moves further out while the step runs, and a time in the future comes closer only by the seconds between the moment the test environment builds the artifact and the moment the Relying Party evaluates it. It is close enough to show a tolerance more generous than the declared one: a Relying Party that tolerates twice the declared `T_skew` or more (one minute more, for a declared `T_skew` below one minute) accepts and fails, which the test cases with a value at `T_skew` plus one hour cannot show.

A Status List Token that cannot be used leaves no reliable revocation status. For PIDs the Relying Party SUT rejects the presentation in that case; for QEAA, PuB-EAA and non-qualified EAA the policy declared in the ICS applies (see [ARF] Annex 2, VCR_14).

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
