# RP_AP_SM_Revocation_038bPB_UF

## Objective

Verify that the Relying Party handles a Status List Token in CWT format that was issued in the future by just more than the declared clock tolerance as its declared freshness policy says.

## References

- [Token Status List] section 5.2, 8.3, 13.7
- [RFC8392] section 3.1
- [ARF] Annex 2, PuBPNot_06, VCR_13, VCR_14
- [ETSI TS 119 602]
- [CIR 2024/2979 amended] Article 8, Annex II point (6) EAA-6.2.10.1-05, EAA-6.2.10.1-06.2.1, EAA-6.2.10.1-07, EAA-6.2.10.1-08

## Profile applicability

- Relying Party requests credentials in ISO/IEC 18013-5 mdoc format.
- Relying Party requests PuB-EAAs.
- Relying Party checks the revocation status of QEAAs, PuB-EAAs and non-qualified EAAs.

## EUDI-wallet relevancy

EUDI_generic | EUDI_optional

## Technology

- Presentation of a credential in ISO/IEC 18013-5 mdoc format.
- Status List Token in CWT format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_AP_SM_Revocation_001bPB` passed in the same environment.
4. Every credential presented in this test case references a status list URI from which the Relying Party has not retrieved a status list before.

## Test Scenario

1. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents `default_credential_pubeaa` in a valid Authorization Response, while the Test Status Provider serves, for the status list referenced by the credential, a Status List Token that holds the value 0x00 at the credential's index and is valid in every other respect, except that its issued at claim (6) is set to the current time plus `T_skew` plus the boundary margin (the greater of `T_skew` and 60 seconds).

## Expected results

1. If the Relying Party declares in its ICS that it refuses a Status List Token whose `iat` lies in the future (RP.R.8 Yes), it makes no positive status statement and handles the presentation as it declares in RP.R.2: it rejects it (its verification result reports a failure and releases no attribute value from the presentation, and the endpoint receiving the Authorization Response does not answer with HTTP status 5xx), or it accepts the presentation and its verification result flags the revocation status as unknown (`status-unknown`). Otherwise it accepts the presentation and releases exactly the attributes requested in `default_query_pubeaa`, with the values of `default_credential_pubeaa`.

## Comments

[Token Status List] section 8.3 step 4b leaves the freshness of a Status List Token to the policy of the Relying Party; the ICS item RP.R.8 declares whether it refuses a token issued in the future by more than `T_skew`. `RP_AP_SM_Revocation_014bPB_UF` presents a token issued one hour beyond the tolerance, and step 2 of `RP_AP_SM_Revocation_033bPB` one inside it.

The boundary margin is derived from the clock tolerance `T_skew` that the Relying Party declares (ICS RP.P.4): it is the greater of `T_skew` and 60 seconds, so the time value lies at twice the declared tolerance from the current time and at least one minute beyond the tolerance. That is far enough for a deterministic verdict: the clocks of the test environment and of the Relying Party are synchronised, a time in the past only moves further out while the step runs, and a time in the future comes closer only by the seconds between the moment the test environment builds the artifact and the moment the Relying Party evaluates it. It is close enough to show a tolerance more generous than the declared one: a Relying Party that tolerates twice the declared `T_skew` or more (one minute more, for a declared `T_skew` below one minute) accepts and fails, which the test cases with a value at `T_skew` plus one hour cannot show.

A Status List Token that cannot be used leaves no reliable revocation status. For PIDs the Relying Party SUT rejects the presentation in that case; for QEAA, PuB-EAA and non-qualified EAA the policy declared in the ICS applies (see [ARF] Annex 2, VCR_14).

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
