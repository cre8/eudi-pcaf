# RP_AP_SM_Revocation_033bPB

## Objective

Verify that the Relying Party uses a Status List Token in CWT format whose expiration time has passed, or whose issuance time lies in the future, by less than the declared clock tolerance.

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
- Relying Party applies a clock tolerance greater than zero.
- Relying Party applies its clock tolerance also to time values that are not claims of a JWT.

## EUDI-wallet relevancy

EUDI_generic | EUDI_required

## Technology

- Presentation of a credential in ISO/IEC 18013-5 mdoc format.
- Status List Token in CWT format.

## Preconditions

1. The Relying Party is set to `default_configuration_rp_1`.
2. The test environment publishes `default_trust_configuration_rp`, and the Relying Party has loaded it.
3. Test case `RP_AP_SM_Revocation_001bPB` passed in the same environment.
4. Every credential presented in this test case references a status list URI from which the Relying Party has not retrieved a status list before.

## Test Scenario

1. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents `default_credential_pubeaa` in a valid Authorization Response, while the Test Status Provider serves, for the status list referenced by the credential, a Status List Token that holds the value 0x00 at the credential's index and is valid in every other respect, except that its expiration time (4) is the current time minus half of `T_skew`, and its issued at claim (6) lies 300 seconds before that expiration time.
2. Perform a presentation for `default_query_pubeaa` in which the Conformance Wallet presents `default_credential_pubeaa` in a valid Authorization Response, while the Test Status Provider serves, for the status list referenced by the credential, a Status List Token that holds the value 0x00 at the credential's index and is valid in every other respect, except that its issued at claim (6) is set to the current time plus half of `T_skew`.

## Expected results

1. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in `default_query_pubeaa`, with the values of `default_credential_pubeaa`. The Test Status Provider has logged a request from the Relying Party for the status list referenced by the credential.
2. The Relying Party accepts the presentation: its verification result reports success and releases exactly the attributes requested in `default_query_pubeaa`, with the values of `default_credential_pubeaa`. The Test Status Provider has logged a request from the Relying Party for the status list referenced by the credential.

## Comments

In step 1 the token was issued 300 seconds before its expiration time (4), so it is minutes old and a maximum age the Relying Party declares (ICS RP.R.7) does not refuse it. In step 2 only the issued at claim (6) differs from the valid token.

[Token Status List] section 8.3 step 4c and [RFC8392] section 3.1.4 name no tolerance for the expiration time of a CWT, and the leeway of [RFC7519] is that of the time claims of a JWT. The test case therefore applies to a Relying Party that declares that it applies its clock tolerance to these time values as well (ICS RP.P.21); one that compares them with the current time as they are declares No and makes no positive status statement here.

The time value lies half of the declared `T_skew` inside the clock tolerance, so neither the difference of the two clocks nor the seconds until the Relying Party evaluates the artifact move it outside. No specification requires a tolerance ([RFC7519] section 4.1.4: "Implementers MAY provide for some small leeway, usually no more than a few minutes, to account for clock skew"); the Relying Party declares the one it applies (ICS RP.P.4, RP.P.5), and this test case holds it to that declaration.

Execute this test case once for each presentation flow the Relying Party supports (redirects, W3C Digital Credentials API).
